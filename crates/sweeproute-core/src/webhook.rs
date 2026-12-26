//! Webhook signing (clause CORE-4): HMAC-SHA256 `t=<unix>,v1=<hex>` over
//! `<timestamp>.<raw body>`, identical in node and cloud pre-core.
//! Secrets are caller-owned inputs; nothing is stored here.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Default receiver tolerance for signature timestamps, in seconds.
pub const SIGNATURE_TOLERANCE_SECS: u64 = 300;
/// Total delivery attempts before dead-letter (node).
pub const MAX_WEBHOOK_ATTEMPTS: i32 = 6;

fn hmac_sha256_hex(secret: &[u8], payload: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(payload);
    hex::encode(mac.finalize().into_bytes())
}

/// Builds the `X-SweepRoute-Signature` header value for one delivery.
pub fn sign_webhook(secret: &[u8], timestamp: u64, body: &[u8]) -> String {
    let mut signed = Vec::with_capacity(32 + body.len());
    signed.extend_from_slice(timestamp.to_string().as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(body);
    format!("t={timestamp},v1={}", hmac_sha256_hex(secret, &signed))
}

/// Verifies a signature header against the raw body in constant time.
/// Rejects tampered bodies, wrong secrets, malformed headers, and
/// timestamps outside `tolerance_secs` of `now_secs` (replay).
pub fn verify_webhook(
    secret: &[u8],
    header: &str,
    body: &[u8],
    now_secs: u64,
    tolerance_secs: u64,
) -> bool {
    let mut timestamp: Option<u64> = None;
    let mut signature: Option<&str> = None;
    for part in header.split(',') {
        let Some((key, value)) = part.trim().split_once('=') else {
            return false;
        };
        match key {
            "t" => timestamp = value.parse().ok(),
            "v1" => signature = Some(value),
            _ => {}
        }
    }
    let (Some(ts), Some(sig)) = (timestamp, signature) else {
        return false;
    };
    if ts.abs_diff(now_secs) > tolerance_secs {
        return false;
    }
    let expected = sign_webhook(secret, ts, body);
    let Some(expected_sig) = expected.split(",v1=").nth(1) else {
        return false;
    };
    bool::from(expected_sig.as_bytes().ct_eq(sig.as_bytes()))
}

/// Constant-time equality for tokens/signatures (replaces cloud's
/// hand-rolled `ct_eq` with `subtle`).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Retry backoff after attempt N (1-based), seconds (node schedule).
pub fn next_retry_delay_secs(attempts: i32) -> i64 {
    match attempts {
        1 => 30,
        2 => 120,
        3 => 600,
        4 => 3600,
        _ => 21600,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    Retry,
    DeadLetter,
}

/// Fate of one attempt: 2xx delivers; a permanent failure (unsafe URL,
/// undecryptable secret) dead-letters immediately; otherwise retry until
/// `MAX_WEBHOOK_ATTEMPTS` total attempts, then dead-letter.
pub fn classify_delivery_outcome(
    prior_attempts: i32,
    http_status: Option<i32>,
    permanent: bool,
) -> DeliveryOutcome {
    if matches!(http_status, Some(code) if (200..300).contains(&code)) && !permanent {
        return DeliveryOutcome::Delivered;
    }
    if permanent || prior_attempts + 1 >= MAX_WEBHOOK_ATTEMPTS {
        return DeliveryOutcome::DeadLetter;
    }
    DeliveryOutcome::Retry
}
