//! SSRF policy (clause CORE-3): which IPs/hosts an outbound webhook may
//! target. This is cloud's stricter validator (`webhook_url.rs`, `url`
//! crate) adopted whole; node pre-core allowed IPv4-mapped/compatible
//! forms wrapping a public IPv4 and lacked the global-unicast /
//! IANA-special / documentation-3fff / 192.88.99 exclusions — core blocks
//! all of them (fail-closed; see CONTRACTS.md mismatch log).
//!
//! Blocks: non-HTTPS (unless caller explicitly allows HTTP for local
//! testnet dev), userinfo, trailing-dot/internal hosts, obfuscated /
//! shorthand / hex / octal IPv4, loopback, RFC1918, link-local/metadata,
//! CGNAT 100.64.0.0/10, multicast, documentation, benchmarking, reserved,
//! IPv4-mapped/compatible, NAT64, 6to4, Teredo, ULA, discard, SRv6.
//!
//! Pure policy only: DNS resolution and socket IP pinning stay in the
//! caller (node pins; Workers cannot). Callers MUST validate every
//! resolved IP with [`validate_resolved_ips`] and connect only to those.

#[cfg(feature = "ssrf-url")]
use alloc::format;
use alloc::string::String;
#[cfg(feature = "ssrf-url")]
use alloc::string::ToString;
#[cfg(feature = "ssrf-url")]
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

#[cfg(feature = "ssrf-url")]
use crate::errors::CoreError;

/// Returns true iff `ip` is a globally routable unicast address and does not embed a blocked IPv4.
pub fn is_safe_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_safe_ipv4(v4),
        IpAddr::V6(v6) => {
            // Embedding forms are rejected outright, even for a public embedded
            // IPv4: the fetcher, not this validator, would decide how (or
            // whether) to unwrap them, so a public-embedded form is still a
            // parser-differential risk. Use the plain IPv4/IPv6 form instead.
            if v6.to_ipv4_mapped().is_some() || v6.to_ipv4().is_some() {
                return false;
            }
            let s = v6.segments();
            // NAT64 well-known prefix (64:ff9b::/96) and local-use (64:ff9b:1::/48)
            let is_nat64 = (s[0] == 0x0064
                && s[1] == 0xff9b
                && s[2] == 0
                && s[3] == 0
                && s[4] == 0
                && s[5] == 0)
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001);
            // 6to4 (2002::/16) — always block embedding prefix
            let is_6to4 = s[0] == 0x2002;
            // Teredo (2001:0000::/32) — always block embedding prefix
            let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
            // ULA (fc00::/7), link-local (fe80::/10), site-local (fec0::/10), doc (2001:db8::/32)
            let is_ula = (s[0] & 0xfe00) == 0xfc00;
            let is_link_local = (s[0] & 0xffc0) == 0xfe80;
            let is_site_local = (s[0] & 0xffc0) == 0xfec0;
            let is_doc_v6 = s[0] == 0x2001 && s[1] == 0x0db8;
            // Discard-only prefix (100::/64)
            let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;
            // Only global unicast 2000::/3 is a plausible public webhook host.
            // This alone excludes NAT64/ULA/link-local/discard/SRv6 (5f00::/16).
            let is_global_unicast = (s[0] & 0xe000) == 0x2000;
            // IANA special-purpose 2001::/23 (Teredo, benchmarking 2001:2::/48,
            // AMT, AS112, ORCHID) and documentation 3fff::/20 sit inside
            // 2000::/3, so they need explicit exclusion.
            let is_ietf_special = s[0] == 0x2001 && s[1] < 0x0200;
            let is_doc_3fff = s[0] == 0x3fff && s[1] < 0x1000;

            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_nat64
                && !is_6to4
                && !is_teredo
                && !is_ula
                && !is_link_local
                && !is_site_local
                && !is_doc_v6
                && !is_discard
                && is_global_unicast
                && !is_ietf_special
                && !is_doc_3fff
        }
    }
}

fn is_safe_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_this_net = o[0] == 0;
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_doc_v4 = (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113);
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    // Deprecated 6to4 relay anycast 192.88.99.0/24 embeds an IPv4 in transit.
    let is_6to4_relay = o[0] == 192 && o[1] == 88 && o[2] == 99;
    let is_reserved = o[0] >= 240;

    !v4.is_loopback()
        && !v4.is_private()
        && !v4.is_link_local()
        && !v4.is_unspecified()
        && !v4.is_broadcast()
        && !v4.is_multicast()
        && !is_this_net
        && !is_cgnat
        && !is_ietf_proto
        && !is_doc_v4
        && !is_benchmark
        && !is_6to4_relay
        && !is_reserved
}

#[cfg(feature = "ssrf-url")]
fn looks_like_obfuscated_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    // Single-token decimal/hex/octal or shorthand 2/3-label numeric host (e.g. 127.1, 0177.0.0.1, 0x7f.1)
    let all_numeric_ish = parts.iter().all(|p| {
        if p.is_empty() {
            return false;
        }
        if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            return !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit());
        }
        p.chars().all(|c| c.is_ascii_digit())
    });
    // A canonical dotted quad is parsed by `url` as Host::Ipv4 and never
    // reaches here. Any all-numeric domain form is therefore an obfuscation
    // the fetcher might unwrap differently: shorthand (127.1), hex/octal
    // labels, or a single integer. Reject all of them.
    all_numeric_ish
}

#[cfg(feature = "ssrf-url")]
const BLOCKED_TLDS: [&str; 16] = [
    "localhost",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "corp",
    "home",
    "lan",
    "private",
    "arpa",
    "onion",
    "invalid",
    "test",
    "example",
    "alt",
    "home.arpa",
];

/// Canonical webhook hostname: lower-case, no trailing root dot. URL host,
/// DNS lookup, pinned-client override and cache key must all use this one
/// form, or a pin registered under one spelling is missed under the other
/// and DNS re-resolves unpinned (rebinding window). (Node.)
pub fn normalize_webhook_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Every resolved IP must be safe and the list non-empty (node DNS guard).
pub fn validate_resolved_ips(ips: &[IpAddr]) -> bool {
    !ips.is_empty() && ips.iter().all(|&ip| is_safe_ip(ip))
}

/// Validates an outbound webhook URL using the `url` crate (no hand-rolled
/// URL parser). HTTPS only.
#[cfg(feature = "ssrf-url")]
pub fn validate_webhook_url(raw: &str) -> Result<url::Url, CoreError> {
    validate_webhook_url_with_policy(raw, false)
}

/// As [`validate_webhook_url`]; `allow_http` is an explicit local
/// testnet/dev opt-in (node `ALLOW_INSECURE_HTTP_WEBHOOKS`), never a default.
#[cfg(feature = "ssrf-url")]
pub fn validate_webhook_url_with_policy(
    raw: &str,
    allow_http: bool,
) -> Result<url::Url, CoreError> {
    use url::{Host, Url};
    let parsed = Url::parse(raw.trim()).map_err(|e| CoreError::InvalidWebhookUrl(e.to_string()))?;
    if parsed.scheme() != "https" && !(allow_http && parsed.scheme() == "http") {
        return Err(CoreError::BlockedWebhookUrl(
            "webhook URL must use https://".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::BlockedWebhookUrl(
            "webhook URL must not contain userinfo credentials".to_string(),
        ));
    }
    match parsed.host() {
        Some(Host::Ipv4(v4)) => {
            if !is_safe_ipv4(v4) {
                return Err(CoreError::BlockedWebhookUrl(format!(
                    "blocked non-global webhook IPv4: {v4}"
                )));
            }
        }
        Some(Host::Ipv6(v6)) => {
            if !is_safe_ip(IpAddr::V6(v6)) {
                return Err(CoreError::BlockedWebhookUrl(format!(
                    "blocked non-global webhook IPv6: {v6}"
                )));
            }
        }
        Some(Host::Domain(dom)) => {
            // Normalize trailing dot (e.g. "localhost." / "metadata.google.internal.")
            let host = dom.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                return Err(CoreError::BlockedWebhookUrl(
                    "webhook URL missing host".to_string(),
                ));
            }
            let tld = host.rsplit('.').next().unwrap_or("");
            // Single-label hosts (metadata, intranet, instance-data) resolve
            // only via search domains / internal DNS: never a public webhook.
            // Reserved/internal TLDs likewise never name a public host.
            if !host.contains('.')
                || BLOCKED_TLDS.contains(&tld)
                || host.ends_with(".home.arpa")
                || host.contains('_')
                || host.split('.').any(str::is_empty)
                || tld.chars().all(|c| c.is_ascii_digit())
            {
                return Err(CoreError::BlockedWebhookUrl(format!(
                    "blocked internal webhook host: {host}"
                )));
            }
            if looks_like_obfuscated_ipv4(&host) {
                return Err(CoreError::BlockedWebhookUrl(format!(
                    "blocked shorthand/hex/octal IPv4 host: {host}"
                )));
            }
        }
        None => {
            return Err(CoreError::BlockedWebhookUrl(
                "webhook URL missing host".to_string(),
            ))
        }
    }
    Ok(parsed)
}
