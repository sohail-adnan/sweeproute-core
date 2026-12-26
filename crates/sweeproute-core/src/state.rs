//! One state vocabulary (clause CORE-5): **merchant / invoice / operator**.
//! Node's tenant/project/payment wording and cloud's invoice wording map
//! onto these names; wire strings below are the cloud/Solidity spellings
//! already persisted, so adopting core renames code, never stored data.

use crate::errors::CoreError;
use alloc::string::ToString;

macro_rules! status_enum {
    ($name:ident, $(($variant:ident, $wire:literal)),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[cfg_attr(feature = "state-serde", derive(serde::Serialize, serde::Deserialize))]
        #[cfg_attr(feature = "state-serde", serde(rename_all = "snake_case"))]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }

            pub fn parse_status(value: &str) -> Result<Self, CoreError> {
                match value {
                    $($wire => Ok(Self::$variant),)+
                    other => Err(CoreError::UnknownStatus(other.to_string())),
                }
            }
        }
    };
}

// Invoice lifecycle (cloud `InvoiceStatus`): a merchant invoice is
// created pending, observed confirming, confirmed at depth, then swept.
status_enum!(
    InvoiceStatus,
    (Pending, "pending"),
    (Confirming, "confirming"),
    (Confirmed, "confirmed"),
    (Swept, "swept"),
);

impl InvoiceStatus {
    /// Forward-only lifecycle; `Swept` is terminal. Same-state is allowed
    /// (idempotent re-observation).
    pub fn can_transition_to(&self, next: InvoiceStatus) -> bool {
        use InvoiceStatus::{Confirmed, Confirming, Pending, Swept};
        matches!(
            (self, next),
            (Pending, Pending | Confirming | Confirmed)
                | (Confirming, Confirming | Confirmed)
                | (Confirmed, Confirmed | Swept)
                | (Swept, Swept)
        )
    }
}

// Sweep batch lifecycle (cloud `BatchStatus`).
status_enum!(
    BatchStatus,
    (Claiming, "claiming"),
    (Queued, "queued"),
    (Submitting, "submitting"),
    (Submitted, "submitted"),
    (SubmissionUnknown, "submission_unknown"),
    (Confirmed, "confirmed"),
    (Failed, "failed"),
);

// Per-item on-chain sweep outcome, mirroring `SweepFactory` STATUS_*
// constants 0..=5 exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "state-serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "state-serde", serde(rename_all = "snake_case"))]
pub enum SweepItemStatus {
    Swept,
    Empty,
    BelowMinGross,
    InsufficientForFees,
    BelowMinNet,
    Failed,
}

impl SweepItemStatus {
    pub fn code(&self) -> u8 {
        match self {
            Self::Swept => 0,
            Self::Empty => 1,
            Self::BelowMinGross => 2,
            Self::InsufficientForFees => 3,
            Self::BelowMinNet => 4,
            Self::Failed => 5,
        }
    }

    pub fn from_code(code: u8) -> Result<Self, CoreError> {
        Ok(match code {
            0 => Self::Swept,
            1 => Self::Empty,
            2 => Self::BelowMinGross,
            3 => Self::InsufficientForFees,
            4 => Self::BelowMinNet,
            5 => Self::Failed,
            other => {
                return Err(CoreError::UnknownStatus(alloc::format!(
                    "sweep item status code {other}"
                )))
            }
        })
    }
}
