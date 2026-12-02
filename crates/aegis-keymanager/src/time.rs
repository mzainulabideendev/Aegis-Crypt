//! Injected time and key-validity policy.
//!
//! Expiration is evaluated against an explicit clock so tests can exercise
//! boundary conditions without sleeping and so callers can use a trusted,
//! monotonic source rather than an untrusted container timestamp.

use core::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::KeyError;

/// Seconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    /// A timestamp at the epoch.
    pub const ZERO: Self = Self(0);

    /// Constructs a timestamp from seconds since the Unix epoch.
    #[must_use]
    pub const fn from_secs(seconds: u64) -> Self {
        Self(seconds)
    }

    /// Returns seconds since the Unix epoch.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0
    }

    /// Adds a number of seconds, returning `None` on overflow.
    #[must_use]
    pub const fn checked_add(self, seconds: u64) -> Option<Self> {
        match self.0.checked_add(seconds) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Trusted clock used by a [`crate::KeyManager`].
pub trait Clock {
    /// Returns the current time.
    fn now(&self) -> Timestamp;
}

/// Wall-clock implementation backed by the operating system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        Timestamp(seconds)
    }
}

/// Deterministic clock for tests and controlled recovery workflows.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock {
    now: Timestamp,
}

impl FixedClock {
    /// Creates a fixed clock.
    #[must_use]
    pub const fn new(now: Timestamp) -> Self {
        Self { now }
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.now
    }
}

/// Optional validity window applied to a key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyValidity {
    /// Key must not be used before this time.
    pub not_before: Option<Timestamp>,
    /// Key must not be used at or after this time.
    pub expires_at: Option<Timestamp>,
}

impl KeyValidity {
    /// A key that is valid indefinitely.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            not_before: None,
            expires_at: None,
        }
    }

    /// A key valid from creation for `seconds`.
    ///
    /// # Errors
    /// Returns [`KeyError::InvalidParameter`] if the lifetime overflows the
    /// timestamp range. It never degrades into an unlimited key.
    pub fn for_seconds(created_at: Timestamp, seconds: u64) -> Result<Self, KeyError> {
        let expires_at = created_at
            .checked_add(seconds)
            .ok_or(KeyError::InvalidParameter)?;
        Self::between(created_at, expires_at)
    }

    /// A key valid only within an explicit window.
    pub fn between(not_before: Timestamp, expires_at: Timestamp) -> Result<Self, KeyError> {
        if expires_at <= not_before {
            return Err(KeyError::InvalidParameter);
        }
        Ok(Self {
            not_before: Some(not_before),
            expires_at: Some(expires_at),
        })
    }

    pub(crate) fn validate(self) -> Result<(), KeyError> {
        if let (Some(start), Some(end)) = (self.not_before, self.expires_at) {
            if end <= start {
                return Err(KeyError::InvalidParameter);
            }
        }
        Ok(())
    }
}
