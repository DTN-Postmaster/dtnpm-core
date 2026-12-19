//! Exponential backoff with jitter for CLA transport, modem, and peer dial retries.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

/// Configuration for [`ExponentialBackoff`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BackoffConfig {
    /// Initial delay after the first failure.
    pub initial_delay: Duration,
    /// Upper bound on delay before jitter.
    pub max_delay: Duration,
    /// Multiplicative growth factor per consecutive failure.
    pub multiplier: f64,
    /// Symmetric jitter fraction (e.g., `0.25` applies `+/- 25%` jitter).
    pub jitter_ratio: f64,
    /// Optional maximum number of retry attempts before giving up (`None` = unlimited).
    pub max_retries: Option<u32>,
}

impl Default for BackoffConfig {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(60),
            multiplier: 2.0,
            jitter_ratio: 0.25,
            max_retries: None,
        }
    }
}

impl BackoffConfig {
    /// Creates a [`BackoffConfig`] with custom bounds and optional `max_retries`.
    #[must_use]
    pub const fn with_bounds(
        initial_delay: Duration,
        max_delay: Duration,
        max_retries: Option<u32>,
    ) -> Self {
        Self {
            initial_delay,
            max_delay,
            multiplier: 2.0,
            jitter_ratio: 0.25,
            max_retries,
        }
    }
}

/// Stateful exponential backoff generator with jitter.
#[derive(Debug, Clone)]
pub struct ExponentialBackoff {
    config: BackoffConfig,
    attempt: u32,
}

impl ExponentialBackoff {
    /// Creates a new backoff state starting at attempt `0`.
    #[must_use]
    pub const fn new(config: BackoffConfig) -> Self {
        Self { config, attempt: 0 }
    }

    /// Returns the number of failed attempts recorded since the last [`Self::reset`].
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        self.attempt
    }

    /// Resets the backoff state (must be called on successful connect and on pause/disable).
    pub const fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Returns the next jittered delay, or `None` if `max_retries` has been reached.
    pub fn next_delay(&mut self) -> Option<Duration> {
        if let Some(max) = self.config.max_retries
            && self.attempt >= max
        {
            return None;
        }

        let base_secs = self.config.initial_delay.as_secs_f64().max(0.001);
        let max_secs = self.config.max_delay.as_secs_f64().max(base_secs);
        let mult = if self.config.multiplier >= 1.0 {
            self.config.multiplier
        } else {
            1.0
        };
        let exp = i32::try_from(self.attempt).unwrap_or(i32::MAX);
        let raw = (base_secs * mult.powi(exp)).min(max_secs);

        let jitter_ratio = self.config.jitter_ratio.clamp(0.0, 0.9);
        let unit = random_unit_f64(); // [0.0, 1.0)
        let factor = 1.0 + jitter_ratio * (2.0 * unit - 1.0);
        let jittered_secs = (raw * factor).max(0.001);

        self.attempt = self.attempt.saturating_add(1);
        Some(Duration::from_secs_f64(jittered_secs))
    }
}

/// Generates a pseudo-random `f64` in `[0.0, 1.0)` without external dependencies.
fn random_unit_f64() -> f64 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(0x9E37_79B9_7F4A_7C15);
    let bits = hasher.finish();
    // Use top 53 bits for uniform IEEE-754 mantissa in [0.0, 1.0).
    let mantissa = bits >> 11;
    (mantissa as f64) / ((1_u64 << 53) as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exponential_backoff_growth_cap_and_reset() {
        let cfg = BackoffConfig {
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_millis(500),
            multiplier: 2.0,
            jitter_ratio: 0.25,
            max_retries: None,
        };
        let mut backoff = ExponentialBackoff::new(cfg);

        // Attempt 0: ~100ms +/- 25% -> [75ms, 125ms]
        let d0 = backoff.next_delay().expect("attempt 0");
        assert!(d0 >= Duration::from_millis(75) && d0 <= Duration::from_millis(125));
        assert_eq!(backoff.attempts(), 1);

        // Attempt 1: ~200ms +/- 25% -> [150ms, 250ms]
        let d1 = backoff.next_delay().expect("attempt 1");
        assert!(d1 >= Duration::from_millis(150) && d1 <= Duration::from_millis(250));

        // Attempt 2: ~400ms +/- 25% -> [300ms, 500ms]
        let d2 = backoff.next_delay().expect("attempt 2");
        assert!(d2 >= Duration::from_millis(300) && d2 <= Duration::from_millis(500));

        // Attempt 3+: capped at 500ms +/- 25% -> [375ms, 625ms]
        let d3 = backoff.next_delay().expect("attempt 3");
        assert!(d3 >= Duration::from_millis(375) && d3 <= Duration::from_millis(625));

        backoff.reset();
        assert_eq!(backoff.attempts(), 0);
        let d_after_reset = backoff.next_delay().expect("after reset");
        assert!(
            d_after_reset >= Duration::from_millis(75)
                && d_after_reset <= Duration::from_millis(125)
        );
    }

    #[test]
    fn test_exponential_backoff_max_retries() {
        let cfg = BackoffConfig::with_bounds(
            Duration::from_millis(10),
            Duration::from_millis(100),
            Some(2),
        );
        let mut backoff = ExponentialBackoff::new(cfg);
        assert!(backoff.next_delay().is_some());
        assert!(backoff.next_delay().is_some());
        assert!(backoff.next_delay().is_none());
        assert_eq!(backoff.attempts(), 2);

        backoff.reset();
        assert!(backoff.next_delay().is_some());
    }
}
