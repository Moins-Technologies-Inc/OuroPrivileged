//! System-owned confirmation age limits loaded through `ouro-config` `Trust::System` (N5, E16).

use std::time::Duration;

use ouro_config::fs::RealFs;
use ouro_config::{ConfigError, KeyPath, Layer, OpenOptions, Registry, Store, SystemRoot};

use super::MintError;

ouro_config::section! {
    /// System-owned confirmation age limits (`[privileged.confirm]`).
    pub(crate) struct ConfirmConfig in "privileged.confirm" (version = 1) {
        /// Maximum age of a `UserGesture` in milliseconds (clamped to `ConfirmLimits::MAX_GESTURE_MS`).
        gesture_max_age_ms: u32 = 5_000, range = 1..=4_294_967_295, reload = restart;
        /// Maximum age of a `Confirmed` token in milliseconds (clamped to `ConfirmLimits::MAX_TOKEN_MS`).
        token_max_age_ms: u32 = 60_000, range = 1..=4_294_967_295, reload = restart;
    }
}

/// System-owned age limits for gestures and confirmation tokens (CORE-009d, N5).
///
/// Built only via [`ConfirmLimits::load`] (or [`ConfirmLimits::load_from`] with a
/// `ouro_config::SystemRoot`), never from user layers or compiled defaults at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmLimits {
    gesture_max_age: Duration,
    token_max_age: Duration,
}

impl ConfirmLimits {
    /// Compiled ceiling for gesture age (5 seconds).
    pub const MAX_GESTURE_MS: u32 = 5_000;

    /// Compiled ceiling for token age (60 seconds).
    pub const MAX_TOKEN_MS: u32 = 60_000;

    /// Load `[privileged.confirm]` from `/etc/ouro/system.toml` and `/etc/ouro/privileged.toml`
    /// using `ouro_config::Trust::System` (fail closed, E16).
    ///
    /// Returns [`MintError::LimitsUntrusted`] if either file is missing, fails trust checks, fails
    /// to parse, or omits either key. Values above [`Self::MAX_GESTURE_MS`] or
    /// [`Self::MAX_TOKEN_MS`] are clamped with a warning log.
    ///
    /// ```no_run
    /// use ouro_privileged_client::confirm::ConfirmLimits;
    ///
    /// let limits = ConfirmLimits::load()?;
    /// assert!(limits.gesture_max_age().as_millis() <= u128::from(ConfirmLimits::MAX_GESTURE_MS));
    /// # Ok::<(), ouro_privileged_client::confirm::MintError>(())
    /// ```
    pub fn load() -> Result<Self, MintError> {
        let root = match SystemRoot::production(&RealFs) {
            Ok(root) => root,
            Err(err) => {
                log_config_error("privileged.confirm", &err);
                return Err(MintError::LimitsUntrusted);
            }
        };
        Self::load_from(root)
    }

    /// Load `[privileged.confirm]` from an explicit [`SystemRoot`].
    ///
    /// In production builds, the only constructible [`SystemRoot`] is
    /// [`SystemRoot::production`]; tests with dev-only `ouro-config/fixture-root` pass
    /// `SystemRoot::fixture`.
    #[doc(hidden)]
    pub fn load_from(root: SystemRoot) -> Result<Self, MintError> {
        let registry = match Registry::builder().with::<ConfirmConfig>().build() {
            Ok(reg) => reg,
            Err(err) => {
                log_config_error("privileged.confirm", &err);
                return Err(MintError::LimitsUntrusted);
            }
        };

        let opts = OpenOptions::system(ouro_config::app_name!("privileged"), root);
        let (store, _warnings) = match Store::open(&opts, &registry) {
            Ok(pair) => pair,
            Err(err) => {
                log_config_error("privileged.confirm", &err);
                return Err(MintError::LimitsUntrusted);
            }
        };

        // Owner decision 5: both keys must be explicitly present in a system layer
        // (never silently filled from compiled defaults).
        for key in [
            "privileged.confirm.gesture_max_age_ms",
            "privileged.confirm.token_max_age_ms",
        ] {
            let path = match KeyPath::parse(key) {
                Ok(p) => p,
                Err(err) => {
                    log_config_error(key, &err);
                    return Err(MintError::LimitsUntrusted);
                }
            };
            let explanation = match store.explain(&path) {
                Ok(exp) => exp,
                Err(err) => {
                    log_config_error(key, &err);
                    return Err(MintError::LimitsUntrusted);
                }
            };
            let Some(winner) = explanation.winner else {
                tracing::error!(
                    target: "ouro_privileged_client",
                    key,
                    reason = "missing_key",
                    "required system confirmation limit key is missing"
                );
                return Err(MintError::LimitsUntrusted);
            };
            if winner.layer == Layer::Defaults {
                tracing::error!(
                    target: "ouro_privileged_client",
                    key,
                    reason = "missing_system_key",
                    "required system confirmation limit key not set in /etc/ouro/privileged.toml"
                );
                return Err(MintError::LimitsUntrusted);
            }
        }

        let cfg = match store.get::<ConfirmConfig>() {
            Ok(c) => c,
            Err(err) => {
                log_config_error("privileged.confirm", &err);
                return Err(MintError::LimitsUntrusted);
            }
        };

        let raw_gesture = *cfg.gesture_max_age_ms();
        let gesture_ms = if raw_gesture > Self::MAX_GESTURE_MS {
            tracing::warn!(
                target: "ouro_privileged_client",
                key = "privileged.confirm.gesture_max_age_ms",
                configured_ms = raw_gesture,
                clamped_ms = Self::MAX_GESTURE_MS,
                "clamping gesture_max_age_ms to compiled maximum"
            );
            Self::MAX_GESTURE_MS
        } else {
            raw_gesture
        };

        let raw_token = *cfg.token_max_age_ms();
        let token_ms = if raw_token > Self::MAX_TOKEN_MS {
            tracing::warn!(
                target: "ouro_privileged_client",
                key = "privileged.confirm.token_max_age_ms",
                configured_ms = raw_token,
                clamped_ms = Self::MAX_TOKEN_MS,
                "clamping token_max_age_ms to compiled maximum"
            );
            Self::MAX_TOKEN_MS
        } else {
            raw_token
        };

        Ok(Self {
            gesture_max_age: Duration::from_millis(u64::from(gesture_ms)),
            token_max_age: Duration::from_millis(u64::from(token_ms)),
        })
    }

    /// Return stricter limits taking the component-wise minimum with `self` (R4-4).
    ///
    /// Never loosens an already-loaded limit. Disallowed outside `tests/` via `clippy.toml`.
    #[doc(hidden)]
    #[must_use]
    pub fn tighten(self, gesture_ms: u32, token_ms: u32) -> Self {
        let g = Duration::from_millis(u64::from(gesture_ms.min(Self::MAX_GESTURE_MS)));
        let t = Duration::from_millis(u64::from(token_ms.min(Self::MAX_TOKEN_MS)));
        Self {
            gesture_max_age: self.gesture_max_age.min(g),
            token_max_age: self.token_max_age.min(t),
        }
    }

    /// Maximum allowed age of a [`super::UserGesture`].
    #[must_use]
    pub const fn gesture_max_age(&self) -> Duration {
        self.gesture_max_age
    }

    /// Maximum allowed age of a [`super::Confirmed`] token.
    #[must_use]
    pub const fn token_max_age(&self) -> Duration {
        self.token_max_age
    }

    #[cfg(test)]
    pub(super) const fn for_unit_tests(gesture_max_age: Duration, token_max_age: Duration) -> Self {
        Self {
            gesture_max_age,
            token_max_age,
        }
    }
}

/// Log a `ConfigError` by error variant and rule/key only — NEVER with `Display`
/// (CORE-003 consumer obligation 3, CORE-009d).
fn log_config_error(key: &'static str, err: &ConfigError) {
    let kind = match err {
        ConfigError::Untrusted { rule, .. } => {
            tracing::error!(
                target: "ouro_privileged_client",
                key,
                error_variant = "Untrusted",
                trust_rule = ?rule,
                "failed to load system confirmation limits"
            );
            return;
        }
        ConfigError::Io { .. } => "Io",
        ConfigError::Fs { .. } => "Fs",
        ConfigError::Parse { .. } => "Parse",
        ConfigError::Validation { .. } => "Validation",
        ConfigError::InvalidKeyPath { .. } => "InvalidKeyPath",
        ConfigError::MissingLayerTarget { .. } => "MissingLayerTarget",
        _ => "Other",
    };
    tracing::error!(
        target: "ouro_privileged_client",
        key,
        error_variant = kind,
        "failed to load system confirmation limits"
    );
}
