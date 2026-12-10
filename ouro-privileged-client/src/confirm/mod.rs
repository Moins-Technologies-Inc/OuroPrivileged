//! R19 confirmation mint contract (`UserGesture`, `ConfirmLimits`, `Confirmed<T>`,
//! `ConfirmedIntent`, `MintError`; CORE-009d).

mod limits;

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::time::Instant;

use ouro_ipc::{Origin, current_origin};
use thiserror::Error;

use crate::wire::{ConfirmRule, PlanReply};

pub use limits::ConfirmLimits;

const MAX_TTY_LINE_BYTES: usize = 512;

/// Kind of confirmation gesture produced by a confirmation surface or `/dev/tty`.
///
/// ```
/// use ouro_privileged_client::confirm::GestureKind;
///
/// assert_ne!(GestureKind::Click, GestureKind::Phrase);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GestureKind {
    /// Explicit button click in a confirmation surface.
    Click,
    /// Typed confirmation phrase in a confirmation surface.
    Phrase,
    /// Line read directly from `/dev/tty`.
    Tty,
}

/// Unforgeable user confirmation gesture (no `Clone`, `Copy`, `Default`, or serde).
///
/// Created only via [`UserGesture::from_tty`] or (in ledger-listed confirmation surfaces only)
/// [`UserGesture::from_surface`].
#[derive(Debug)]
pub struct UserGesture {
    kind: GestureKind,
    typed: Option<String>,
    root_shell_ack: bool,
    created: Instant,
}

impl UserGesture {
    /// Read one confirmation line directly from `/dev/tty` (never stdin).
    ///
    /// Refuses with [`MintError::NotLocal`] under `Origin::Forwarded` or `Origin::Module`, and
    /// [`MintError::NoTty`] when no controlling terminal is attached.
    ///
    /// Disallowed outside `ouro-management`'s `priv_cli/confirm.rs` and `tests/` via `clippy.toml`.
    pub fn from_tty(prompt: &str) -> Result<Self, MintError> {
        check_origin(current_origin())?;

        let mut tty_write = match OpenOptions::new().read(true).write(true).open("/dev/tty") {
            Ok(f) => f,
            Err(err) => {
                tracing::debug!(
                    target: "ouro_privileged_client",
                    error_kind = ?err.kind(),
                    "failed to open /dev/tty for confirmation"
                );
                return Err(MintError::NoTty);
            }
        };
        if let Err(err) = tty_write
            .write_all(prompt.as_bytes())
            .and_then(|()| tty_write.flush())
        {
            tracing::debug!(
                target: "ouro_privileged_client",
                error_kind = ?err.kind(),
                "failed to write confirmation prompt to /dev/tty"
            );
            return Err(MintError::NoTty);
        }

        let mut reader = BufReader::new(tty_write);
        let mut buf = Vec::new();
        let mut limited = reader.by_ref().take(MAX_TTY_LINE_BYTES as u64);
        let n = match limited.read_until(b'\n', &mut buf) {
            Ok(n) => n,
            Err(err) => {
                tracing::debug!(
                    target: "ouro_privileged_client",
                    error_kind = ?err.kind(),
                    "failed to read confirmation line from /dev/tty"
                );
                return Err(MintError::NoTty);
            }
        };
        if n == 0 {
            return Err(MintError::NoTty);
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        let line = match String::from_utf8(buf) {
            Ok(s) => s,
            Err(err) => {
                tracing::debug!(
                    target: "ouro_privileged_client",
                    valid_up_to = err.utf8_error().valid_up_to(),
                    "non-UTF-8 confirmation input on /dev/tty"
                );
                return Err(MintError::PhraseMismatch);
            }
        };

        Ok(Self {
            kind: GestureKind::Tty,
            typed: Some(line),
            root_shell_ack: false,
            created: Instant::now(),
        })
    }

    /// Create a gesture from a ledger-listed confirmation surface (`ouro-ui`, `ouro-management`).
    ///
    /// Refuses with [`MintError::NotLocal`] under `Origin::Forwarded` or `Origin::Module`.
    /// Disallowed outside listed confirmation surfaces and `tests/` via `clippy.toml`.
    #[doc(hidden)]
    pub fn from_surface(
        kind: GestureKind,
        typed: Option<String>,
        root_shell_ack: bool,
    ) -> Result<Self, MintError> {
        check_origin(current_origin())?;
        Ok(Self {
            kind,
            typed,
            root_shell_ack,
            created: Instant::now(),
        })
    }
}

/// Confirmation requirement decided by a [`ConfirmTarget`], never by the minter (N2).
///
/// ```
/// use ouro_privileged_client::confirm::Requirement;
///
/// assert_eq!(Requirement::Click, Requirement::Click);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requirement {
    /// Any explicit confirmation gesture suffices.
    Click,
    /// A `Phrase` or `Tty` gesture with the exact `expected` string (and optional ack).
    Phrase {
        /// Exact phrase the user must type.
        expected: String,
        /// Whether a root-shell acknowledgement is also required.
        root_shell_ack: bool,
    },
}

/// Confirmation strength satisfied by a [`Confirmed`] token (`Phrase > Click`).
///
/// ```
/// use ouro_privileged_client::confirm::Strength;
///
/// assert!(Strength::Phrase > Strength::Click);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    /// Click-level confirmation.
    Click,
    /// Typed-phrase or TTY confirmation.
    Phrase,
}

/// Action target whose confirmation requirement is fixed by the target itself (N2).
pub trait ConfirmTarget: PartialEq {
    /// Return the confirmation [`Requirement`] demanded by this target.
    fn requirement(&self) -> Requirement;
}

/// Target whose click-level confirmation may be converted into a [`ConfirmedIntent`] for the
/// matching helper plan (`power-plan`, `snapshots` create, `unit-control`; N3).
pub trait ClickTarget: ConfirmTarget {
    /// Return `true` iff `plan` describes the exact action represented by `self`.
    fn matches_plan(&self, plan: &PlanReply) -> bool;
}

/// Single-use, non-cloneable, non-serialisable confirmation token bound to target `T` (CORE-009d).
#[derive(Debug)]
pub struct Confirmed<T> {
    target: T,
    met: Strength,
    minted: Instant,
    confirmation_text: String,
}

impl<T: ConfirmTarget> Confirmed<T> {
    /// Mint a confirmation token for `target` from a fresh [`UserGesture`].
    ///
    /// The required strength is decided solely by `target.requirement()`. Refuses non-local
    /// origins (`NotLocal`), expired gestures (`StaleGesture`), insufficient strength
    /// (`GestureTooWeak`), phrase mismatches (`PhraseMismatch`), and missing acknowledgements
    /// (`RootShellNotAcknowledged`).
    pub fn mint(
        target: T,
        gesture: UserGesture,
        limits: &ConfirmLimits,
    ) -> Result<Self, MintError> {
        check_origin(current_origin())?;
        if gesture.created.elapsed() > limits.gesture_max_age() {
            return Err(MintError::StaleGesture);
        }

        let (met, confirmation_text) = match target.requirement() {
            Requirement::Click => {
                let met = match gesture.kind {
                    GestureKind::Click => Strength::Click,
                    GestureKind::Phrase | GestureKind::Tty => Strength::Phrase,
                };
                (met, String::new())
            }
            Requirement::Phrase {
                expected,
                root_shell_ack,
            } => match gesture.kind {
                GestureKind::Click => return Err(MintError::GestureTooWeak),
                GestureKind::Phrase | GestureKind::Tty => {
                    if gesture.typed.as_deref() != Some(expected.as_str()) {
                        return Err(MintError::PhraseMismatch);
                    }
                    if root_shell_ack && !gesture.root_shell_ack {
                        return Err(MintError::RootShellNotAcknowledged);
                    }
                    (Strength::Phrase, expected)
                }
            },
        };

        Ok(Self {
            target,
            met,
            minted: gesture.created,
            confirmation_text,
        })
    }

    /// Verify that this token is fresh, matches `expected`, and satisfies `expected`'s strength.
    ///
    /// Does not consume the token.
    pub fn check(&self, expected: &T, limits: &ConfirmLimits) -> Result<(), MintError> {
        if self.minted.elapsed() > limits.token_max_age() {
            return Err(MintError::StaleToken);
        }
        if &self.target != expected {
            return Err(MintError::TargetMismatch);
        }
        let needed = requirement_strength(&expected.requirement());
        if self.met < needed {
            return Err(MintError::GestureTooWeak);
        }
        Ok(())
    }

    /// Borrow the target bound to this token.
    #[must_use]
    pub fn target(&self) -> &T {
        &self.target
    }

    /// Return the confirmation [`Strength`] satisfied when this token was minted.
    #[must_use]
    pub const fn strength(&self) -> Strength {
        self.met
    }
}

impl<T: ClickTarget> Confirmed<T> {
    /// Convert a click-eligible token into a [`ConfirmedIntent`] for `plan` (N3).
    ///
    /// Consumes `self`, verifies local origin, token age, that both `self.target` and `plan`
    /// require `Click` (`NotClickEligible`), and that `self.target.matches_plan(plan)`
    /// (`TargetMismatch`). Preserves the original gesture timestamp so conversion never extends
    /// the token's lifetime.
    pub fn into_plan_intent(
        self,
        plan: &PlanReply,
        limits: &ConfirmLimits,
    ) -> Result<ConfirmedIntent, MintError> {
        check_origin(current_origin())?;
        if self.minted.elapsed() > limits.token_max_age() {
            return Err(MintError::StaleToken);
        }
        if !matches!(self.target.requirement(), Requirement::Click)
            || !matches!(plan.confirm(), ConfirmRule::Click)
        {
            return Err(MintError::NotClickEligible);
        }
        if !self.target.matches_plan(plan) {
            return Err(MintError::TargetMismatch);
        }
        Ok(Confirmed {
            target: PlanTarget::from_plan(plan),
            met: self.met,
            minted: self.minted,
            confirmation_text: String::new(),
        })
    }
}

/// Helper plan target bound into a [`ConfirmedIntent`] (never implements [`ClickTarget`]).
#[derive(Debug, PartialEq, Eq)]
pub struct PlanTarget {
    plan_id: String,
    digest: String,
    confirm: ConfirmRule,
    op_count: u64,
    action_timeout_s: u64,
}

impl PlanTarget {
    fn from_plan(plan: &PlanReply) -> Self {
        Self {
            plan_id: plan.plan_id().to_owned(),
            digest: plan.digest().to_owned(),
            confirm: plan.confirm().clone(),
            op_count: plan.op_count(),
            action_timeout_s: plan.action_timeout_s(),
        }
    }

    /// Plan identifier bound to this target.
    #[must_use]
    pub fn plan_id(&self) -> &str {
        &self.plan_id
    }

    /// Plan digest bound to this target.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Number of operations reported in the plan.
    #[must_use]
    pub const fn op_count(&self) -> u64 {
        self.op_count
    }

    /// Per-action timeout in seconds reported in the plan.
    #[must_use]
    pub const fn action_timeout_s(&self) -> u64 {
        self.action_timeout_s
    }
}

impl ConfirmTarget for PlanTarget {
    fn requirement(&self) -> Requirement {
        match &self.confirm {
            ConfirmRule::Click => Requirement::Click,
            ConfirmRule::Phrase {
                expected,
                root_shell_ack,
            } => Requirement::Phrase {
                expected: expected.clone(),
                root_shell_ack: *root_shell_ack,
            },
        }
    }
}

/// Confirmed intent ready to be consumed by `Client::apply` (CORE-009d).
///
/// [`PlanTarget`] does not implement [`ClickTarget`], so an intent can never be re-bound.
pub type ConfirmedIntent = Confirmed<PlanTarget>;

impl ConfirmedIntent {
    /// Mint a [`ConfirmedIntent`] directly for `plan` from a fresh [`UserGesture`].
    pub fn for_plan(
        plan: &PlanReply,
        gesture: UserGesture,
        limits: &ConfirmLimits,
    ) -> Result<Self, MintError> {
        Self::mint(PlanTarget::from_plan(plan), gesture, limits)
    }

    /// Verify that this intent matches `plan`'s id and digest and has not expired (R4-6).
    ///
    /// Does not consume the intent.
    pub fn check_plan(&self, plan: &PlanReply, limits: &ConfirmLimits) -> Result<(), MintError> {
        if self.minted.elapsed() > limits.token_max_age() {
            return Err(MintError::StaleToken);
        }
        if self.target.plan_id != plan.plan_id() || self.target.digest != plan.digest() {
            return Err(MintError::TargetMismatch);
        }
        let needed = match plan.confirm() {
            ConfirmRule::Click => Strength::Click,
            ConfirmRule::Phrase { .. } => Strength::Phrase,
        };
        if self.met < needed {
            return Err(MintError::GestureTooWeak);
        }
        Ok(())
    }

    /// Confirmation phrase text carried to `Privileged1.Apply` (empty for `Click` plans).
    #[must_use]
    pub fn confirmation_text(&self) -> &str {
        &self.confirmation_text
    }
}

/// Expected-outcome errors returned by the R19 confirmation mint contract (CORE-009d).
///
/// All variants are expected outcomes declared in `discipline.toml` (no `Trace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MintError {
    /// Minting or gesture capture was attempted under a non-local [`Origin`].
    #[error("confirmation refused under non-local origin ({0:?})")]
    NotLocal(Origin),
    /// Controlling terminal `/dev/tty` was unavailable.
    #[error("no controlling terminal (/dev/tty) available")]
    NoTty,
    /// Gesture exceeded `privileged.confirm.gesture_max_age_ms`.
    #[error("confirmation gesture expired")]
    StaleGesture,
    /// Token exceeded `privileged.confirm.token_max_age_ms`.
    #[error("confirmation token expired")]
    StaleToken,
    /// Typed phrase did not match the target's required phrase.
    #[error("confirmation phrase did not match")]
    PhraseMismatch,
    /// Required root-shell acknowledgement was not confirmed.
    #[error("root-shell acknowledgement required")]
    RootShellNotAcknowledged,
    /// Gesture strength was weaker than the target's requirement.
    #[error("confirmation gesture too weak for target")]
    GestureTooWeak,
    /// Target or plan is not click-eligible for `into_plan_intent`.
    #[error("target or plan is not click-eligible")]
    NotClickEligible,
    /// Token target does not match the expected target or plan.
    #[error("confirmation token target mismatch")]
    TargetMismatch,
    /// System confirmation limits could not be loaded securely (E16).
    #[error("system confirmation limits untrusted or missing")]
    LimitsUntrusted,
}

fn check_origin(origin: Origin) -> Result<(), MintError> {
    if origin == Origin::Local {
        Ok(())
    } else {
        Err(MintError::NotLocal(origin))
    }
}

const fn requirement_strength(req: &Requirement) -> Strength {
    match req {
        Requirement::Click => Strength::Click,
        Requirement::Phrase { .. } => Strength::Phrase,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_origin_accepts_local_and_refuses_forwarded_and_module() {
        assert_eq!(check_origin(Origin::Local), Ok(()));
        assert_eq!(
            check_origin(Origin::Forwarded),
            Err(MintError::NotLocal(Origin::Forwarded))
        );
        assert_eq!(
            check_origin(Origin::Module),
            Err(MintError::NotLocal(Origin::Module))
        );
    }

    #[test]
    fn check_plan_rejects_same_plan_id_with_different_digest() {
        use std::collections::BTreeMap;
        use std::time::Duration;

        use crate::wire::{PlanReplyWire, RiskTier};

        let make_plan = |digest: &str| {
            PlanReply::from_wire(PlanReplyWire {
                recipe: "power-plan".to_owned(),
                params: BTreeMap::new(),
                plan_id: "same-plan-id".to_owned(),
                digest: digest.to_owned(),
                confirm: ConfirmRule::Click,
                tier: RiskTier::Low,
                command: None,
                op_count: 1,
                action_timeout_s: 30,
                raw_plan: BTreeMap::new(),
            })
        };

        let plan_a = make_plan("digest-a");
        let plan_b = make_plan("digest-b");
        let limits = ConfirmLimits::for_unit_tests(Duration::from_secs(5), Duration::from_secs(60));
        let g = UserGesture {
            kind: GestureKind::Click,
            typed: None,
            root_shell_ack: false,
            created: Instant::now(),
        };
        let intent = ConfirmedIntent::for_plan(&plan_a, g, &limits).expect("intent");
        assert_eq!(intent.check_plan(&plan_a, &limits), Ok(()));
        assert_eq!(
            intent.check_plan(&plan_b, &limits),
            Err(MintError::TargetMismatch)
        );
    }
}
