//! Synchronous D-Bus client for `tech.moins.Ouro.Privileged1` (CORE-009d, CORE-009h).

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use ouro_ipc::{
    Activation, Bus, CallOpts, CallTimeout, Event, IpcError, Match, ServiceUnknownReason, SubOpts,
    Target, r19,
};
use ouro_runtime::error::Trace;
use thiserror::Error;
use zbus::OwnedVariant;

use crate::codec::{decode_variant_map, encode_param_map};
use crate::confirm::{ConfirmLimits, ConfirmedIntent, MintError};
use crate::wire::{
    ConfirmRule, JobState, JobStatus, PRIVILEGED_BUS_NAME, PRIVILEGED_IFACE, PRIVILEGED_PATH,
    ParamValue, PlanReply, PlanReplyWire, Privileged1Error, ProgressEvent, READ_ONLY_MEMBERS,
    RecipeInfoWire, RiskTier, TxSummaryWire,
};

const MAX_JOB_WAIT_SECS: u64 = 86_400;

const DBUS_DEST: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_IFACE: &str = "org.freedesktop.DBus";

const PRIVILEGED_TARGET: Target<'static> = Target {
    dest: PRIVILEGED_BUS_NAME,
    path: PRIVILEGED_PATH,
    iface: PRIVILEGED_IFACE,
    what: "privileged",
};

const DBUS_TARGET: Target<'static> = Target {
    dest: DBUS_DEST,
    path: DBUS_PATH,
    iface: DBUS_IFACE,
    what: "privileged",
};

/// Whether a read-only [`Client`] call may explicitly start the privileged helper on
/// `ServiceUnknown` (CORE-009d, B14-N2).
///
/// ```
/// use ouro_privileged_client::Start;
///
/// assert_ne!(Start::UserAction, Start::Never);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Explicit user action (opening a privileged page, pressing Plan, CLI command):
    /// allows calling [`Client::ensure_started`] on `ServiceUnknown`.
    UserAction,
    /// Background read or tokenless pre-check: returns [`ClientError::NotRunning`] without
    /// activating the helper.
    Never,
}

/// Client-side timeouts and read-only retry counts (`privileged.client.*`; CORE-009h).
///
/// ```
/// use ouro_privileged_client::ClientConfig;
///
/// let cfg = ClientConfig::default();
/// assert_eq!(cfg.plan_timeout_ms, 15_000);
/// assert_eq!(cfg.start_retries, 1);
/// assert_eq!(cfg.read_retries, 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientConfig {
    /// Timeout for `Plan` and `PlanRollback` calls in milliseconds (default `15_000`).
    pub plan_timeout_ms: u32,
    /// Retries of read-only members after `ensure_started` on `ServiceUnknown` (default `1`).
    pub start_retries: u8,
    /// Retries of read-only members on `Timeout` (default `1`).
    pub read_retries: u8,
    /// Interactive polkit dialog bound in milliseconds (default `300_000`).
    ///
    /// Callers populate this from `*ipc_cfg.interactive_timeout_ms()` so the apply wait deadline
    /// matches the configured IPC interactive timeout.
    pub interactive_timeout_ms: u32,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            plan_timeout_ms: 15_000,
            start_retries: 1,
            read_retries: 1,
            interactive_timeout_ms: 300_000,
        }
    }
}

/// Typed errors returned by [`Client`] operations (CORE-009h, Q2).
///
/// Expected outcomes (`Helper`, `NotRunning`, `Mint`) are declared in `discipline.toml` and carry
/// no [`Trace`]. Failure variants (`Transport`, `R19Conflict`, `Protocol`) carry [`Trace`].
#[derive(Debug, Error)]
pub enum ClientError {
    /// Helper returned a typed `tech.moins.Ouro.Privileged1.Error.*` reply.
    #[error("privileged helper refused: {0}")]
    Helper(#[from] Privileged1Error),
    /// Helper is not running and activation was not permitted (`Start::Never` or acting call).
    #[error("privileged helper is not running")]
    NotRunning,
    /// Confirmation token failed local validation before sending `Apply`.
    #[error("confirmation check failed: {0}")]
    Mint(#[from] MintError),
    /// Conflicting R19 read-only allow-list was already registered for `PRIVILEGED_BUS_NAME`.
    #[error("R19 allow-list conflict for privileged helper")]
    R19Conflict {
        /// Creation-site trace.
        trace: Trace,
    },
    /// Underlying D-Bus transport or IPC error.
    #[error("privileged IPC error: {source}")]
    Transport {
        /// Underlying `ouro-ipc` error.
        #[source]
        source: IpcError,
        /// Creation-site trace.
        trace: Trace,
    },
    /// Helper returned a malformed or unrecognised wire payload.
    #[error("privileged protocol error: {detail}")]
    Protocol {
        /// Static description of the wire mismatch.
        detail: &'static str,
        /// Creation-site trace.
        trace: Trace,
    },
}

/// Synchronous D-Bus client for `tech.moins.Ouro.Privileged1` (CORE-009d).
///
/// Constructing the first [`Client`] in a process registers [`READ_ONLY_MEMBERS`] with
/// `ouro_ipc::r19::register` via a process-wide [`OnceLock`].
#[derive(Clone)]
pub struct Client {
    bus: Bus,
    config: ClientConfig,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Create a new [`Client`] over `bus` and register [`READ_ONLY_MEMBERS`] with R19 (F17).
    ///
    /// Fails with [`ClientError::R19Conflict`] if a different allow-list was already registered
    /// for [`PRIVILEGED_BUS_NAME`].
    pub fn new(bus: Bus, config: ClientConfig) -> Result<Self, ClientError> {
        ensure_r19_registered()?;
        Ok(Self { bus, config })
    }

    /// Explicitly activate `tech.moins.Ouro.Privileged` for an explicit user action (R7, F1).
    ///
    /// Never retried automatically (E15).
    pub fn ensure_started(&self) -> Result<(), ClientError> {
        self.bus
            .start_service(
                PRIVILEGED_BUS_NAME,
                Activation::UserRequested,
                "privileged helper",
            )
            .map_err(map_ipc_error)
    }

    /// Call `Privileged1.Recipes()` (read-only).
    pub fn recipes(&self, start: Start) -> Result<Vec<RecipeInfoWire>, ClientError> {
        type RawRecipe = (String, String, u32, HashMap<String, OwnedVariant>);
        let raw: Vec<RawRecipe> = self.call_read("Recipes", &(), CallOpts::DEFAULT, start)?;
        Ok(raw
            .into_iter()
            .map(|(id, title, risk, info)| RecipeInfoWire {
                id,
                title,
                risk,
                info: decode_variant_map(info),
            })
            .collect())
    }

    /// Call `Privileged1.Status(recipe, params)` (read-only, `Probes::NotProbed`).
    pub fn status(
        &self,
        recipe: &str,
        params: &BTreeMap<String, ParamValue>,
        start: Start,
    ) -> Result<BTreeMap<String, ParamValue>, ClientError> {
        let encoded = encode_param_map(params);
        let raw: HashMap<String, OwnedVariant> =
            self.call_read("Status", &(recipe, encoded), CallOpts::DEFAULT, start)?;
        Ok(decode_variant_map(raw))
    }

    /// Call `Privileged1.Plan(recipe, params)` (read-only, bounded by `plan_timeout_ms`).
    pub fn plan(
        &self,
        recipe: &str,
        params: &BTreeMap<String, ParamValue>,
        start: Start,
    ) -> Result<PlanReply, ClientError> {
        let encoded = encode_param_map(params);
        let opts = CallOpts {
            timeout: CallTimeout::Ms(self.config.plan_timeout_ms),
            interactive_auth: false,
        };
        let (plan_id, digest, confirm_raw, plan_raw): (
            String,
            String,
            HashMap<String, OwnedVariant>,
            HashMap<String, OwnedVariant>,
        ) = self.call_read("Plan", &(recipe, encoded), opts, start)?;
        decode_plan_reply(
            recipe.to_owned(),
            params.clone(),
            plan_id,
            digest,
            confirm_raw,
            plan_raw,
        )
    }

    /// Call `Privileged1.PlanRollback(tx_id, { resolve })` (read-only, bounded by
    /// `plan_timeout_ms`).
    pub fn plan_rollback(
        &self,
        tx_id: &str,
        resolve: bool,
        start: Start,
    ) -> Result<PlanReply, ClientError> {
        let mut options = BTreeMap::new();
        options.insert("resolve".to_owned(), ParamValue::Bool(resolve));
        let encoded = encode_param_map(&options);
        let opts = CallOpts {
            timeout: CallTimeout::Ms(self.config.plan_timeout_ms),
            interactive_auth: false,
        };
        let (plan_id, digest, confirm_raw, plan_raw): (
            String,
            String,
            HashMap<String, OwnedVariant>,
            HashMap<String, OwnedVariant>,
        ) = self.call_read("PlanRollback", &(tx_id, encoded), opts, start)?;
        decode_plan_reply(
            "rollback".to_owned(),
            options,
            plan_id,
            digest,
            confirm_raw,
            plan_raw,
        )
    }

    /// Call `Privileged1.Query(recipe, params)` (read-only root query).
    pub fn query(
        &self,
        recipe: &str,
        params: &BTreeMap<String, ParamValue>,
        start: Start,
    ) -> Result<BTreeMap<String, ParamValue>, ClientError> {
        let encoded = encode_param_map(params);
        let raw: HashMap<String, OwnedVariant> =
            self.call_read("Query", &(recipe, encoded), CallOpts::DEFAULT, start)?;
        Ok(decode_variant_map(raw))
    }

    /// Call `Privileged1.Job(job_id)` (read-only job status poll).
    pub fn job(&self, job_id: &str, start: Start) -> Result<JobStatus, ClientError> {
        let (state_raw, tx_id, outcome, report_raw): (
            String,
            String,
            String,
            HashMap<String, OwnedVariant>,
        ) = self.call_read("Job", &(job_id,), CallOpts::DEFAULT, start)?;
        let Some(state) = JobState::from_wire(&state_raw) else {
            return Err(ClientError::Protocol {
                detail: "unrecognised Job state",
                trace: Trace::capture(),
            });
        };
        Ok(JobStatus {
            state,
            tx_id,
            outcome,
            report: decode_variant_map(report_raw),
        })
    }

    /// Call `Privileged1.Transactions()` (read-only).
    pub fn transactions(&self, start: Start) -> Result<Vec<TxSummaryWire>, ClientError> {
        type RawTx = (String, String, String, HashMap<String, OwnedVariant>);
        let raw: Vec<RawTx> = self.call_read("Transactions", &(), CallOpts::DEFAULT, start)?;
        Ok(raw
            .into_iter()
            .map(|(tx_id, recipe, outcome, info)| TxSummaryWire {
                tx_id,
                recipe,
                outcome,
                info: decode_variant_map(info),
            })
            .collect())
    }

    /// Call `Privileged1.Transaction(tx_id)` (read-only).
    pub fn transaction(
        &self,
        tx_id: &str,
        start: Start,
    ) -> Result<BTreeMap<String, ParamValue>, ClientError> {
        let raw: HashMap<String, OwnedVariant> =
            self.call_read("Transaction", &(tx_id,), CallOpts::DEFAULT, start)?;
        Ok(decode_variant_map(raw))
    }

    /// Call `Privileged1.Pending()` (read-only).
    pub fn pending(&self, start: Start) -> Result<Vec<TxSummaryWire>, ClientError> {
        type RawTx = (String, String, String, HashMap<String, OwnedVariant>);
        let raw: Vec<RawTx> = self.call_read("Pending", &(), CallOpts::DEFAULT, start)?;
        Ok(raw
            .into_iter()
            .map(|(tx_id, recipe, outcome, info)| TxSummaryWire {
                tx_id,
                recipe,
                outcome,
                info: decode_variant_map(info),
            })
            .collect())
    }

    /// Call `Privileged1.CancelJob(job_id)` (acting call: NEVER retried, E15).
    pub fn cancel_job(&self, job_id: &str) -> Result<(), ClientError> {
        self.bus
            .call(
                &PRIVILEGED_TARGET,
                "CancelJob",
                &(job_id,),
                CallOpts::DEFAULT,
            )
            .map_err(map_ipc_error)
    }

    /// Execute a confirmed plan via `Privileged1.Apply` and wait until the job finishes
    /// (CORE-009d, E15, F8).
    ///
    /// - Consumes `intent` by value (single use) and refuses stale intents with
    ///   [`ClientError::Mint`] (`MintError::StaleToken`) before any D-Bus call.
    /// - Subscribes to `Progress` and `JobFinished` from the helper's unique name **before**
    ///   sending `Apply`.
    /// - Sends `Apply` with `ALLOW_INTERACTIVE_AUTH | NO_AUTO_START` and NEVER retries it.
    /// - Polls `Job(job_id)` immediately after sending (covers signals racing the subscribe),
    ///   after any reconnect/resync, and once more if the overall deadline expires.
    pub fn apply(
        &self,
        intent: ConfirmedIntent,
        limits: &ConfirmLimits,
        mut on_progress: impl FnMut(ProgressEvent),
    ) -> Result<JobStatus, ClientError> {
        intent.check(intent.target(), limits)?;

        // Resolve the helper's current unique name without activating it.
        let helper_unique: String = self
            .bus
            .call(
                &DBUS_TARGET,
                "GetNameOwner",
                &(PRIVILEGED_BUS_NAME,),
                CallOpts::DEFAULT,
            )
            .map_err(|err| match err {
                IpcError::ServiceUnknown { .. } => ClientError::NotRunning,
                other => map_ipc_error(other),
            })?;

        // Subscribe to Progress / JobFinished BEFORE sending Apply.
        let sub = self
            .bus
            .subscribe(
                Match::signal()
                    .sender(&helper_unique)
                    .path(PRIVILEGED_PATH)
                    .interface(PRIVILEGED_IFACE),
                SubOpts {
                    queue_capacity: None,
                    what: "privileged",
                },
            )
            .map_err(map_ipc_error)?;

        let apply_opts = CallOpts {
            timeout: CallTimeout::Method,
            interactive_auth: true,
        };
        let empty_options: HashMap<String, OwnedVariant> = HashMap::new();
        let job_id: String = self
            .bus
            .call(
                &PRIVILEGED_TARGET,
                "Apply",
                &(
                    intent.target().plan_id(),
                    intent.target().digest(),
                    intent.confirmation_text(),
                    empty_options,
                ),
                apply_opts,
            )
            .map_err(map_ipc_error)?;

        // Poll Job(job_id) once immediately after Apply to cover a signal that raced subscribe.
        let initial = self.job(&job_id, Start::Never)?;
        if initial.state.is_terminal() {
            return Ok(initial);
        }

        let deadline = compute_apply_deadline(
            Instant::now(),
            self.config.interactive_timeout_ms,
            intent.target().op_count(),
            intent.target().action_timeout_s(),
        )?;

        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                // One final poll on expiry before reporting timeout (CORE-009d).
                let final_poll = self.job(&job_id, Start::Never)?;
                if final_poll.state.is_terminal() {
                    return Ok(final_poll);
                }
                return Err(ClientError::Transport {
                    source: IpcError::Timeout { what: "privileged" },
                    trace: Trace::capture(),
                });
            };

            match sub.recv_timeout(remaining).map_err(map_ipc_error)? {
                Some(Event::Signal(msg)) => {
                    let member = msg
                        .header()
                        .member()
                        .map(|m| m.as_str().to_owned())
                        .unwrap_or_default();
                    if member == "Progress" {
                        if let Ok((jid, step, total, phase)) =
                            msg.body().deserialize::<(String, u32, u32, String)>()
                            && jid == job_id
                        {
                            on_progress(ProgressEvent {
                                job_id: jid,
                                step,
                                total,
                                phase,
                            });
                        }
                    } else if member == "JobFinished"
                        && let Ok((jid, tx_id, outcome, report_raw)) = msg.body().deserialize::<(
                            String,
                            String,
                            String,
                            HashMap<String, OwnedVariant>,
                        )>(
                        )
                        && jid == job_id
                    {
                        return Ok(JobStatus {
                            state: JobState::Finished,
                            tx_id,
                            outcome,
                            report: decode_variant_map(report_raw),
                        });
                    }
                }
                Some(Event::Reconnected | Event::Resync { .. }) => {
                    let polled = self.job(&job_id, Start::Never)?;
                    if polled.state.is_terminal() {
                        return Ok(polled);
                    }
                }
                Some(_) => {}
                None => {
                    let final_poll = self.job(&job_id, Start::Never)?;
                    if final_poll.state.is_terminal() {
                        return Ok(final_poll);
                    }
                    return Err(ClientError::Transport {
                        source: IpcError::Timeout { what: "privileged" },
                        trace: Trace::capture(),
                    });
                }
            }
        }
    }

    fn call_read<B, R>(
        &self,
        method: &str,
        body: &B,
        opts: CallOpts,
        start: Start,
    ) -> Result<R, ClientError>
    where
        B: serde::Serialize + zbus::Type + Sync,
        R: serde::de::DeserializeOwned + zbus::Type + Send + 'static,
    {
        let mut timeout_retries_left = self.config.read_retries;
        let mut start_retries_left = self.config.start_retries;

        loop {
            match self.bus.call(&PRIVILEGED_TARGET, method, body, opts) {
                Ok(val) => return Ok(val),
                Err(IpcError::Timeout { .. }) if timeout_retries_left > 0 => {
                    timeout_retries_left -= 1;
                    continue;
                }
                Err(IpcError::ServiceUnknown {
                    reason: ServiceUnknownReason::NotRunning,
                    ..
                }) => match start {
                    Start::Never => return Err(ClientError::NotRunning),
                    Start::UserAction if start_retries_left > 0 => {
                        start_retries_left -= 1;
                        self.ensure_started()?;
                        continue;
                    }
                    Start::UserAction => return Err(ClientError::NotRunning),
                },
                Err(err) => return Err(map_ipc_error(err)),
            }
        }
    }
}

fn ensure_r19_registered() -> Result<(), ClientError> {
    static REGISTERED: OnceLock<Result<(), ()>> = OnceLock::new();
    let result =
        REGISTERED.get_or_init(
            || match r19::register(PRIVILEGED_BUS_NAME, READ_ONLY_MEMBERS) {
                Ok(()) => Ok(()),
                Err(err) => {
                    tracing::error!(
                        target: "ouro_privileged_client",
                        dest = PRIVILEGED_BUS_NAME,
                        error = %err,
                        "failed to register Privileged1 R19 read-only allow-list"
                    );
                    Err(())
                }
            },
        );
    match result {
        Ok(()) => Ok(()),
        Err(()) => Err(ClientError::R19Conflict {
            trace: Trace::capture(),
        }),
    }
}

fn map_ipc_error(err: IpcError) -> ClientError {
    match err {
        IpcError::ServiceUnknown {
            reason: ServiceUnknownReason::NotRunning,
            ..
        } => ClientError::NotRunning,
        IpcError::NeedsInteraction { .. } => {
            ClientError::Helper(Privileged1Error::InteractiveAuthorizationRequired)
        }
        IpcError::NotAuthorized { .. } => ClientError::Helper(Privileged1Error::NotAuthorized),
        IpcError::R19Conflict { .. } => ClientError::R19Conflict {
            trace: Trace::capture(),
        },
        IpcError::Remote { ref name, .. } => {
            if let Some(pe) = Privileged1Error::from_dbus_name(name) {
                ClientError::Helper(pe)
            } else {
                ClientError::Transport {
                    source: err,
                    trace: Trace::capture(),
                }
            }
        }
        other => ClientError::Transport {
            source: other,
            trace: Trace::capture(),
        },
    }
}

fn compute_apply_deadline(
    now: Instant,
    interactive_timeout_ms: u32,
    op_count: u64,
    action_timeout_s: u64,
) -> Result<Instant, ClientError> {
    let extra_secs = op_count
        .saturating_mul(action_timeout_s)
        .min(MAX_JOB_WAIT_SECS);
    let total = Duration::from_millis(u64::from(interactive_timeout_ms))
        .saturating_add(Duration::from_secs(extra_secs))
        .min(Duration::from_secs(MAX_JOB_WAIT_SECS));
    now.checked_add(total).ok_or_else(|| ClientError::Protocol {
        detail: "apply deadline overflow",
        trace: Trace::capture(),
    })
}

fn decode_plan_reply(
    recipe: String,
    params: BTreeMap<String, ParamValue>,
    plan_id: String,
    digest: String,
    confirm_raw: HashMap<String, OwnedVariant>,
    plan_raw: HashMap<String, OwnedVariant>,
) -> Result<PlanReply, ClientError> {
    let confirm_map = decode_variant_map(confirm_raw);
    let plan_map = decode_variant_map(plan_raw);

    let confirm = match confirm_map.get("kind") {
        Some(ParamValue::Str(k)) if k == "click" => ConfirmRule::Click,
        Some(ParamValue::Str(k)) if k == "phrase" => {
            let expected = match confirm_map.get("expected") {
                Some(ParamValue::Str(s)) => s.clone(),
                _ => {
                    return Err(ClientError::Protocol {
                        detail: "phrase confirmation missing expected phrase",
                        trace: Trace::capture(),
                    });
                }
            };
            let root_shell_ack = matches!(
                confirm_map.get("root_shell_ack"),
                Some(ParamValue::Bool(true))
            );
            ConfirmRule::Phrase {
                expected,
                root_shell_ack,
            }
        }
        _ => {
            return Err(ClientError::Protocol {
                detail: "plan reply missing or unknown confirm.kind",
                trace: Trace::capture(),
            });
        }
    };

    let tier = match plan_map.get("tier") {
        Some(ParamValue::Str(t)) if t == "low" => RiskTier::Low,
        _ => RiskTier::Risky,
    };

    let command = match plan_map.get("command") {
        Some(ParamValue::Str(c)) => Some(c.clone()),
        _ => None,
    };

    let op_count = match plan_map.get("op_count") {
        Some(ParamValue::Uint(n)) => *n,
        _ => 0,
    };

    let action_timeout_s = match plan_map.get("action_timeout_s") {
        Some(ParamValue::Uint(n)) => *n,
        _ => 30,
    };

    Ok(PlanReply::from_wire(PlanReplyWire {
        recipe,
        params,
        plan_id,
        digest,
        confirm,
        tier,
        command,
        op_count,
        action_timeout_s,
        raw_plan: plan_map,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_apply_deadline_caps_huge_op_count_without_panicking() {
        let now = Instant::now();
        let deadline = compute_apply_deadline(now, 300_000, u64::MAX, u64::MAX)
            .expect("capped deadline must not fail or panic");
        assert_eq!(
            deadline.saturating_duration_since(now),
            Duration::from_secs(MAX_JOB_WAIT_SECS)
        );
    }
}
