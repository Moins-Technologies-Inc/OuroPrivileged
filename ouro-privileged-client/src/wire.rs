//! Wire types, D-Bus constants, error names, and introspection XML for
//! `tech.moins.Ouro.Privileged1` (CORE-009c).

use std::collections::BTreeMap;

use thiserror::Error;

/// Well-known system bus name of the privileged helper.
pub const PRIVILEGED_BUS_NAME: &str = "tech.moins.Ouro.Privileged";

/// D-Bus object path of `tech.moins.Ouro.Privileged1`.
pub const PRIVILEGED_PATH: &str = "/tech/moins/Ouro/Privileged";

/// D-Bus interface name of `tech.moins.Ouro.Privileged1`.
pub const PRIVILEGED_IFACE: &str = "tech.moins.Ouro.Privileged1";

/// Read-only `Privileged1` members registered with `ouro_ipc::r19::register` (CORE-009c, F17).
///
/// Acting members (`Apply`, `CancelJob`) are never in this list and are hard-denied by `ouro-ipc`
/// under `Origin::Forwarded` and `Origin::Module`.
///
/// ```
/// use ouro_privileged_client::READ_ONLY_MEMBERS;
///
/// assert!(READ_ONLY_MEMBERS.contains(&"Plan"));
/// assert!(!READ_ONLY_MEMBERS.contains(&"Apply"));
/// assert!(!READ_ONLY_MEMBERS.contains(&"CancelJob"));
/// ```
pub const READ_ONLY_MEMBERS: &[&str] = &[
    "Recipes",
    "Status",
    "Plan",
    "PlanRollback",
    "Query",
    "Transactions",
    "Transaction",
    "Pending",
    "Job",
];

/// Authoritative D-Bus introspection XML for `tech.moins.Ouro.Privileged1` (CORE-009c).
///
/// Contains no credential arguments (CORE-009d, acceptance 2).
pub const INTROSPECTION_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node name="/tech/moins/Ouro/Privileged">
  <interface name="tech.moins.Ouro.Privileged1">
    <method name="Recipes">
      <arg name="recipes" type="a(ssua{sv})" direction="out"/>
    </method>
    <method name="Status">
      <arg name="recipe" type="s" direction="in"/>
      <arg name="params" type="a{sv}" direction="in"/>
      <arg name="report" type="a{sv}" direction="out"/>
    </method>
    <method name="Plan">
      <arg name="recipe" type="s" direction="in"/>
      <arg name="params" type="a{sv}" direction="in"/>
      <arg name="plan_id" type="s" direction="out"/>
      <arg name="digest" type="s" direction="out"/>
      <arg name="confirm" type="a{sv}" direction="out"/>
      <arg name="plan" type="a{sv}" direction="out"/>
    </method>
    <method name="PlanRollback">
      <arg name="tx_id" type="s" direction="in"/>
      <arg name="options" type="a{sv}" direction="in"/>
      <arg name="plan_id" type="s" direction="out"/>
      <arg name="digest" type="s" direction="out"/>
      <arg name="confirm" type="a{sv}" direction="out"/>
      <arg name="plan" type="a{sv}" direction="out"/>
    </method>
    <method name="Query">
      <arg name="recipe" type="s" direction="in"/>
      <arg name="params" type="a{sv}" direction="in"/>
      <arg name="report" type="a{sv}" direction="out"/>
    </method>
    <method name="Apply">
      <arg name="plan_id" type="s" direction="in"/>
      <arg name="digest" type="s" direction="in"/>
      <arg name="confirmation" type="s" direction="in"/>
      <arg name="options" type="a{sv}" direction="in"/>
      <arg name="job_id" type="s" direction="out"/>
    </method>
    <method name="Job">
      <arg name="job_id" type="s" direction="in"/>
      <arg name="state" type="s" direction="out"/>
      <arg name="tx_id" type="s" direction="out"/>
      <arg name="outcome" type="s" direction="out"/>
      <arg name="report" type="a{sv}" direction="out"/>
    </method>
    <method name="CancelJob">
      <arg name="job_id" type="s" direction="in"/>
    </method>
    <method name="Transactions">
      <arg name="transactions" type="a(sssa{sv})" direction="out"/>
    </method>
    <method name="Transaction">
      <arg name="tx_id" type="s" direction="in"/>
      <arg name="detail" type="a{sv}" direction="out"/>
    </method>
    <method name="Pending">
      <arg name="transactions" type="a(sssa{sv})" direction="out"/>
    </method>
    <signal name="Progress">
      <arg name="job_id" type="s"/>
      <arg name="step" type="u"/>
      <arg name="total" type="u"/>
      <arg name="phase" type="s"/>
    </signal>
    <signal name="JobFinished">
      <arg name="job_id" type="s"/>
      <arg name="tx_id" type="s"/>
      <arg name="outcome" type="s"/>
      <arg name="report" type="a{sv}"/>
    </signal>
  </interface>
</node>
"#;

/// Typed `tech.moins.Ouro.Privileged1.Error.*` D-Bus error names (CORE-009c).
///
/// ```
/// use ouro_privileged_client::Privileged1Error;
///
/// let name = Privileged1Error::PlanExpired.dbus_name();
/// assert_eq!(name, "tech.moins.Ouro.Privileged1.Error.PlanExpired");
/// assert_eq!(Privileged1Error::from_dbus_name(name), Some(Privileged1Error::PlanExpired));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum Privileged1Error {
    /// Requested recipe identifier is unknown.
    #[error("unknown privileged recipe")]
    UnknownRecipe,
    /// Request parameters or arguments were malformed.
    #[error("malformed privileged request")]
    BadRequest,
    /// Request or payload exceeded configured size limits.
    #[error("privileged request exceeds size limit")]
    TooLarge,
    /// Helper queue or plan admission limit is full.
    #[error("privileged helper is busy")]
    Busy,
    /// Plan identifier expired or was evicted.
    #[error("privileged plan expired")]
    PlanExpired,
    /// Caller does not match the connection/uid that created the plan or job.
    #[error("caller does not own this plan or job")]
    NotPlanner,
    /// Confirmation phrase did not match the plan requirement.
    #[error("confirmation did not match")]
    ConfirmationMismatch,
    /// System state drifted since the plan was computed.
    #[error("system state changed since plan")]
    StateChanged,
    /// Polkit denied authorisation.
    #[error("authorisation denied")]
    NotAuthorized,
    /// User dismissed the polkit authentication dialog.
    #[error("authorisation dismissed")]
    AuthDismissed,
    /// No suitable polkit authentication agent was available.
    #[error("no authentication agent available")]
    NoAuthAgent,
    /// Polkit interactive authorisation timed out.
    #[error("authorisation timed out")]
    AuthTimeout,
    /// Another interactive authorisation is pending or in cooldown for this caller/uid.
    #[error("authorisation already pending or in cooldown")]
    AuthPending,
    /// Polkit authority service vanished mid-check.
    #[error("authentication service lost")]
    AuthServiceLost,
    /// Polkit authentication agent failed verification.
    #[error("authentication agent untrusted")]
    AuthAgentUntrusted,
    /// Polkit rules allowed non-interactive authorisation where interactive auth is required.
    #[error("non-interactive authorisation refused")]
    NonInteractiveAuthorization,
    /// Caller tripped an agent detector.
    #[error("privileged apply refused for agent caller")]
    AgentCaller,
    /// Helper could not inspect caller `/proc` metadata (fail closed, R20).
    #[error("caller could not be inspected")]
    CallerUninspectable,
    /// Caller executable is not in `privileged.clients`.
    #[error("client executable not allowed")]
    ClientNotAllowed,
    /// System configuration is missing, untrusted, or invalid (E16).
    #[error("system configuration untrusted or invalid")]
    ConfigUntrusted,
    /// Recipe or helper is disabled or shutting down.
    #[error("privileged recipe or helper is disabled")]
    Disabled,
    /// Transaction store or lock directory failed trust checks.
    #[error("privileged store unsafe")]
    StoreUnsafe,
    /// Caller user could not be resolved via userdb.
    #[error("caller user unresolved")]
    UserUnresolved,
    /// Plan overlaps an unresolved incomplete transaction.
    #[error("overlaps an incomplete transaction")]
    IncompleteTransaction,
    /// Target file was modified outside Ouro since the transaction.
    #[error("foreign change detected on target")]
    ForeignChange,
    /// Backup file digest failed verification.
    #[error("transaction backup is corrupt")]
    BackupCorrupt,
    /// Required PAM module is not owned by an installed package.
    #[error("module is not packaged")]
    ModuleNotPackaged,
    /// Packaged module failed integrity verification.
    #[error("module failed integrity verification")]
    ModuleUntrusted,
    /// PAM method table violated policy.
    #[error("method table policy refused")]
    MethodNotAllowed,
    /// Client binary or mapped library was replaced on disk (`(deleted)`).
    #[error("client binary or library is stale; restart client")]
    ClientStale,
    /// Attempted to plan a rollback of a rollback transaction.
    #[error("cannot roll back a rollback transaction")]
    RollbackOfRollback,
    /// Risky recipe requires the console separate path (`--local`).
    #[error("risky change requires console local mode")]
    SeparatePathRequired,
    /// Systemd unit failed `unit-control` or `unit-clean` allow-list/safety checks.
    #[error("systemd unit not allowed")]
    UnitNotAllowed,
    /// `Apply` was sent without the D-Bus `ALLOW_INTERACTIVE_AUTH` header flag.
    #[error("interactive authorisation header flag required")]
    InteractiveAuthorizationRequired,
}

impl Privileged1Error {
    /// Complete list of all 34 typed `Privileged1` error variants.
    pub const ALL: &'static [Self] = &[
        Self::UnknownRecipe,
        Self::BadRequest,
        Self::TooLarge,
        Self::Busy,
        Self::PlanExpired,
        Self::NotPlanner,
        Self::ConfirmationMismatch,
        Self::StateChanged,
        Self::NotAuthorized,
        Self::AuthDismissed,
        Self::NoAuthAgent,
        Self::AuthTimeout,
        Self::AuthPending,
        Self::AuthServiceLost,
        Self::AuthAgentUntrusted,
        Self::NonInteractiveAuthorization,
        Self::AgentCaller,
        Self::CallerUninspectable,
        Self::ClientNotAllowed,
        Self::ConfigUntrusted,
        Self::Disabled,
        Self::StoreUnsafe,
        Self::UserUnresolved,
        Self::IncompleteTransaction,
        Self::ForeignChange,
        Self::BackupCorrupt,
        Self::ModuleNotPackaged,
        Self::ModuleUntrusted,
        Self::MethodNotAllowed,
        Self::ClientStale,
        Self::RollbackOfRollback,
        Self::SeparatePathRequired,
        Self::UnitNotAllowed,
        Self::InteractiveAuthorizationRequired,
    ];

    /// Canonical D-Bus error name for this variant.
    #[must_use]
    pub const fn dbus_name(self) -> &'static str {
        match self {
            Self::UnknownRecipe => "tech.moins.Ouro.Privileged1.Error.UnknownRecipe",
            Self::BadRequest => "tech.moins.Ouro.Privileged1.Error.BadRequest",
            Self::TooLarge => "tech.moins.Ouro.Privileged1.Error.TooLarge",
            Self::Busy => "tech.moins.Ouro.Privileged1.Error.Busy",
            Self::PlanExpired => "tech.moins.Ouro.Privileged1.Error.PlanExpired",
            Self::NotPlanner => "tech.moins.Ouro.Privileged1.Error.NotPlanner",
            Self::ConfirmationMismatch => "tech.moins.Ouro.Privileged1.Error.ConfirmationMismatch",
            Self::StateChanged => "tech.moins.Ouro.Privileged1.Error.StateChanged",
            Self::NotAuthorized => "tech.moins.Ouro.Privileged1.Error.NotAuthorized",
            Self::AuthDismissed => "tech.moins.Ouro.Privileged1.Error.AuthDismissed",
            Self::NoAuthAgent => "tech.moins.Ouro.Privileged1.Error.NoAuthAgent",
            Self::AuthTimeout => "tech.moins.Ouro.Privileged1.Error.AuthTimeout",
            Self::AuthPending => "tech.moins.Ouro.Privileged1.Error.AuthPending",
            Self::AuthServiceLost => "tech.moins.Ouro.Privileged1.Error.AuthServiceLost",
            Self::AuthAgentUntrusted => "tech.moins.Ouro.Privileged1.Error.AuthAgentUntrusted",
            Self::NonInteractiveAuthorization => {
                "tech.moins.Ouro.Privileged1.Error.NonInteractiveAuthorization"
            }
            Self::AgentCaller => "tech.moins.Ouro.Privileged1.Error.AgentCaller",
            Self::CallerUninspectable => "tech.moins.Ouro.Privileged1.Error.CallerUninspectable",
            Self::ClientNotAllowed => "tech.moins.Ouro.Privileged1.Error.ClientNotAllowed",
            Self::ConfigUntrusted => "tech.moins.Ouro.Privileged1.Error.ConfigUntrusted",
            Self::Disabled => "tech.moins.Ouro.Privileged1.Error.Disabled",
            Self::StoreUnsafe => "tech.moins.Ouro.Privileged1.Error.StoreUnsafe",
            Self::UserUnresolved => "tech.moins.Ouro.Privileged1.Error.UserUnresolved",
            Self::IncompleteTransaction => {
                "tech.moins.Ouro.Privileged1.Error.IncompleteTransaction"
            }
            Self::ForeignChange => "tech.moins.Ouro.Privileged1.Error.ForeignChange",
            Self::BackupCorrupt => "tech.moins.Ouro.Privileged1.Error.BackupCorrupt",
            Self::ModuleNotPackaged => "tech.moins.Ouro.Privileged1.Error.ModuleNotPackaged",
            Self::ModuleUntrusted => "tech.moins.Ouro.Privileged1.Error.ModuleUntrusted",
            Self::MethodNotAllowed => "tech.moins.Ouro.Privileged1.Error.MethodNotAllowed",
            Self::ClientStale => "tech.moins.Ouro.Privileged1.Error.ClientStale",
            Self::RollbackOfRollback => "tech.moins.Ouro.Privileged1.Error.RollbackOfRollback",
            Self::SeparatePathRequired => "tech.moins.Ouro.Privileged1.Error.SeparatePathRequired",
            Self::UnitNotAllowed => "tech.moins.Ouro.Privileged1.Error.UnitNotAllowed",
            Self::InteractiveAuthorizationRequired => {
                "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired"
            }
        }
    }

    /// Map a D-Bus error name to a typed [`Privileged1Error`], if recognised.
    #[must_use]
    pub fn from_dbus_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|e| e.dbus_name() == name)
    }
}

/// Risk tier reported on a plan (CORE-009c; defaults to [`RiskTier::Risky`]).
///
/// ```
/// use ouro_privileged_client::RiskTier;
///
/// assert_eq!(RiskTier::default(), RiskTier::Risky);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RiskTier {
    /// Action-only recipes permitted over D-Bus with interactive polkit auth.
    Low,
    /// File-writing or destructive recipes restricted to console local mode.
    #[default]
    Risky,
}

/// Confirmation rule carried in a [`PlanReply`].
///
/// ```
/// use ouro_privileged_client::ConfirmRule;
///
/// assert_eq!(ConfirmRule::Click, ConfirmRule::Click);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmRule {
    /// A single explicit click in a confirmation surface.
    Click,
    /// An exact typed phrase (and optional root-shell acknowledgement).
    Phrase {
        /// Exact confirmation phrase expected by the helper.
        expected: String,
        /// Whether the confirmation surface must also record root-shell acknowledgement.
        root_shell_ack: bool,
    },
}

/// Owned, wire-safe parameter or report value exchanged with `Privileged1`.
///
/// ```
/// use ouro_privileged_client::ParamValue;
///
/// assert_eq!(ParamValue::Bool(true), ParamValue::Bool(true));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamValue {
    /// UTF-8 string value.
    Str(String),
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer value.
    Int(i64),
    /// Unsigned 64-bit integer value.
    Uint(u64),
    /// Array of UTF-8 strings.
    StrList(Vec<String>),
    /// Nested dictionary with UTF-8 string keys (e.g. `a{ss}` or `a{sv}`).
    Map(BTreeMap<String, ParamValue>),
    /// Heterogeneous or non-string list or tuple (e.g. `au`, `av`, `a{...}`, or struct).
    List(Vec<ParamValue>),
}

/// Plan metadata returned by `Privileged1.Plan` or `Privileged1.PlanRollback` (CORE-009d).
///
/// Fields are private so plans are only constructed from decoded helper replies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanReply {
    recipe: String,
    params: BTreeMap<String, ParamValue>,
    plan_id: String,
    digest: String,
    confirm: ConfirmRule,
    tier: RiskTier,
    command: Option<String>,
    op_count: u64,
    action_timeout_s: u64,
    raw_plan: BTreeMap<String, ParamValue>,
}

/// Wire fields used to construct a [`PlanReply`] from a decoded `Privileged1` reply.
#[cfg(any(feature = "client", all(feature = "confirm", test)))]
#[derive(Debug, Clone)]
pub(crate) struct PlanReplyWire {
    /// Recipe identifier.
    pub(crate) recipe: String,
    /// Bound request parameters.
    pub(crate) params: BTreeMap<String, ParamValue>,
    /// Helper-assigned plan identifier.
    pub(crate) plan_id: String,
    /// Canonical plan digest.
    pub(crate) digest: String,
    /// Confirmation rule.
    pub(crate) confirm: ConfirmRule,
    /// Risk tier.
    pub(crate) tier: RiskTier,
    /// Optional local-mode console command.
    pub(crate) command: Option<String>,
    /// Operation count.
    pub(crate) op_count: u64,
    /// Per-action timeout in seconds.
    pub(crate) action_timeout_s: u64,
    /// Raw sanitised plan dictionary.
    pub(crate) raw_plan: BTreeMap<String, ParamValue>,
}

impl PlanReply {
    /// Construct a [`PlanReply`] from decoded `Privileged1` wire fields.
    #[cfg(any(feature = "client", all(feature = "confirm", test)))]
    #[must_use]
    pub(crate) fn from_wire(wire: PlanReplyWire) -> Self {
        Self {
            recipe: wire.recipe,
            params: wire.params,
            plan_id: wire.plan_id,
            digest: wire.digest,
            confirm: wire.confirm,
            tier: wire.tier,
            command: wire.command,
            op_count: wire.op_count,
            action_timeout_s: wire.action_timeout_s,
            raw_plan: wire.raw_plan,
        }
    }

    /// Recipe identifier this plan belongs to.
    #[must_use]
    pub fn recipe(&self) -> &str {
        &self.recipe
    }

    /// Request parameters bound into this plan.
    #[must_use]
    pub fn params(&self) -> &BTreeMap<String, ParamValue> {
        &self.params
    }

    /// Helper-assigned opaque plan identifier.
    #[must_use]
    pub fn plan_id(&self) -> &str {
        &self.plan_id
    }

    /// Canonical plan digest returned by the helper.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Confirmation rule required by the helper for this plan.
    #[must_use]
    pub fn confirm(&self) -> &ConfirmRule {
        &self.confirm
    }

    /// Risk tier reported by the helper (`low` or `risky`).
    #[must_use]
    pub fn tier(&self) -> RiskTier {
        self.tier
    }

    /// Optional local-mode console command for `Risky` plans (composed by the helper).
    #[must_use]
    pub fn command(&self) -> Option<&str> {
        self.command.as_deref()
    }

    /// Number of operations in the plan (used to bound `Client::apply` wait deadline).
    #[must_use]
    pub fn op_count(&self) -> u64 {
        self.op_count
    }

    /// Per-action timeout in seconds reported by the helper.
    #[must_use]
    pub fn action_timeout_s(&self) -> u64 {
        self.action_timeout_s
    }

    /// Raw sanitised `plan` dictionary returned by the helper.
    #[must_use]
    pub fn raw_plan(&self) -> &BTreeMap<String, ParamValue> {
        &self.raw_plan
    }
}

/// Recipe descriptor returned by `Privileged1.Recipes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeInfoWire {
    /// Recipe identifier (e.g. `"power-plan"`).
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Numeric risk code from wire signature `a(ssua{sv})`.
    pub risk: u32,
    /// Additional metadata (`instructions`, `config_state`, `separate_path`, etc.).
    pub info: BTreeMap<String, ParamValue>,
}

/// Lifecycle state of a privileged helper job (`Privileged1.Job`).
///
/// ```
/// use ouro_privileged_client::JobState;
///
/// assert_eq!(JobState::from_wire("finished"), Some(JobState::Finished));
/// assert_eq!(JobState::from_wire("unknown"), None);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    /// Queued in the helper admission queue.
    Queued,
    /// Waiting for interactive polkit authorisation.
    Authorising,
    /// Engine transaction is running.
    Running,
    /// Job completed (check `outcome` and `report`).
    Finished,
    /// Job was cancelled before engine execution started.
    Cancelled,
}

impl JobState {
    /// Parse a wire state string into [`JobState`].
    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "queued" => Some(Self::Queued),
            "authorising" => Some(Self::Authorising),
            "running" => Some(Self::Running),
            "finished" => Some(Self::Finished),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    /// Returns `true` if the job has reached a terminal state (`Finished` or `Cancelled`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Finished | Self::Cancelled)
    }
}

/// Snapshot of a helper job returned by `Client::job` or `Client::apply`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobStatus {
    /// Current job lifecycle state.
    pub state: JobState,
    /// Transaction identifier (empty if no transaction was created).
    pub tx_id: String,
    /// Terminal outcome name (empty while still running).
    pub outcome: String,
    /// Sanitised outcome report dictionary.
    pub report: BTreeMap<String, ParamValue>,
}

/// Progress signal emitted by `Privileged1.Progress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressEvent {
    /// Job identifier.
    pub job_id: String,
    /// Current step index.
    pub step: u32,
    /// Total steps.
    pub total: u32,
    /// Current engine phase name.
    pub phase: String,
}

/// Summary row returned by `Privileged1.Transactions` and `Privileged1.Pending`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxSummaryWire {
    /// Transaction identifier.
    pub tx_id: String,
    /// Recipe identifier.
    pub recipe: String,
    /// Outcome or status string.
    pub outcome: String,
    /// Sanitised metadata dictionary.
    pub info: BTreeMap<String, ParamValue>,
}
