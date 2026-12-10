//! Hostile-input-safe root console command builder (`console_command`; CORE-009g).
//!
//! Every root command shown by any Ouro surface (local-mode lines, `SeparatePathRequired.command`,
//! `RECOVERY.txt` steps, quarantine steps, and console habits) is composed solely through
//! [`console_command`].

use std::fmt;

const MAX_TOKEN_LEN: usize = 256;

/// Closed set of absolute program paths permitted in Ouro-displayed root commands (CORE-009g).
///
/// ```
/// use ouro_privileged_client::console::ConsoleProgram;
///
/// assert_eq!(ConsoleProgram::OuroManagement.path(), "/usr/bin/ouro-management");
/// assert_eq!(ConsoleProgram::ALL.len(), 20);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConsoleProgram {
    /// `/usr/bin/ouro-management`
    OuroManagement,
    /// `/usr/bin/systemctl`
    Systemctl,
    /// `/usr/bin/nmcli`
    Nmcli,
    /// `/usr/bin/lpadmin`
    Lpadmin,
    /// `/usr/bin/cupsenable`
    Cupsenable,
    /// `/usr/bin/cupsdisable`
    Cupsdisable,
    /// `/usr/bin/cupsaccept`
    Cupsaccept,
    /// `/usr/bin/cupsreject`
    Cupsreject,
    /// `/usr/bin/tlp`
    Tlp,
    /// `/usr/bin/bluetoothctl`
    Bluetoothctl,
    /// `/usr/bin/sha256sum`
    Sha256sum,
    /// `/usr/bin/install`
    Install,
    /// `/usr/bin/sync`
    Sync,
    /// `/usr/bin/mv`
    Mv,
    /// `/usr/bin/rm`
    Rm,
    /// `/usr/bin/grep`
    Grep,
    /// `/usr/bin/mkdir`
    Mkdir,
    /// `/usr/bin/pacman`
    Pacman,
    /// `/usr/lib/systemd/systemd-sysctl`
    SystemdSysctl,
    /// `/usr/bin/systemd-tmpfiles`
    SystemdTmpfiles,
}

impl ConsoleProgram {
    /// Complete closed list of all 20 permitted absolute programs.
    pub const ALL: &'static [Self] = &[
        Self::OuroManagement,
        Self::Systemctl,
        Self::Nmcli,
        Self::Lpadmin,
        Self::Cupsenable,
        Self::Cupsdisable,
        Self::Cupsaccept,
        Self::Cupsreject,
        Self::Tlp,
        Self::Bluetoothctl,
        Self::Sha256sum,
        Self::Install,
        Self::Sync,
        Self::Mv,
        Self::Rm,
        Self::Grep,
        Self::Mkdir,
        Self::Pacman,
        Self::SystemdSysctl,
        Self::SystemdTmpfiles,
    ];

    /// Absolute filesystem path of this program.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::OuroManagement => "/usr/bin/ouro-management",
            Self::Systemctl => "/usr/bin/systemctl",
            Self::Nmcli => "/usr/bin/nmcli",
            Self::Lpadmin => "/usr/bin/lpadmin",
            Self::Cupsenable => "/usr/bin/cupsenable",
            Self::Cupsdisable => "/usr/bin/cupsdisable",
            Self::Cupsaccept => "/usr/bin/cupsaccept",
            Self::Cupsreject => "/usr/bin/cupsreject",
            Self::Tlp => "/usr/bin/tlp",
            Self::Bluetoothctl => "/usr/bin/bluetoothctl",
            Self::Sha256sum => "/usr/bin/sha256sum",
            Self::Install => "/usr/bin/install",
            Self::Sync => "/usr/bin/sync",
            Self::Mv => "/usr/bin/mv",
            Self::Rm => "/usr/bin/rm",
            Self::Grep => "/usr/bin/grep",
            Self::Mkdir => "/usr/bin/mkdir",
            Self::Pacman => "/usr/bin/pacman",
            Self::SystemdSysctl => "/usr/lib/systemd/systemd-sysctl",
            Self::SystemdTmpfiles => "/usr/bin/systemd-tmpfiles",
        }
    }

    /// Compiled flag and subcommand words allowed for this program (CORE-009g).
    #[must_use]
    pub const fn allowed_flags(self) -> &'static [&'static str] {
        match self {
            Self::OuroManagement => &[
                "priv",
                "--local",
                "apply",
                "rollback",
                "resolve",
                "prune",
                "status",
                "pending",
                "--user",
                "--table",
                "--service",
                "--replace-config",
                "--module-sha256",
                "--expect-digest",
                "--add",
                "--remove",
                "--verbs",
                "--reset",
                "--unit",
                "--what",
            ],
            Self::Systemctl => &[
                "start",
                "stop",
                "restart",
                "try-restart",
                "reload",
                "enable",
                "disable",
                "status",
                "clean",
                "reset-failed",
                "daemon-reload",
                "daemon-reexec",
                "--no-pager",
                "--no-ask-password",
                "--what",
                "--",
            ],
            Self::Nmcli => &["connection", "delete", "up", "down", "uuid"],
            Self::Lpadmin => &["-d", "-x", "-p", "-E", "-v", "-m"],
            Self::Cupsenable | Self::Cupsdisable | Self::Cupsaccept | Self::Cupsreject => &[],
            Self::Tlp => &["performance", "balanced", "power-saver", "start"],
            Self::Bluetoothctl => &["power", "off", "on", "disconnect", "remove"],
            Self::Sha256sum => &["-c", "--"],
            Self::Install => &["-m", "0644", "0600", "0755", "-o", "root", "-g"],
            Self::Sync => &[],
            Self::Mv => &["-f", "--"],
            Self::Rm => &["-f", "--"],
            Self::Grep => &["-R", "-F", "-l", "--"],
            Self::Mkdir => &["-m", "0700", "0755"],
            Self::Pacman => &["-U", "-Q", "-Qoq"],
            Self::SystemdSysctl => &[],
            Self::SystemdTmpfiles => &["--create"],
        }
    }
}

/// Non-empty subset of `{state, cache, logs, runtime}` serialised in canonical order
/// `state,cache,logs,runtime` (PKG-001 / `P257A-4`, `P257A2-1`).
///
/// Never emits `all`, `configuration`, `fdstore`, or a leading `-`.
///
/// ```
/// use ouro_privileged_client::console::CleanSet;
///
/// let set = CleanSet::empty().with_runtime().with_state();
/// assert_eq!(set.as_canonical().as_deref(), Some("state,runtime"));
/// assert_eq!(CleanSet::empty().as_canonical(), None);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct CleanSet {
    state: bool,
    cache: bool,
    logs: bool,
    runtime: bool,
}

impl CleanSet {
    /// Empty set (yields `None` until at least one category is enabled).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            state: false,
            cache: false,
            logs: false,
            runtime: false,
        }
    }

    /// Include `state` (`StateDirectory=`).
    #[must_use]
    pub const fn with_state(mut self) -> Self {
        self.state = true;
        self
    }

    /// Include `cache` (`CacheDirectory=`).
    #[must_use]
    pub const fn with_cache(mut self) -> Self {
        self.cache = true;
        self
    }

    /// Include `logs` (`LogsDirectory=`).
    #[must_use]
    pub const fn with_logs(mut self) -> Self {
        self.logs = true;
        self
    }

    /// Include `runtime` (`RuntimeDirectory=`).
    #[must_use]
    pub const fn with_runtime(mut self) -> Self {
        self.runtime = true;
        self
    }

    /// Canonical comma-separated representation (`state,cache,logs,runtime`), or `None` if empty.
    #[must_use]
    pub fn as_canonical(self) -> Option<String> {
        let mut parts: Vec<&'static str> = Vec::with_capacity(4);
        if self.state {
            parts.push("state");
        }
        if self.cache {
            parts.push("cache");
        }
        if self.logs {
            parts.push("logs");
        }
        if self.runtime {
            parts.push("runtime");
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(","))
        }
    }
}

/// Validated argument token for [`console_command`] (CORE-009g).
///
/// Every token matches `[A-Za-z0-9._/,:@=-]{1,256}`. Value constructors reject leading `-` and
/// paths beneath `/home`, `/tmp`, `/var/tmp`, `/run/user`, or `/dev/shm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleToken {
    program_bound: Option<ConsoleProgram>,
    value: String,
}

impl ConsoleToken {
    /// Compiled flag or subcommand word belonging to `program`.
    #[must_use]
    pub fn flag(program: ConsoleProgram, word: &'static str) -> Option<Self> {
        if !program.allowed_flags().contains(&word) || !is_safe_token(word) {
            return None;
        }
        Some(Self {
            program_bound: Some(program),
            value: word.to_owned(),
        })
    }

    /// Validated systemd unit name (`[A-Za-z0-9:_.@-]+`, no leading `-` or `.`, valid suffix).
    #[must_use]
    pub fn unit_name(raw: &str) -> Option<Self> {
        if raw.is_empty()
            || raw.starts_with('-')
            || raw.starts_with('.')
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'-'))
            || !has_valid_unit_suffix(raw)
        {
            return None;
        }
        Self::value(raw)
    }

    /// Canonical [`CleanSet`] value token (`state,cache,logs,runtime`).
    #[must_use]
    pub fn clean_set(set: CleanSet) -> Option<Self> {
        let canonical = set.as_canonical()?;
        Self::value(&canonical)
    }

    /// NetworkManager connection UUID (hex digits and `-`, no leading `-`).
    #[must_use]
    pub fn nm_uuid(raw: &str) -> Option<Self> {
        if raw.is_empty()
            || raw.starts_with('-')
            || !raw.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return None;
        }
        Self::value(raw)
    }

    /// TLP power mode (`performance`, `balanced`, `power-saver`, `start`).
    #[must_use]
    pub fn tlp_mode(raw: &str) -> Option<Self> {
        if matches!(raw, "performance" | "balanced" | "power-saver" | "start") {
            Self::value(raw)
        } else {
            None
        }
    }

    /// Local permanent CUPS queue name (never discovery data, no leading `-`, no `/`).
    #[must_use]
    pub fn queue_name(raw: &str) -> Option<Self> {
        if raw.contains('/') {
            return None;
        }
        Self::value(raw)
    }

    /// Transaction identifier (`[A-Za-z0-9._-]+`, no `.`, `..`, leading `-`, or `=`, `:`, `@`, `,`).
    #[must_use]
    pub fn tx_id(raw: &str) -> Option<Self> {
        if raw.is_empty()
            || raw == "."
            || raw.contains("..")
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return None;
        }
        Self::value(raw)
    }

    /// Octal file permission mode (`0[0-7]{3,4}`, e.g. `0640`, `0755`, `04755`).
    #[must_use]
    pub fn octal_mode(raw: &str) -> Option<Self> {
        let bytes = raw.as_bytes();
        if !(bytes.len() == 4 || bytes.len() == 5)
            || bytes.first().copied() != Some(b'0')
            || !bytes.iter().all(|b| (b'0'..=b'7').contains(b))
        {
            return None;
        }
        Self::value(raw)
    }

    /// Non-negative numeric UID or GID (`[0-9]+`, e.g. `0`, `5`).
    #[must_use]
    pub fn numeric_id(raw: &str) -> Option<Self> {
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Self::value(raw)
    }

    /// Single-component filename or pattern token (no `/`, not `.` or `..`, no leading `-` or `=`).
    #[must_use]
    pub fn basename(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw == "." || raw == ".." || raw.contains('/') {
            return None;
        }
        Self::value(raw)
    }

    /// Recipe identifier (`[a-z0-9-]+`, no leading `-`).
    #[must_use]
    pub fn recipe_id(raw: &str) -> Option<Self> {
        if raw.is_empty()
            || raw.starts_with('-')
            || !raw
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
        Self::value(raw)
    }

    /// Canonical plan digest token (hex groups joined by `-`, no leading `-`).
    #[must_use]
    pub fn digest(raw: &str) -> Option<Self> {
        if raw.is_empty()
            || raw.starts_with('-')
            || !raw.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return None;
        }
        Self::value(raw)
    }

    /// Regular POSIX user name from userdb (no leading `-`, no `/`).
    #[must_use]
    pub fn user_name(raw: &str) -> Option<Self> {
        if raw.is_empty()
            || raw.starts_with('-')
            || raw.contains('/')
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return None;
        }
        Self::value(raw)
    }

    /// Absolute normalised path inside the privileged store or quarantine directory.
    #[must_use]
    pub fn store_path(raw: &str) -> Option<Self> {
        if !is_safe_absolute_system_path(raw) {
            return None;
        }
        let in_store = path_is_under(raw, "/var/lib/ouro/privileged")
            || path_is_under(raw, "/var/lib/ouro-privileged")
            || path_is_under(raw, "/var/lib/ouro-privileged-quarantine");
        if !in_store {
            return None;
        }
        Self::value(raw)
    }

    /// Absolute normalised system target path (never beneath `/home`, `/tmp`, `/var/tmp`,
    /// `/run/user`, or `/dev/shm`; RE18-A n2).
    #[must_use]
    pub fn target_path(raw: &str) -> Option<Self> {
        if !is_safe_absolute_system_path(raw) {
            return None;
        }
        Self::value(raw)
    }

    /// Absolute normalised stage file path (`*.ouro-<tx>.stage`, never beneath user/temp roots;
    /// RE18-A n2).
    #[must_use]
    pub fn stage_path(raw: &str) -> Option<Self> {
        if !is_safe_absolute_system_path(raw) {
            return None;
        }
        let file_name = raw.rsplit('/').next()?;
        if !file_name.starts_with('.')
            || !file_name.ends_with(".stage")
            || !file_name.contains(".ouro-")
        {
            return None;
        }
        Self::value(raw)
    }

    /// Compiled method-table copy target `/root/workstation-choose.conf` (R16-C4).
    #[must_use]
    pub fn table_path() -> Self {
        Self {
            program_bound: None,
            value: "/root/workstation-choose.conf".to_owned(),
        }
    }

    /// Compiled tmpfiles configuration `/usr/lib/tmpfiles.d/ouro-base.conf` (A17-N4).
    #[must_use]
    pub fn tmpfiles_conf() -> Self {
        Self {
            program_bound: None,
            value: "/usr/lib/tmpfiles.d/ouro-base.conf".to_owned(),
        }
    }

    /// Borrow the validated token text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    fn value(raw: &str) -> Option<Self> {
        if raw.starts_with('-') || raw.starts_with('=') || !is_safe_token(raw) {
            return None;
        }
        if raw.starts_with('/') && is_forbidden_path(raw) {
            return None;
        }
        Some(Self {
            program_bound: None,
            value: raw.to_owned(),
        })
    }
}

/// Validated, single-space-joined root command line returned by [`console_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleLine(String);

impl ConsoleLine {
    /// Borrow the formatted command line.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ConsoleLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Compose a root console command from a closed [`ConsoleProgram`] and validated
/// [`ConsoleToken`]s (CORE-009g).
///
/// Returns `None` if any flag token belongs to a different program or if any token violates
/// `[A-Za-z0-9._/,:@=-]{1,256}`.
///
/// ```
/// use ouro_privileged_client::console::{ConsoleProgram, ConsoleToken, console_command};
///
/// let line = console_command(
///     ConsoleProgram::Systemctl,
///     &[
///         ConsoleToken::flag(ConsoleProgram::Systemctl, "try-restart").unwrap(),
///         ConsoleToken::unit_name("cups.service").unwrap(),
///     ],
/// );
/// assert_eq!(
///     line.as_ref().map(ouro_privileged_client::console::ConsoleLine::as_str),
///     Some("/usr/bin/systemctl try-restart cups.service")
/// );
/// ```
#[must_use]
pub fn console_command(program: ConsoleProgram, args: &[ConsoleToken]) -> Option<ConsoleLine> {
    let prog_path = program.path();
    if !is_safe_token(prog_path) {
        return None;
    }

    let mut out = String::from(prog_path);
    for tok in args {
        if let Some(bound) = tok.program_bound
            && bound != program
        {
            return None;
        }
        if !is_safe_token(&tok.value) {
            return None;
        }
        out.push(' ');
        out.push_str(&tok.value);
    }
    Some(ConsoleLine(out))
}

fn is_safe_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TOKEN_LEN
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'/' | b',' | b':' | b'@' | b'=' | b'-')
        })
}

fn is_safe_absolute_system_path(raw: &str) -> bool {
    if !raw.starts_with('/') || raw.len() > MAX_TOKEN_LEN || !is_safe_token(raw) {
        return false;
    }
    if raw.contains("//") {
        return false;
    }
    for segment in raw.split('/').skip(1) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    !is_forbidden_path(raw)
}

fn is_forbidden_path(raw: &str) -> bool {
    path_is_under(raw, "/home")
        || path_is_under(raw, "/var/home")
        || path_is_under(raw, "/tmp")
        || path_is_under(raw, "/var/tmp")
        || path_is_under(raw, "/run/user")
        || path_is_under(raw, "/var/run")
        || path_is_under(raw, "/var/lock")
        || path_is_under(raw, "/proc")
        || path_is_under(raw, "/dev/shm")
        || path_is_under(raw, "/dev/mqueue")
}

fn has_valid_unit_suffix(raw: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        ".service",
        ".socket",
        ".device",
        ".mount",
        ".automount",
        ".swap",
        ".target",
        ".path",
        ".timer",
        ".slice",
        ".scope",
    ];
    SUFFIXES
        .iter()
        .any(|suffix| raw.len() > suffix.len() && raw.ends_with(suffix))
}

fn path_is_under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}
