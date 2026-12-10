//! `Client` D-Bus integration tests on `TestBus` with a fake `Privileged1` service
//! (CORE-009d, CORE-009h, CORE-009i).
#![cfg(feature = "client")]
#![expect(clippy::disallowed_methods, reason = "tests mint gestures")]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use ouro_config::SystemRoot;
use ouro_config::fs::RealFs;
use ouro_ipc::{Bus, BusKind, IpcConfig, NameMode, Version};
use ouro_privileged_client::confirm::{
    ConfirmLimits, ConfirmedIntent, GestureKind, MintError, UserGesture,
};
use ouro_privileged_client::{
    Client, ClientConfig, ClientError, JobState, PRIVILEGED_BUS_NAME, PRIVILEGED_IFACE,
    PRIVILEGED_PATH, ParamValue, Privileged1Error, Start,
};
use ouro_test::dbus::TestBus;
use tempfile::TempDir;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedVariant, interface};

#[derive(Clone, Default)]
struct FakeState {
    recipes_hits: Arc<AtomicU32>,
    plan_hits: Arc<AtomicU32>,
    apply_hits: Arc<AtomicU32>,
    cancel_hits: Arc<AtomicU32>,
    job_hits: Arc<AtomicU32>,
    timeout_first_recipes: Arc<AtomicBool>,
    timeout_apply: Arc<AtomicBool>,
    timeout_cancel: Arc<AtomicBool>,
    race_finish_immediately: Arc<AtomicBool>,
    return_error_on_plan: Arc<std::sync::Mutex<Option<String>>>,
    huge_op_count: Arc<AtomicBool>,
    apply_saw_interactive_auth: Arc<AtomicBool>,
    emit_mismatched_job_first: Arc<AtomicBool>,
    delay_real_finish_ms: Arc<AtomicU32>,
}

struct FakePrivileged1 {
    state: FakeState,
}

#[interface(name = "tech.moins.Ouro.Privileged1")]
impl FakePrivileged1 {
    async fn recipes(
        &self,
    ) -> zbus::fdo::Result<Vec<(String, String, u32, HashMap<String, OwnedVariant>)>> {
        let hit = self.state.recipes_hits.fetch_add(1, Ordering::SeqCst);
        if hit == 0
            && self.state.timeout_first_recipes.load(Ordering::SeqCst)
            && let Ok(ex) = ouro_runtime::exec()
        {
            ex.sleep(Duration::from_millis(500)).await;
        }
        let mut info: HashMap<String, OwnedVariant> = HashMap::new();
        let mut instructions: HashMap<String, String> = HashMap::new();
        instructions.insert("local".to_owned(), "run in console".to_owned());
        if let Ok(ov) = zbus::Variant::from(instructions).try_into_owned() {
            info.insert("instructions".to_owned(), ov);
        }
        Ok(vec![(
            "power-plan".to_owned(),
            "Power Plan".to_owned(),
            0,
            info,
        )])
    }

    async fn plan(
        &self,
        recipe: &str,
        _params: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<(
        String,
        String,
        HashMap<String, OwnedVariant>,
        HashMap<String, OwnedVariant>,
    )> {
        self.state.plan_hits.fetch_add(1, Ordering::SeqCst);
        let maybe_err = self
            .state
            .return_error_on_plan
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(err_name) = maybe_err
            && let Ok(name) = zbus::names::OwnedErrorName::try_from(err_name)
            && let Ok(msg) = zbus::message::Message::method_call("/", "Noop").build(&())
        {
            return Err(zbus::fdo::Error::ZBus(zbus::Error::MethodError(
                name,
                Some("refused".to_owned()),
                msg,
            )));
        }
        let mut confirm = HashMap::new();
        confirm.insert(
            "kind".to_owned(),
            OwnedVariant::from(zbus::Str::from("click")),
        );
        let mut plan = HashMap::new();
        plan.insert(
            "tier".to_owned(),
            OwnedVariant::from(zbus::Str::from("low")),
        );
        let op_count = if self.state.huge_op_count.load(Ordering::SeqCst) {
            u64::MAX
        } else {
            1u64
        };
        plan.insert("op_count".to_owned(), OwnedVariant::from(op_count));
        plan.insert("action_timeout_s".to_owned(), OwnedVariant::from(5u64));
        Ok((
            format!("plan-{recipe}-1"),
            "digest-1234".to_owned(),
            confirm,
            plan,
        ))
    }

    async fn query(
        &self,
        _recipe: &str,
        _params: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<HashMap<String, OwnedVariant>> {
        let mut report: HashMap<String, OwnedVariant> = HashMap::new();
        if let Ok(ov) = zbus::Variant::from(vec![10u64, 20u64]).try_into_owned() {
            report.insert("counts".to_owned(), ov);
        }
        let mut nested: HashMap<String, OwnedVariant> = HashMap::new();
        let mut sub_map: HashMap<String, String> = HashMap::new();
        sub_map.insert("k".to_owned(), "v".to_owned());
        if let Ok(ov) = zbus::Variant::from(sub_map).try_into_owned() {
            nested.insert("sub_map".to_owned(), ov);
        }
        if let Ok(ov) = zbus::Variant::from(vec!["a".to_owned(), "b".to_owned()]).try_into_owned() {
            nested.insert("tags".to_owned(), ov);
        }
        if let Ok(ov) = zbus::Variant::from(nested).try_into_owned() {
            report.insert("nested".to_owned(), ov);
        }
        if let Ok(ov) = zbus::Variant::from(("item".to_owned(), 7u64)).try_into_owned() {
            report.insert("pair".to_owned(), ov);
        }
        Ok(report)
    }

    async fn apply(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        _plan_id: &str,
        _digest: &str,
        _confirmation: &str,
        _options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<String> {
        self.state.apply_hits.fetch_add(1, Ordering::SeqCst);
        if header
            .primary()
            .flags()
            .contains(zbus::message::Flags::ALLOW_INTERACTIVE_AUTH)
        {
            self.state
                .apply_saw_interactive_auth
                .store(true, Ordering::SeqCst);
        }
        if self.state.timeout_apply.load(Ordering::SeqCst)
            && let Ok(ex) = ouro_runtime::exec()
        {
            ex.sleep(Duration::from_millis(500)).await;
        }
        let job_id = "job-42".to_owned();
        if !self.state.race_finish_immediately.load(Ordering::SeqCst)
            && let Ok(ex) = ouro_runtime::exec()
        {
            let emitter = emitter.into_owned();
            let jid = job_id.clone();
            let ex_inner = ex.clone();
            let emit_mismatched = self.state.emit_mismatched_job_first.load(Ordering::SeqCst);
            let delay_ms = self
                .state
                .delay_real_finish_ms
                .load(Ordering::SeqCst)
                .max(30);
            let _handle = ex.async_spawn("fake-priv-signals", async move {
                ex_inner
                    .sleep(Duration::from_millis(u64::from(delay_ms)))
                    .await;
                if emit_mismatched {
                    let _ = Self::job_finished(
                        &emitter,
                        "job-other",
                        "tx-other",
                        "applied",
                        HashMap::new(),
                    )
                    .await;
                    ex_inner.sleep(Duration::from_millis(15)).await;
                }
                let _ = Self::progress(&emitter, &jid, 1, 1, "apply").await;
                let _ =
                    Self::job_finished(&emitter, &jid, "tx-42", "applied", HashMap::new()).await;
            });
        }
        Ok(job_id)
    }

    async fn job(
        &self,
        _job_id: &str,
    ) -> zbus::fdo::Result<(String, String, String, HashMap<String, OwnedVariant>)> {
        self.state.job_hits.fetch_add(1, Ordering::SeqCst);
        if self.state.race_finish_immediately.load(Ordering::SeqCst) {
            Ok((
                "finished".to_owned(),
                "tx-raced".to_owned(),
                "applied".to_owned(),
                HashMap::new(),
            ))
        } else {
            Ok((
                "running".to_owned(),
                String::new(),
                String::new(),
                HashMap::new(),
            ))
        }
    }

    async fn cancel_job(&self, _job_id: &str) -> zbus::fdo::Result<()> {
        self.state.cancel_hits.fetch_add(1, Ordering::SeqCst);
        if self.state.timeout_cancel.load(Ordering::SeqCst)
            && let Ok(ex) = ouro_runtime::exec()
        {
            ex.sleep(Duration::from_millis(500)).await;
        }
        Ok(())
    }

    #[zbus(signal)]
    async fn progress(
        emitter: &SignalEmitter<'_>,
        job_id: &str,
        step: u32,
        total: u32,
        phase: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn job_finished(
        emitter: &SignalEmitter<'_>,
        job_id: &str,
        tx_id: &str,
        outcome: &str,
        report: HashMap<String, OwnedVariant>,
    ) -> zbus::Result<()>;
}

fn fixture_limits() -> Result<(TempDir, ConfirmLimits), Box<dyn std::error::Error>> {
    use std::os::unix::fs::MetadataExt;
    let uid = fs::metadata("/proc/self")?.uid();
    let dir = TempDir::new()?;
    let etc = dir.path().join("etc/ouro");
    fs::create_dir_all(&etc)?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(dir.path().join("etc"), fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&etc, fs::Permissions::from_mode(0o755))?;
    fs::write(etc.join("system.toml"), "\n")?;
    fs::write(
        etc.join("privileged.toml"),
        "[privileged.confirm]\ngesture_max_age_ms = 5000\ntoken_max_age_ms = 60000\n",
    )?;
    fs::set_permissions(etc.join("system.toml"), fs::Permissions::from_mode(0o644))?;
    fs::set_permissions(
        etc.join("privileged.toml"),
        fs::Permissions::from_mode(0o644),
    )?;
    let root = SystemRoot::fixture(&RealFs, dir.path(), uid)?;
    let limits = ConfirmLimits::load_from(root)?;
    Ok((dir, limits))
}

#[test]
fn start_never_returns_not_running_without_activating() {
    let tbus = TestBus::session_like()
        .expect("test bus")
        .with_activatable(PRIVILEGED_BUS_NAME)
        .expect("activatable");
    let ex = ouro_test::exec();
    let bus = Bus::connect(
        ex,
        BusKind::Address(tbus.address.clone()),
        &IpcConfig::default(),
    )
    .expect("client bus");
    let client = Client::new(bus, ClientConfig::default()).expect("client");

    let err = client
        .recipes(Start::Never)
        .expect_err("must return NotRunning");
    assert!(
        matches!(err, ClientError::NotRunning),
        "expected ClientError::NotRunning, got {err:?}"
    );
    tbus.assert_no_activation()
        .expect("Start::Never must not activate helper");

    // Apply and CancelJob on ServiceUnknown must also NEVER activate or retry.
    let err_cancel = client
        .cancel_job("job-missing")
        .expect_err("cancel must return NotRunning");
    assert!(matches!(err_cancel, ClientError::NotRunning));
    tbus.assert_no_activation()
        .expect("CancelJob must not activate helper");
}

#[test]
fn start_user_action_attempts_explicit_activation_on_service_unknown() {
    let tbus = TestBus::session_like()
        .expect("test bus")
        .with_activatable(PRIVILEGED_BUS_NAME)
        .expect("activatable");
    let ex = ouro_test::exec();
    let bus = Bus::connect(
        ex,
        BusKind::Address(tbus.address.clone()),
        &IpcConfig::default(),
    )
    .expect("client bus");
    let client = Client::new(bus, ClientConfig::default()).expect("client");

    // Start::UserAction invokes ensure_started (StartServiceByName); TestBus's dummy activatable
    // script logs activation and exits, so assert_no_activation MUST fail (proving activation ran).
    let _res = client.recipes(Start::UserAction);
    assert!(
        tbus.assert_no_activation().is_err(),
        "Start::UserAction must call StartServiceByName on ServiceUnknown"
    );
}

#[test]
fn read_timeout_retries_but_apply_and_cancel_never_retry() {
    let tbus = TestBus::session_like().expect("test bus");
    let ex = ouro_test::exec();
    let mut ipc_cfg = IpcConfig::default();
    // Short method timeout so timeout tests complete quickly
    let state = FakeState::default();
    state.timeout_first_recipes.store(true, Ordering::SeqCst);

    let helper_bus =
        Bus::connect(ex, BusKind::Address(tbus.address.clone()), &ipc_cfg).expect("helper bus");
    let _name = helper_bus
        .own_name(PRIVILEGED_BUS_NAME, NameMode::Unique)
        .expect("own name");
    let _served = helper_bus
        .serve(
            PRIVILEGED_PATH,
            FakePrivileged1 {
                state: state.clone(),
            },
            Version::new(1, 0, &[]),
        )
        .expect("serve");

    // Configure 150ms method timeout via ouro_config override for client bus
    let dir = TempDir::new().expect("cfg dir");
    fs::create_dir_all(dir.path().join("config/ouro")).expect("mkdir");
    fs::write(
        dir.path().join("config/ouro/config.toml"),
        "[ipc]\nmethod_timeout_ms = 150\n",
    )
    .expect("write");
    let reg = ouro_config::Registry::builder()
        .with::<IpcConfig>()
        .build()
        .expect("reg");
    let (store, _) = ouro_config::Store::open(
        &ouro_config::OpenOptions::user(
            ouro_config::app_name!("priv-test"),
            ouro_config::ConfigDirs::under(dir.path()),
        ),
        &reg,
    )
    .expect("store");
    ipc_cfg = (*store.get::<IpcConfig>().expect("ipc cfg")).clone();

    let client_bus =
        Bus::connect(ex, BusKind::Address(tbus.address.clone()), &ipc_cfg).expect("client bus");
    let client = Client::new(
        client_bus,
        ClientConfig {
            plan_timeout_ms: 2_000,
            start_retries: 1,
            read_retries: 1,
            interactive_timeout_ms: 2_000,
        },
    )
    .expect("client");

    // 1. Read-only Recipes retries on Timeout and succeeds on attempt 2, preserving a{ss}.
    let recipes = client.recipes(Start::Never).expect("recipes after retry");
    assert_eq!(recipes.len(), 1);
    assert_eq!(state.recipes_hits.load(Ordering::SeqCst), 2);
    let mut expected_instructions = BTreeMap::new();
    expected_instructions.insert(
        "local".to_owned(),
        ParamValue::Str("run in console".to_owned()),
    );
    assert_eq!(
        recipes[0].info.get("instructions"),
        Some(&ParamValue::Map(expected_instructions)),
        "Recipes() info['instructions'] (a{{ss}}) must round-trip losslessly"
    );

    // 1b. Query() with nested arrays, nested dicts, and tuples round-trips losslessly (T1-F2).
    let report = client
        .query("power-plan", &BTreeMap::new(), Start::Never)
        .expect("query");
    assert_eq!(
        report.get("counts"),
        Some(&ParamValue::List(vec![
            ParamValue::Uint(10),
            ParamValue::Uint(20),
        ]))
    );
    let mut expected_sub = BTreeMap::new();
    expected_sub.insert("k".to_owned(), ParamValue::Str("v".to_owned()));
    let mut expected_nested = BTreeMap::new();
    expected_nested.insert("sub_map".to_owned(), ParamValue::Map(expected_sub));
    expected_nested.insert(
        "tags".to_owned(),
        ParamValue::StrList(vec!["a".to_owned(), "b".to_owned()]),
    );
    assert_eq!(
        report.get("nested"),
        Some(&ParamValue::Map(expected_nested))
    );
    assert_eq!(
        report.get("pair"),
        Some(&ParamValue::List(vec![
            ParamValue::Str("item".to_owned()),
            ParamValue::Uint(7),
        ]))
    );

    // 2. Plan + Apply with Progress + JobFinished signal and ALLOW_INTERACTIVE_AUTH flag (M02).
    let (_ldir, limits) = fixture_limits().expect("fixture limits");
    let plan = client
        .plan("power-plan", &BTreeMap::new(), Start::Never)
        .expect("plan");
    let g = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
    let intent = ConfirmedIntent::for_plan(&plan, g, &limits).expect("intent");

    let mut progress_seen = Vec::new();
    let status = client
        .apply(intent, &limits, |ev| progress_seen.push(ev))
        .expect("apply");
    assert_eq!(status.state, JobState::Finished);
    assert_eq!(status.tx_id, "tx-42");
    assert_eq!(progress_seen.len(), 1);
    assert_eq!(state.apply_hits.load(Ordering::SeqCst), 1);
    assert!(
        state.apply_saw_interactive_auth.load(Ordering::SeqCst),
        "Apply must set D-Bus ALLOW_INTERACTIVE_AUTH header flag"
    );

    // 3. Stale intent refused BEFORE sending Apply (apply_hits unchanged).
    let tiny = limits.tighten(5_000, 1);
    let g_stale = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
    let stale_intent = ConfirmedIntent::for_plan(&plan, g_stale, &limits).expect("intent");
    std::thread::sleep(Duration::from_millis(10));
    let stale_err = client
        .apply(stale_intent, &tiny, |_| {})
        .expect_err("stale intent must fail");
    assert!(
        matches!(stale_err, ClientError::Mint(MintError::StaleToken)),
        "expected StaleToken, got {stale_err:?}"
    );
    assert_eq!(state.apply_hits.load(Ordering::SeqCst), 1);

    // 4. Raced JobFinished recovered by post-subscribe Job() poll.
    state.race_finish_immediately.store(true, Ordering::SeqCst);
    let g_race = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
    let race_intent = ConfirmedIntent::for_plan(&plan, g_race, &limits).expect("intent");
    let raced_status = client
        .apply(race_intent, &limits, |_| {})
        .expect("raced apply");
    assert_eq!(raced_status.state, JobState::Finished);
    assert_eq!(raced_status.tx_id, "tx-raced");

    // 5. Apply timeout NEVER retries (hits increments by exactly 1).
    state.timeout_apply.store(true, Ordering::SeqCst);
    let before_apply_hits = state.apply_hits.load(Ordering::SeqCst);
    let g_to = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
    let to_intent = ConfirmedIntent::for_plan(&plan, g_to, &limits).expect("intent");
    let err = client
        .apply(to_intent, &limits, |_| {})
        .expect_err("timeout");
    assert!(matches!(err, ClientError::Transport { .. }));
    assert_eq!(
        state.apply_hits.load(Ordering::SeqCst),
        before_apply_hits + 1,
        "Apply must NEVER retry on timeout"
    );

    // 6. CancelJob timeout NEVER retries (hits increments by exactly 1).
    state.timeout_cancel.store(true, Ordering::SeqCst);
    let err = client.cancel_job("job-42").expect_err("cancel timeout");
    assert!(matches!(err, ClientError::Transport { .. }));
    assert_eq!(
        state.cancel_hits.load(Ordering::SeqCst),
        1,
        "CancelJob must NEVER retry on timeout"
    );

    // 7. Helper typed D-Bus error names map to ClientError::Helper(Privileged1Error::...).
    for expected in [
        Privileged1Error::SeparatePathRequired,
        Privileged1Error::PlanExpired,
        Privileged1Error::ConfigUntrusted,
        Privileged1Error::AuthDismissed,
        Privileged1Error::ConfirmationMismatch,
    ] {
        *state.return_error_on_plan.lock().expect("lock") = Some(expected.dbus_name().to_owned());
        let err = client
            .plan("power-plan", &BTreeMap::new(), Start::Never)
            .expect_err("helper error");
        assert!(
            matches!(err, ClientError::Helper(actual) if actual == expected),
            "expected ClientError::Helper({expected:?}), got {err:?}"
        );
    }
    *state.return_error_on_plan.lock().expect("lock") = None;

    // 8. op_count = u64::MAX must NOT panic on deadline calculation (S2-03).
    state.timeout_apply.store(false, Ordering::SeqCst);
    state.race_finish_immediately.store(false, Ordering::SeqCst);
    state.huge_op_count.store(true, Ordering::SeqCst);
    let huge_plan = client
        .plan("power-plan", &BTreeMap::new(), Start::Never)
        .expect("huge plan");
    assert_eq!(huge_plan.op_count(), u64::MAX);
    let g_huge = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
    let huge_intent = ConfirmedIntent::for_plan(&huge_plan, g_huge, &limits).expect("intent");
    let huge_status = client
        .apply(huge_intent, &limits, |_| {})
        .expect("apply with u64::MAX op_count must not panic");
    assert_eq!(huge_status.state, JobState::Finished);
    state.huge_op_count.store(false, Ordering::SeqCst);
}

#[test]
fn apply_ignores_spoofed_sender_and_mismatched_job_id_signals() {
    let tbus = TestBus::session_like().expect("test bus");
    let ex = ouro_test::exec();
    let cfg = IpcConfig::default();

    let state = FakeState::default();
    state
        .emit_mismatched_job_first
        .store(true, Ordering::SeqCst);
    state.delay_real_finish_ms.store(100, Ordering::SeqCst);

    let helper_bus =
        Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("helper bus");
    let _name = helper_bus
        .own_name(PRIVILEGED_BUS_NAME, NameMode::Unique)
        .expect("own name");
    let _served = helper_bus
        .serve(
            PRIVILEGED_PATH,
            FakePrivileged1 {
                state: state.clone(),
            },
            Version::new(1, 0, &[]),
        )
        .expect("serve");

    let client_bus =
        Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("client bus");
    let client = Client::new(
        client_bus,
        ClientConfig {
            plan_timeout_ms: 2_000,
            start_retries: 1,
            read_retries: 1,
            interactive_timeout_ms: 2_000,
        },
    )
    .expect("client");

    let (_ldir, limits) = fixture_limits().expect("fixture limits");
    let plan = client
        .plan("power-plan", &BTreeMap::new(), Start::Never)
        .expect("plan");
    let g = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
    let intent = ConfirmedIntent::for_plan(&plan, g, &limits).expect("intent");

    // Spawn a second bus connection that emits a spoofed JobFinished for job-42 before the real
    // helper finishes (kills M13). The real helper also emits JobFinished for job-other before
    // job-42 (kills M14).
    let addr = tbus.address.clone();
    let ex_spoof = ex.clone();
    let _spoof_handle = ex.async_spawn("spoof-job-finished", async move {
        ex_spoof.sleep(Duration::from_millis(30)).await;
        if let Ok(conn) = zbus::connection::Builder::address(addr.as_str())
            .build()
            .await
        {
            let empty: HashMap<String, OwnedVariant> = HashMap::new();
            let _ = conn
                .emit_signal(
                    None::<&str>,
                    PRIVILEGED_PATH,
                    PRIVILEGED_IFACE,
                    "JobFinished",
                    &("job-42", "tx-spoofed", "applied", empty),
                )
                .await;
        }
    });

    let status = client
        .apply(intent, &limits, |_| {})
        .expect("apply must wait for real helper's JobFinished");
    assert_eq!(status.state, JobState::Finished);
    assert_eq!(
        status.tx_id, "tx-42",
        "Client::apply must ignore spoofed-sender and mismatched-job_id JobFinished signals"
    );
}

#[test]
fn apply_when_helper_not_running_returns_not_running_without_activating() {
    let ex = ouro_test::exec();
    let cfg = IpcConfig::default();
    let (_ldir, limits) = fixture_limits().expect("fixture limits");

    // Obtain a valid PlanReply from a running helper on an isolated TestBus.
    let plan = {
        let tbus_plan = TestBus::session_like().expect("plan test bus");
        let helper_bus = Bus::connect(ex, BusKind::Address(tbus_plan.address.clone()), &cfg)
            .expect("helper bus");
        let _name = helper_bus
            .own_name(PRIVILEGED_BUS_NAME, NameMode::Unique)
            .expect("own name");
        let _served = helper_bus
            .serve(
                PRIVILEGED_PATH,
                FakePrivileged1 {
                    state: FakeState::default(),
                },
                Version::new(1, 0, &[]),
            )
            .expect("serve");
        let plan_client_bus = Bus::connect(ex, BusKind::Address(tbus_plan.address.clone()), &cfg)
            .expect("plan client bus");
        let plan_client = Client::new(plan_client_bus, ClientConfig::default()).expect("client");
        plan_client
            .plan("power-plan", &BTreeMap::new(), Start::Never)
            .expect("plan")
    };

    // Now call Client::apply on a bus where the helper is activatable but NOT running.
    let tbus_empty = TestBus::session_like()
        .expect("empty test bus")
        .with_activatable(PRIVILEGED_BUS_NAME)
        .expect("activatable");
    let bus =
        Bus::connect(ex, BusKind::Address(tbus_empty.address.clone()), &cfg).expect("client bus");
    let client = Client::new(bus, ClientConfig::default()).expect("client");
    let g = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
    let intent = ConfirmedIntent::for_plan(&plan, g, &limits).expect("intent");

    let err = client
        .apply(intent, &limits, |_| {})
        .expect_err("Apply when helper is not running must return NotRunning");
    assert!(
        matches!(err, ClientError::NotRunning),
        "expected ClientError::NotRunning, got {err:?}"
    );
    tbus_empty
        .assert_no_activation()
        .expect("Apply must NEVER activate the helper");
}
