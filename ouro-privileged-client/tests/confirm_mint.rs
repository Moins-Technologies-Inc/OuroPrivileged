//! R19 confirmation mint contract and `ConfirmLimits::load_from` tests (CORE-009d).
#![cfg(feature = "confirm")]
#![expect(clippy::disallowed_methods, reason = "tests mint gestures")]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::Duration;

use ouro_config::SystemRoot;
use ouro_config::fs::RealFs;
use ouro_ipc::{Bus, BusKind, CommandReply, Instance, IpcConfig, Origin, single_instance};
use ouro_privileged_client::confirm::{
    ClickTarget, ConfirmLimits, ConfirmTarget, Confirmed, GestureKind, MintError, Requirement,
    Strength, UserGesture,
};
use ouro_privileged_client::{ParamValue, PlanReply};
use ouro_test::dbus::TestBus;
use tempfile::TempDir;

#[derive(Debug, Clone, PartialEq, Eq)]
enum DemoTarget {
    PowerPlan(String),
    ProtectedUnit(String),
    RemovePrinter(String),
    SystemStartUnit(String),
    RiskyAck,
}

impl ConfirmTarget for DemoTarget {
    fn requirement(&self) -> Requirement {
        match self {
            Self::PowerPlan(_) | Self::SystemStartUnit(_) => Requirement::Click,
            Self::ProtectedUnit(unit) => Requirement::Phrase {
                expected: format!("FORCE {unit}"),
                root_shell_ack: false,
            },
            Self::RemovePrinter(name) => Requirement::Phrase {
                expected: format!("REMOVE {name}"),
                root_shell_ack: false,
            },
            Self::RiskyAck => Requirement::Phrase {
                expected: "ENABLE HARDWARE SIGN-IN".to_owned(),
                root_shell_ack: true,
            },
        }
    }
}

impl ClickTarget for DemoTarget {
    fn matches_plan(&self, plan: &PlanReply) -> bool {
        match self {
            Self::PowerPlan(mode) => {
                plan.recipe() == "power-plan"
                    && plan.params().get("mode") == Some(&ParamValue::Str(mode.clone()))
            }
            Self::SystemStartUnit(unit) => {
                plan.recipe() == "unit-control"
                    && plan.params().get("unit") == Some(&ParamValue::Str(unit.clone()))
            }
            Self::ProtectedUnit(_) | Self::RemovePrinter(_) | Self::RiskyAck => false,
        }
    }
}

#[derive(Debug, Clone)]
struct DynamicReqTarget {
    id: &'static str,
    req: Requirement,
}

impl PartialEq for DynamicReqTarget {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl ConfirmTarget for DynamicReqTarget {
    fn requirement(&self) -> Requirement {
        self.req.clone()
    }
}

fn current_uid() -> Result<u32, std::io::Error> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata("/proc/self")?.uid())
}

fn write_fixture_config(
    gesture_ms: Option<u32>,
    token_ms: Option<u32>,
    include_system: bool,
    include_privileged: bool,
) -> Result<TempDir, std::io::Error> {
    let dir = TempDir::new()?;
    let etc = dir.path().join("etc/ouro");
    fs::create_dir_all(&etc)?;
    fs::set_permissions(&etc, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(dir.path().join("etc"), fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;

    if include_system {
        let sys_path = etc.join("system.toml");
        fs::write(&sys_path, "# system base\n")?;
        fs::set_permissions(&sys_path, fs::Permissions::from_mode(0o644))?;
    }
    if include_privileged {
        let mut body = String::from("[privileged.confirm]\n");
        if let Some(g) = gesture_ms {
            body.push_str(&format!("gesture_max_age_ms = {g}\n"));
        }
        if let Some(t) = token_ms {
            body.push_str(&format!("token_max_age_ms = {t}\n"));
        }
        let priv_path = etc.join("privileged.toml");
        fs::write(&priv_path, body)?;
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o644))?;
    }
    Ok(dir)
}

fn load_fixture_limits(dir: &Path) -> Result<ConfirmLimits, MintError> {
    let uid = current_uid().map_err(|_| MintError::LimitsUntrusted)?;
    let root = SystemRoot::fixture(&RealFs, dir, uid).map_err(|_| MintError::LimitsUntrusted)?;
    ConfirmLimits::load_from(root)
}

#[test]
fn confirm_limits_load_trust_clamping_missing_and_tighten() {
    // 1. Valid fixture loads exact values and tighten never loosens (R4-4).
    let ok_dir = write_fixture_config(Some(2_000), Some(20_000), true, true).expect("fixture");
    let limits = load_fixture_limits(ok_dir.path()).expect("valid limits");
    assert_eq!(limits.gesture_max_age(), Duration::from_millis(2_000));
    assert_eq!(limits.token_max_age(), Duration::from_millis(20_000));

    let tightened = limits.tighten(5_000, 60_000);
    assert_eq!(tightened.gesture_max_age(), Duration::from_millis(2_000));
    assert_eq!(tightened.token_max_age(), Duration::from_millis(20_000));

    let stricter = limits.tighten(500, 1_500);
    assert_eq!(stricter.gesture_max_age(), Duration::from_millis(500));
    assert_eq!(stricter.token_max_age(), Duration::from_millis(1_500));

    // 2. Missing system.toml -> LimitsUntrusted.
    let no_sys = write_fixture_config(Some(2_000), Some(20_000), false, true).expect("fixture");
    assert_eq!(
        load_fixture_limits(no_sys.path()),
        Err(MintError::LimitsUntrusted)
    );

    // 3. Missing privileged.toml -> LimitsUntrusted.
    let no_priv = write_fixture_config(Some(2_000), Some(20_000), true, false).expect("fixture");
    assert_eq!(
        load_fixture_limits(no_priv.path()),
        Err(MintError::LimitsUntrusted)
    );

    // 4. Missing key -> LimitsUntrusted (no compiled default at runtime).
    let missing_key = write_fixture_config(Some(2_000), None, true, true).expect("fixture");
    assert_eq!(
        load_fixture_limits(missing_key.path()),
        Err(MintError::LimitsUntrusted)
    );

    // 5. Group-writable privileged.toml -> LimitsUntrusted.
    let gw = write_fixture_config(Some(2_000), Some(20_000), true, true).expect("fixture");
    fs::set_permissions(
        gw.path().join("etc/ouro/privileged.toml"),
        fs::Permissions::from_mode(0o664),
    )
    .expect("chmod 0664");
    assert_eq!(
        load_fixture_limits(gw.path()),
        Err(MintError::LimitsUntrusted)
    );

    // 6. Wrong owner (expected uid != file uid) -> LimitsUntrusted.
    let wrong_owner = write_fixture_config(Some(2_000), Some(20_000), true, true).expect("fixture");
    let other_uid = current_uid().expect("uid").wrapping_add(1);
    let bad_root = SystemRoot::fixture(&RealFs, wrong_owner.path(), other_uid).expect("root");
    assert_eq!(
        ConfirmLimits::load_from(bad_root),
        Err(MintError::LimitsUntrusted)
    );

    // 7. Symlink privileged.toml -> LimitsUntrusted.
    let sym = write_fixture_config(Some(2_000), Some(20_000), true, false).expect("fixture");
    let real_file = sym.path().join("etc/ouro/real.toml");
    fs::write(
        &real_file,
        "[privileged.confirm]\ngesture_max_age_ms = 2000\ntoken_max_age_ms = 20000\n",
    )
    .expect("write real");
    symlink(&real_file, sym.path().join("etc/ouro/privileged.toml")).expect("symlink");
    assert_eq!(
        load_fixture_limits(sym.path()),
        Err(MintError::LimitsUntrusted)
    );

    // 8. Values above maxima clamp to 5000 / 60000 with warn log.
    let big = write_fixture_config(Some(99_999), Some(600_000), true, true).expect("fixture");
    let (layer, captured) = ouro_test::log::CaptureLayer::with_stderr_mirror(false);
    let clamped = layer.with_default(|| load_fixture_limits(big.path()));
    let clamped = clamped.expect("clamped limits");
    assert_eq!(clamped.gesture_max_age(), Duration::from_millis(5_000));
    assert_eq!(clamped.token_max_age(), Duration::from_millis(60_000));
    assert!(
        captured
            .events()
            .iter()
            .any(|ev| ev.level == tracing::Level::WARN),
        "clamping must emit a WARN log"
    );

    // 9. User-layer file in config/ouro/config.toml has zero effect.
    let user_dir = ok_dir.path().join("config/ouro");
    fs::create_dir_all(&user_dir).expect("mkdir user");
    fs::write(
        user_dir.join("config.toml"),
        "[privileged.confirm]\ngesture_max_age_ms = 5000\ntoken_max_age_ms = 60000\n",
    )
    .expect("write user");
    let reloaded = load_fixture_limits(ok_dir.path()).expect("reloaded");
    assert_eq!(reloaded.gesture_max_age(), Duration::from_millis(2_000));
    assert_eq!(reloaded.token_max_age(), Duration::from_millis(20_000));
}

#[test]
fn mint_strength_check_and_staleness() {
    let dir = write_fixture_config(Some(5_000), Some(60_000), true, true).expect("fixture");
    let limits = load_fixture_limits(dir.path()).expect("limits");

    // N2: Click gesture for ProtectedUnit or RemovePrinter -> GestureTooWeak
    let g_click = UserGesture::from_surface(GestureKind::Click, None, false).expect("click");
    assert_eq!(
        Confirmed::mint(
            DemoTarget::ProtectedUnit("sshd.service".into()),
            g_click,
            &limits
        )
        .unwrap_err(),
        MintError::GestureTooWeak
    );
    let g_click2 = UserGesture::from_surface(GestureKind::Click, None, false).expect("click");
    assert_eq!(
        Confirmed::mint(
            DemoTarget::RemovePrinter("office".into()),
            g_click2,
            &limits
        )
        .unwrap_err(),
        MintError::GestureTooWeak
    );

    // N2: Click gesture for SystemStartUnit (Force::None) -> succeeds
    let g_click3 = UserGesture::from_surface(GestureKind::Click, None, false).expect("click");
    let tok_start = Confirmed::mint(
        DemoTarget::SystemStartUnit("cups.service".into()),
        g_click3,
        &limits,
    )
    .expect("click mints system start");
    assert_eq!(tok_start.strength(), Strength::Click);

    // Phrase mismatch and missing root_shell_ack
    let g_bad_phrase =
        UserGesture::from_surface(GestureKind::Phrase, Some("WRONG".into()), true).expect("g");
    assert_eq!(
        Confirmed::mint(DemoTarget::RiskyAck, g_bad_phrase, &limits).unwrap_err(),
        MintError::PhraseMismatch
    );
    let g_no_ack = UserGesture::from_surface(
        GestureKind::Phrase,
        Some("ENABLE HARDWARE SIGN-IN".into()),
        false,
    )
    .expect("g");
    assert_eq!(
        Confirmed::mint(DemoTarget::RiskyAck, g_no_ack, &limits).unwrap_err(),
        MintError::RootShellNotAcknowledged
    );

    // Valid phrase + ack
    let g_ok = UserGesture::from_surface(
        GestureKind::Phrase,
        Some("ENABLE HARDWARE SIGN-IN".into()),
        true,
    )
    .expect("g");
    let tok_phrase = Confirmed::mint(DemoTarget::RiskyAck, g_ok, &limits).expect("phrase mint");
    assert_eq!(tok_phrase.strength(), Strength::Phrase);
    assert!(tok_phrase.check(&DemoTarget::RiskyAck, &limits).is_ok());
    assert_eq!(
        tok_phrase.check(&DemoTarget::PowerPlan("balanced".into()), &limits),
        Err(MintError::TargetMismatch)
    );

    // Confirmed::check returns GestureTooWeak when expected requirement > token strength
    let click_dyn = DynamicReqTarget {
        id: "action-1",
        req: Requirement::Click,
    };
    let phrase_dyn = DynamicReqTarget {
        id: "action-1",
        req: Requirement::Phrase {
            expected: "CONFIRM".to_owned(),
            root_shell_ack: false,
        },
    };
    let g_dyn = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
    let tok_dyn = Confirmed::mint(click_dyn.clone(), g_dyn, &limits).expect("dyn mint");
    assert_eq!(tok_dyn.check(&click_dyn, &limits), Ok(()));
    assert_eq!(
        tok_dyn.check(&phrase_dyn, &limits),
        Err(MintError::GestureTooWeak)
    );

    // N5: Stale gesture and Confirmed::check StaleToken
    let tiny = limits.tighten(1, 1);
    let g_stale = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
    std::thread::sleep(Duration::from_millis(10));
    assert_eq!(
        Confirmed::mint(DemoTarget::PowerPlan("balanced".into()), g_stale, &tiny).unwrap_err(),
        MintError::StaleGesture
    );
    assert_eq!(tok_dyn.check(&click_dyn, &tiny), Err(MintError::StaleToken));
}

#[test]
fn real_single_instance_forwarded_handler_refuses_mint_and_gestures() {
    let dir = write_fixture_config(Some(5_000), Some(60_000), true, true).expect("fixture");
    let limits = load_fixture_limits(dir.path()).expect("limits");

    // Pre-mint a local gesture BEFORE entering the forwarded handler so Confirmed::mint is
    // exercised directly under Origin::Forwarded.
    let g_for_mint = UserGesture::from_surface(GestureKind::Click, None, false).expect("local g");
    let g_slot = std::sync::Mutex::new(Some(g_for_mint));

    let tbus = TestBus::session_like().expect("test bus");
    let ex = ouro_test::exec();
    let cfg = IpcConfig::default();

    let primary_bus =
        Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("primary bus");
    let app_name = "tech.moins.Ouro.TestMintForwardBase";
    let primary = single_instance(&primary_bus, app_name, &[], move |_cmd| {
        let r1 = UserGesture::from_surface(GestureKind::Click, None, false);
        let r2 = UserGesture::from_tty("confirm: ");
        let r3 = Confirmed::mint(
            DemoTarget::PowerPlan("balanced".into()),
            g_slot.lock().expect("lock").take().expect("gesture"),
            &limits,
        );

        let all_not_local = matches!(r1, Err(MintError::NotLocal(Origin::Forwarded)))
            && matches!(r2, Err(MintError::NotLocal(Origin::Forwarded)))
            && matches!(r3, Err(MintError::NotLocal(Origin::Forwarded)));

        CommandReply {
            exit: if all_not_local { 0 } else { 1 },
            stdout: format!("{all_not_local}"),
            stderr: String::new(),
        }
    })
    .expect("primary");
    assert!(matches!(primary, Instance::Primary(_)));

    let secondary_bus =
        Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("secondary bus");
    let res = single_instance(
        &secondary_bus,
        app_name,
        &[OsString::from("probe")],
        |_| unreachable!(),
    )
    .expect("forward");
    assert!(
        matches!(res, Instance::Forwarded { exit: 0, .. }),
        "expected from_surface, from_tty, and Confirmed::mint to return NotLocal(Forwarded), got {res:?}"
    );
}

#[cfg(feature = "client")]
mod with_client {
    use std::collections::{BTreeMap, HashMap};

    use ouro_ipc::{NameMode, Version};
    use ouro_privileged_client::confirm::ConfirmedIntent;
    use ouro_privileged_client::{
        Client, ClientConfig, PRIVILEGED_BUS_NAME, PRIVILEGED_PATH, Start,
    };
    use zbus::{OwnedVariant, interface};

    use super::*;

    struct FakePlanHelper;

    #[interface(name = "tech.moins.Ouro.Privileged1")]
    impl FakePlanHelper {
        async fn plan(
            &self,
            recipe: &str,
            params: HashMap<String, OwnedVariant>,
        ) -> zbus::fdo::Result<(
            String,
            String,
            HashMap<String, OwnedVariant>,
            HashMap<String, OwnedVariant>,
        )> {
            let plan_id = params
                .get("plan_id_override")
                .and_then(|v| match &**v {
                    zbus::Variant::Str(s) => Some(s.as_str().to_owned()),
                    _ => None,
                })
                .unwrap_or_else(|| format!("plan-{recipe}"));
            let digest = params
                .get("digest_override")
                .and_then(|v| match &**v {
                    zbus::Variant::Str(s) => Some(s.as_str().to_owned()),
                    _ => None,
                })
                .unwrap_or_else(|| "digest-abc".to_owned());

            let mut confirm = HashMap::new();
            let mut plan = HashMap::new();
            if recipe == "hardware-auth" {
                confirm.insert(
                    "kind".to_owned(),
                    OwnedVariant::from(zbus::Str::from("phrase")),
                );
                confirm.insert(
                    "expected".to_owned(),
                    OwnedVariant::from(zbus::Str::from("ENABLE HARDWARE SIGN-IN")),
                );
                confirm.insert("root_shell_ack".to_owned(), OwnedVariant::from(true));
                plan.insert(
                    "tier".to_owned(),
                    OwnedVariant::from(zbus::Str::from("risky")),
                );
            } else {
                confirm.insert(
                    "kind".to_owned(),
                    OwnedVariant::from(zbus::Str::from("click")),
                );
                plan.insert(
                    "tier".to_owned(),
                    OwnedVariant::from(zbus::Str::from("low")),
                );
            }
            plan.insert("op_count".to_owned(), OwnedVariant::from(1u64));
            plan.insert("action_timeout_s".to_owned(), OwnedVariant::from(30u64));
            Ok((plan_id, digest, confirm, plan))
        }
    }

    fn plan_via_client(
        client: &Client,
        recipe: &str,
        extra: &[(&str, &str)],
    ) -> Result<PlanReply, ouro_privileged_client::ClientError> {
        let mut params = BTreeMap::new();
        for (k, v) in extra {
            params.insert((*k).to_owned(), ParamValue::Str((*v).to_owned()));
        }
        client.plan(recipe, &params, Start::Never)
    }

    #[test]
    fn into_plan_intent_check_plan_digest_mismatch_and_staleness() {
        let dir = write_fixture_config(Some(5_000), Some(60_000), true, true).expect("fixture");
        let limits = load_fixture_limits(dir.path()).expect("limits");

        let tbus = TestBus::session_like().expect("test bus");
        let ex = ouro_test::exec();
        let cfg = IpcConfig::default();

        let helper_bus =
            Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("helper bus");
        let _name = helper_bus
            .own_name(PRIVILEGED_BUS_NAME, NameMode::Unique)
            .expect("own name");
        let _served = helper_bus
            .serve(PRIVILEGED_PATH, FakePlanHelper, Version::new(1, 0, &[]))
            .expect("serve");

        let client_bus =
            Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("client bus");
        let client = Client::new(client_bus, ClientConfig::default()).expect("client");

        let snap_plan = plan_via_client(&client, "snapshots", &[("config", "root")]).expect("plan");
        let wrong_mode_plan = plan_via_client(
            &client,
            "power-plan",
            &[("mode", "performance"), ("plan_id_override", "p-perf")],
        )
        .expect("plan");
        let ok_plan = plan_via_client(
            &client,
            "power-plan",
            &[
                ("mode", "balanced"),
                ("plan_id_override", "p-bal"),
                ("digest_override", "digest-1"),
            ],
        )
        .expect("plan");
        let same_id_diff_digest = plan_via_client(
            &client,
            "power-plan",
            &[
                ("mode", "balanced"),
                ("plan_id_override", "p-bal"),
                ("digest_override", "digest-2"),
            ],
        )
        .expect("plan");
        let phrase_plan = plan_via_client(&client, "hardware-auth", &[]).expect("plan");

        // N3: PowerPlan(balanced) offered snapshots plan / wrong mode / Phrase plan
        let g1 = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
        let t1 =
            Confirmed::mint(DemoTarget::PowerPlan("balanced".into()), g1, &limits).expect("t1");
        assert_eq!(
            t1.into_plan_intent(&snap_plan, &limits).unwrap_err(),
            MintError::TargetMismatch
        );

        let g2 = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
        let t2 =
            Confirmed::mint(DemoTarget::PowerPlan("balanced".into()), g2, &limits).expect("t2");
        assert_eq!(
            t2.into_plan_intent(&wrong_mode_plan, &limits).unwrap_err(),
            MintError::TargetMismatch
        );

        let g3 = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
        let t3 =
            Confirmed::mint(DemoTarget::PowerPlan("balanced".into()), g3, &limits).expect("t3");
        assert_eq!(
            t3.into_plan_intent(&phrase_plan, &limits).unwrap_err(),
            MintError::NotClickEligible
        );

        // M24: into_plan_intent staleness with tighten(..., 1) + sleep -> StaleToken
        let tiny_token = limits.tighten(5_000, 1);
        let g_stale_tok = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
        let t_stale = Confirmed::mint(
            DemoTarget::PowerPlan("balanced".into()),
            g_stale_tok,
            &limits,
        )
        .expect("t_stale");
        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(
            t_stale.into_plan_intent(&ok_plan, &tiny_token).unwrap_err(),
            MintError::StaleToken
        );

        // Valid conversion + check_plan (including M15: same plan_id, different digest)
        let g4 = UserGesture::from_surface(GestureKind::Click, None, false).expect("g");
        let t4 =
            Confirmed::mint(DemoTarget::PowerPlan("balanced".into()), g4, &limits).expect("t4");
        let intent = t4
            .into_plan_intent(&ok_plan, &limits)
            .expect("matching Click plan converts");

        assert!(intent.check_plan(&ok_plan, &limits).is_ok());
        assert_eq!(
            intent.check_plan(&wrong_mode_plan, &limits),
            Err(MintError::TargetMismatch)
        );
        assert_eq!(
            intent.check_plan(&same_id_diff_digest, &limits),
            Err(MintError::TargetMismatch)
        );
        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(
            intent.check_plan(&ok_plan, &tiny_token),
            Err(MintError::StaleToken)
        );
    }

    #[test]
    fn real_single_instance_forwarded_handler_refuses_for_plan_and_into_plan_intent() {
        let dir = write_fixture_config(Some(5_000), Some(60_000), true, true).expect("fixture");
        let limits = load_fixture_limits(dir.path()).expect("limits");

        let tbus = TestBus::session_like().expect("test bus");
        let ex = ouro_test::exec();
        let cfg = IpcConfig::default();

        let helper_bus =
            Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("helper bus");
        let _name = helper_bus
            .own_name(PRIVILEGED_BUS_NAME, NameMode::Unique)
            .expect("own name");
        let _served = helper_bus
            .serve(PRIVILEGED_PATH, FakePlanHelper, Version::new(1, 0, &[]))
            .expect("serve");

        let client_bus =
            Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("client bus");
        let client = Client::new(client_bus, ClientConfig::default()).expect("client");
        let plan = plan_via_client(&client, "power-plan", &[("mode", "balanced")]).expect("plan");

        // Pre-mint a local token and a local gesture BEFORE entering the forwarded handler.
        let g_local = UserGesture::from_surface(GestureKind::Click, None, false).expect("local g");
        let local_tok = Confirmed::mint(DemoTarget::PowerPlan("balanced".into()), g_local, &limits)
            .expect("tok");
        let g_for_plan =
            UserGesture::from_surface(GestureKind::Click, None, false).expect("for_plan g");
        let tok_slot = std::sync::Mutex::new(Some(local_tok));
        let gesture_slot = std::sync::Mutex::new(Some(g_for_plan));

        let primary_bus =
            Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("primary bus");
        let app_name = "tech.moins.Ouro.TestMintForwardPlan";
        let primary = single_instance(&primary_bus, app_name, &[], move |_cmd| {
            let r_into = tok_slot
                .lock()
                .expect("lock")
                .take()
                .expect("token")
                .into_plan_intent(&plan, &limits);
            let r_for_plan = ConfirmedIntent::for_plan(
                &plan,
                gesture_slot.lock().expect("lock").take().expect("gesture"),
                &limits,
            );

            let all_not_local = matches!(r_into, Err(MintError::NotLocal(Origin::Forwarded)))
                && matches!(r_for_plan, Err(MintError::NotLocal(Origin::Forwarded)));

            CommandReply {
                exit: if all_not_local { 0 } else { 1 },
                stdout: format!("{all_not_local}"),
                stderr: String::new(),
            }
        })
        .expect("primary");
        assert!(matches!(primary, Instance::Primary(_)));

        let secondary_bus =
            Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("secondary bus");
        let res = single_instance(
            &secondary_bus,
            app_name,
            &[OsString::from("probe")],
            |_| unreachable!(),
        )
        .expect("forward");
        assert!(
            matches!(res, Instance::Forwarded { exit: 0, .. }),
            "expected into_plan_intent and for_plan to return NotLocal(Forwarded), got {res:?}"
        );
    }
}
