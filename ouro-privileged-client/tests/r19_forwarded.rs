//! R19 forwarded-origin registration test (CORE-009d):
//! A forwarded `Job` call succeeds ONLY after `Client::new` registers `READ_ONLY_MEMBERS`,
//! while `Apply` and `CancelJob` remain hard-denied under `Origin::Forwarded`.
#![cfg(feature = "client")]

use std::collections::HashMap;
use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use ouro_ipc::{
    Bus, BusKind, CallOpts, CommandReply, Instance, IpcConfig, IpcError, NameMode, Origin, Target,
    Version, current_origin, single_instance,
};
use ouro_privileged_client::{
    Client, ClientConfig, PRIVILEGED_BUS_NAME, PRIVILEGED_IFACE, PRIVILEGED_PATH,
};
use ouro_test::dbus::TestBus;
use zbus::OwnedVariant;
use zbus::interface;

struct FakePrivilegedForR19 {
    job_hits: Arc<AtomicU32>,
    apply_hits: Arc<AtomicU32>,
    cancel_hits: Arc<AtomicU32>,
}

#[interface(name = "tech.moins.Ouro.Privileged1")]
impl FakePrivilegedForR19 {
    fn job(&self, _job_id: &str) -> (String, String, String, HashMap<String, OwnedVariant>) {
        self.job_hits.fetch_add(1, Ordering::SeqCst);
        (
            "finished".to_owned(),
            "tx-1".to_owned(),
            "applied".to_owned(),
            HashMap::new(),
        )
    }

    fn apply(
        &self,
        _plan_id: &str,
        _digest: &str,
        _confirmation: &str,
        _options: HashMap<String, OwnedVariant>,
    ) -> String {
        self.apply_hits.fetch_add(1, Ordering::SeqCst);
        "job-1".to_owned()
    }

    fn cancel_job(&self, _job_id: &str) {
        self.cancel_hits.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn forwarded_job_succeeds_only_after_client_new_registers_r19() {
    let tbus = TestBus::session_like().expect("test bus");
    let ex = ouro_test::exec();
    let cfg = IpcConfig::default();

    let helper_bus =
        Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("helper bus");
    let _helper_name = helper_bus
        .own_name(PRIVILEGED_BUS_NAME, NameMode::Unique)
        .expect("own privileged name");
    let job_hits = Arc::new(AtomicU32::new(0));
    let apply_hits = Arc::new(AtomicU32::new(0));
    let cancel_hits = Arc::new(AtomicU32::new(0));
    let _served = helper_bus
        .serve(
            PRIVILEGED_PATH,
            FakePrivilegedForR19 {
                job_hits: Arc::clone(&job_hits),
                apply_hits: Arc::clone(&apply_hits),
                cancel_hits: Arc::clone(&cancel_hits),
            },
            Version::new(1, 0, &[]),
        )
        .expect("serve fake privileged");

    let app_bus = Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("app bus");
    let call_bus = app_bus.clone();
    let saw_forwarded = Arc::new(AtomicBool::new(false));
    let saw_fwd_cb = Arc::clone(&saw_forwarded);

    let app_name = "tech.moins.Ouro.TestR19Forward";
    let primary = single_instance(&app_bus, app_name, &[], move |cmd| {
        if current_origin() == Origin::Forwarded {
            saw_fwd_cb.store(true, Ordering::SeqCst);
        }
        let target = Target {
            dest: PRIVILEGED_BUS_NAME,
            path: PRIVILEGED_PATH,
            iface: PRIVILEGED_IFACE,
            what: "privileged",
        };
        let mode = cmd.argv.first().and_then(|s| s.to_str()).unwrap_or("job");
        match mode {
            "job" => {
                let res: Result<(String, String, String, HashMap<String, OwnedVariant>), IpcError> =
                    call_bus.call(&target, "Job", &("job-1",), CallOpts::DEFAULT);
                match res {
                    Ok(_) => CommandReply {
                        exit: 0,
                        stdout: "ok".to_owned(),
                        stderr: String::new(),
                    },
                    Err(IpcError::ForwardedPrivileged { .. }) => CommandReply {
                        exit: 13,
                        stdout: String::new(),
                        stderr: "forwarded-privileged".to_owned(),
                    },
                    Err(err) => CommandReply {
                        exit: 99,
                        stdout: String::new(),
                        stderr: format!("{err}"),
                    },
                }
            }
            "apply" => {
                let empty: HashMap<String, OwnedVariant> = HashMap::new();
                let res: Result<String, IpcError> = call_bus.call(
                    &target,
                    "Apply",
                    &("p1", "d1", "", empty),
                    CallOpts::interactive(),
                );
                match res {
                    Err(IpcError::ForwardedPrivileged { .. }) => CommandReply {
                        exit: 13,
                        stdout: String::new(),
                        stderr: "apply-denied".to_owned(),
                    },
                    other => CommandReply {
                        exit: 99,
                        stdout: String::new(),
                        stderr: format!("{other:?}"),
                    },
                }
            }
            _ => {
                let res: Result<(), IpcError> =
                    call_bus.call(&target, "CancelJob", &("job-1",), CallOpts::DEFAULT);
                match res {
                    Err(IpcError::ForwardedPrivileged { .. }) => CommandReply {
                        exit: 13,
                        stdout: String::new(),
                        stderr: "cancel-denied".to_owned(),
                    },
                    other => CommandReply {
                        exit: 99,
                        stdout: String::new(),
                        stderr: format!("{other:?}"),
                    },
                }
            }
        }
    })
    .expect("primary single_instance");
    assert!(matches!(primary, Instance::Primary(_)));

    let secondary_bus =
        Bus::connect(ex, BusKind::Address(tbus.address.clone()), &cfg).expect("secondary bus");

    // 1. BEFORE Client::new: forwarded Job MUST be refused fail-closed.
    let before = single_instance(
        &secondary_bus,
        app_name,
        &[OsString::from("job")],
        |_| unreachable!(),
    )
    .expect("forward before Client::new");
    assert!(
        matches!(before, Instance::Forwarded { exit: 13, .. }),
        "expected exit 13 before Client::new, got {before:?}"
    );
    assert!(saw_forwarded.load(Ordering::SeqCst));
    assert_eq!(job_hits.load(Ordering::SeqCst), 0);

    // 2. Construct Client::new (registers READ_ONLY_MEMBERS with ouro_ipc::r19::register).
    let _client = Client::new(app_bus.clone(), ClientConfig::default()).expect("Client::new");

    // 3. AFTER Client::new: forwarded Job MUST succeed.
    let after = single_instance(
        &secondary_bus,
        app_name,
        &[OsString::from("job")],
        |_| unreachable!(),
    )
    .expect("forward after Client::new");
    assert!(
        matches!(after, Instance::Forwarded { exit: 0, .. }),
        "expected exit 0 after Client::new, got {after:?}"
    );
    assert_eq!(job_hits.load(Ordering::SeqCst), 1);

    // 4. Acting members Apply and CancelJob MUST stay hard-denied.
    let apply_fwd = single_instance(
        &secondary_bus,
        app_name,
        &[OsString::from("apply")],
        |_| unreachable!(),
    )
    .expect("forward apply");
    assert!(matches!(apply_fwd, Instance::Forwarded { exit: 13, .. }));
    assert_eq!(apply_hits.load(Ordering::SeqCst), 0);

    let cancel_fwd = single_instance(
        &secondary_bus,
        app_name,
        &[OsString::from("cancel")],
        |_| unreachable!(),
    )
    .expect("forward cancel");
    assert!(matches!(cancel_fwd, Instance::Forwarded { exit: 13, .. }));
    assert_eq!(cancel_hits.load(Ordering::SeqCst), 0);
}
