//! Separate test binary to verify `Client::new` fails with `ClientError::R19Conflict`
//! when another conflicting R19 allow-list is already registered for `PRIVILEGED_BUS_NAME`.
#![cfg(feature = "client")]

use ouro_ipc::{Bus, BusKind, IpcConfig, r19};
use ouro_privileged_client::{Client, ClientConfig, ClientError, PRIVILEGED_BUS_NAME};

#[test]
fn conflicting_r19_registration_fails_client_new() {
    let ex = ouro_test::exec();
    r19::register(PRIVILEGED_BUS_NAME, &["Recipes"]).expect("seed conflicting registration");
    let bus = Bus::lazy(ex, BusKind::Session, &IpcConfig::default());
    let err = Client::new(bus, ClientConfig::default()).expect_err("must fail on R19Conflict");
    assert!(
        matches!(err, ClientError::R19Conflict { .. }),
        "expected ClientError::R19Conflict, got {err:?}"
    );
}
