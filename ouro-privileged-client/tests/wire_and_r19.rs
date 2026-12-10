//! Wire types, introspection XML, READ_ONLY_MEMBERS, and credential-free signature tests.

use ouro_privileged_client::{
    INTROSPECTION_XML, PRIVILEGED_BUS_NAME, PRIVILEGED_IFACE, PRIVILEGED_PATH, Privileged1Error,
    READ_ONLY_MEMBERS,
};

#[test]
fn constants_match_core_009c_contract() {
    assert_eq!(PRIVILEGED_BUS_NAME, "tech.moins.Ouro.Privileged");
    assert_eq!(PRIVILEGED_PATH, "/tech/moins/Ouro/Privileged");
    assert_eq!(PRIVILEGED_IFACE, "tech.moins.Ouro.Privileged1");
    assert_eq!(
        READ_ONLY_MEMBERS,
        &[
            "Recipes",
            "Status",
            "Plan",
            "PlanRollback",
            "Query",
            "Transactions",
            "Transaction",
            "Pending",
            "Job",
        ]
    );
    assert!(!READ_ONLY_MEMBERS.contains(&"Apply"));
    assert!(!READ_ONLY_MEMBERS.contains(&"CancelJob"));
}

#[test]
fn introspection_xml_matches_read_only_members_and_has_no_credential_fields() {
    let node = zbus_xml::Node::from_reader(INTROSPECTION_XML.as_bytes())
        .expect("INTROSPECTION_XML must parse as valid D-Bus introspection XML");
    let iface = node
        .interfaces()
        .iter()
        .find(|i| i.name() == PRIVILEGED_IFACE)
        .expect("Privileged1 interface present in XML");

    let method_names: Vec<String> = iface
        .methods()
        .map(|m| m.name().as_str().to_owned())
        .collect();
    for member in READ_ONLY_MEMBERS {
        assert!(
            method_names.iter().any(|m| m == member),
            "READ_ONLY_MEMBERS entry {member} missing from INTROSPECTION_XML"
        );
    }
    assert!(method_names.iter().any(|m| m == "Apply"));
    assert!(method_names.iter().any(|m| m == "CancelJob"));
    assert_eq!(method_names.len(), 11);

    let signal_names: Vec<String> = iface
        .signals()
        .map(|s| s.name().as_str().to_owned())
        .collect();
    assert!(signal_names.iter().any(|s| s == "Progress"));
    assert!(signal_names.iter().any(|s| s == "JobFinished"));
    assert_eq!(signal_names.len(), 2);

    let forbidden = ["password", "passphrase", "pin", "secret", "credential"];
    for method in iface.methods() {
        let lower_m = method.name().to_ascii_lowercase();
        for bad in forbidden {
            assert!(
                !lower_m.contains(bad),
                "forbidden credential term {bad} in method {lower_m}"
            );
        }
        for arg in method.args() {
            if let Some(arg_name) = arg.name() {
                let lower_a = arg_name.to_ascii_lowercase();
                for bad in forbidden {
                    assert!(
                        !lower_a.contains(bad),
                        "forbidden credential term {bad} in arg {lower_a} of {}",
                        method.name()
                    );
                }
            }
        }
    }
}

#[test]
fn all_privileged1_error_names_roundtrip() {
    let all = Privileged1Error::ALL;
    assert_eq!(all.len(), 34);
    for err in all {
        let name = err.dbus_name();
        assert_eq!(
            Privileged1Error::from_dbus_name(name),
            Some(*err),
            "roundtrip failed for {name}"
        );
    }
    assert_eq!(
        Privileged1Error::from_dbus_name("tech.moins.Ouro.Privileged1.Error.DoesNotExist"),
        None
    );
}
