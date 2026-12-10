//! Hostile-input and positive golden tests for `console_command` (CORE-009g).
#![cfg(feature = "confirm")]

use std::fs;
use std::path::Path;

use ouro_privileged_client::console::{CleanSet, ConsoleProgram, ConsoleToken, console_command};

#[test]
fn hostile_inputs_always_return_none() {
    let hostile = [
        "",
        "foo;rm -rf /",
        "foo&bar",
        "$(id)",
        "`id`",
        "foo'bar",
        "foo\"bar",
        "foo bar",
        "foo\nbar",
        "café",
        "-x",
        "-hevil.example:631",
        "--flag",
        "=ls",
        "=foo.service",
        "=/etc/passwd",
    ];
    let overlong = "a".repeat(257);

    for bad in hostile
        .iter()
        .copied()
        .chain(std::iter::once(overlong.as_str()))
    {
        assert!(
            ConsoleToken::unit_name(bad).is_none(),
            "unit_name accepted {bad:?}"
        );
        assert!(
            ConsoleToken::nm_uuid(bad).is_none(),
            "nm_uuid accepted {bad:?}"
        );
        assert!(
            ConsoleToken::queue_name(bad).is_none(),
            "queue_name accepted {bad:?}"
        );
        assert!(ConsoleToken::tx_id(bad).is_none(), "tx_id accepted {bad:?}");
        assert!(
            ConsoleToken::recipe_id(bad).is_none(),
            "recipe_id accepted {bad:?}"
        );
        assert!(
            ConsoleToken::digest(bad).is_none(),
            "digest accepted {bad:?}"
        );
        assert!(
            ConsoleToken::user_name(bad).is_none(),
            "user_name accepted {bad:?}"
        );
        assert!(
            ConsoleToken::target_path(bad).is_none(),
            "target_path accepted {bad:?}"
        );
        assert!(
            ConsoleToken::store_path(bad).is_none(),
            "store_path accepted {bad:?}"
        );
        assert!(
            ConsoleToken::stage_path(bad).is_none(),
            "stage_path accepted {bad:?}"
        );
        assert!(
            ConsoleToken::octal_mode(bad).is_none(),
            "octal_mode accepted {bad:?}"
        );
        assert!(
            ConsoleToken::numeric_id(bad).is_none(),
            "numeric_id accepted {bad:?}"
        );
        assert!(
            ConsoleToken::basename(bad).is_none(),
            "basename accepted {bad:?}"
        );
    }

    let home_prefix = ["/", "home"].concat();
    let home_target = format!("{home_prefix}/user/x");
    let var_home_target = format!("/var{home_prefix}/user/x");
    let home_traversal = format!("/etc/..{home_prefix}/user/x");
    let forbidden_paths = [
        home_target.as_str(),
        "/tmp/x",
        "/var/tmp/x",
        "/run/user/1000/x",
        "/dev/shm/x",
        "/var/run/x",
        "/var/lock/x",
        "/proc/1/environ",
        "/dev/mqueue/x",
        var_home_target.as_str(),
        home_traversal.as_str(),
        "relative/path",
    ];
    for p in forbidden_paths {
        assert!(
            ConsoleToken::target_path(p).is_none(),
            "target_path accepted {p:?}"
        );
        assert!(
            ConsoleToken::store_path(p).is_none(),
            "store_path accepted {p:?}"
        );
        assert!(
            ConsoleToken::stage_path(p).is_none(),
            "stage_path accepted {p:?}"
        );
    }

    // Strict tx_id validation: [A-Za-z0-9._-]+, no ".", "..", "=", ":", "@", ","
    for bad_tx in [
        ".", "..", "a..b", "a=b", "a:b", "a@b", "a,b", "=tx1", "-tx1",
    ] {
        assert!(
            ConsoleToken::tx_id(bad_tx).is_none(),
            "tx_id accepted {bad_tx:?}"
        );
    }
    assert!(ConsoleToken::tx_id("20261117t015759258701z").is_some());
    assert!(ConsoleToken::tx_id("tx_01.a-b").is_some());

    // Strict unit_name validation: [A-Za-z0-9:_.@-]+, no leading '-' or '.', valid unit suffix
    for bad_unit in [
        ".service",
        "foo",
        "foo.unknown",
        "-foo.service",
        "=foo.service",
        "foo/bar.service",
        "foo=bar.service",
        "foo,bar.service",
    ] {
        assert!(
            ConsoleToken::unit_name(bad_unit).is_none(),
            "unit_name accepted {bad_unit:?}"
        );
    }
    for good_unit in [
        "cups.service",
        "foo@1.service",
        "systemd-journald.socket",
        "backup.timer",
    ] {
        assert!(
            ConsoleToken::unit_name(good_unit).is_some(),
            "unit_name rejected {good_unit:?}"
        );
    }

    // Typed octal_mode, numeric_id, and basename constructors (T1-F5 / S2-08)
    for bad_mode in ["640", "0888", "064000", "064", "-0640", "=0640", "064a"] {
        assert!(
            ConsoleToken::octal_mode(bad_mode).is_none(),
            "octal_mode accepted {bad_mode:?}"
        );
    }
    for good_mode in ["0640", "0755", "04755"] {
        assert!(
            ConsoleToken::octal_mode(good_mode).is_some(),
            "octal_mode rejected {good_mode:?}"
        );
    }

    for bad_id in ["", "-1", "=0", "0a", "1_000", "1.0"] {
        assert!(
            ConsoleToken::numeric_id(bad_id).is_none(),
            "numeric_id accepted {bad_id:?}"
        );
    }
    for good_id in ["0", "5", "1000"] {
        assert!(
            ConsoleToken::numeric_id(good_id).is_some(),
            "numeric_id rejected {good_id:?}"
        );
    }

    for bad_base in ["", ".", "..", "a/b", "/etc/hosts", "-f", "=foo"] {
        assert!(
            ConsoleToken::basename(bad_base).is_none(),
            "basename accepted {bad_base:?}"
        );
    }
    for good_base in ["RECOVERY.txt", "sshd.service", "ouro-2026.stage"] {
        assert!(
            ConsoleToken::basename(good_base).is_some(),
            "basename rejected {good_base:?}"
        );
    }
}

#[test]
fn clean_set_canonical_order_for_all_15_subsets() {
    let mut seen = 0usize;
    for mask in 1u8..16u8 {
        let mut set = CleanSet::empty();
        if mask & 1 != 0 {
            set = set.with_state();
        }
        if mask & 2 != 0 {
            set = set.with_cache();
        }
        if mask & 4 != 0 {
            set = set.with_logs();
        }
        if mask & 8 != 0 {
            set = set.with_runtime();
        }
        let s = set.as_canonical().expect("non-empty CleanSet");
        assert!(!s.starts_with('-'));
        assert!(!s.contains("all"));
        assert!(!s.contains("configuration"));
        assert!(!s.contains("fdstore"));
        let tok = ConsoleToken::clean_set(set).expect("non-empty CleanSet token");
        assert_eq!(tok.as_str(), s);
        seen += 1;
    }
    assert_eq!(seen, 15);
    assert!(CleanSet::empty().as_canonical().is_none());
    assert!(ConsoleToken::clean_set(CleanSet::empty()).is_none());
}

#[test]
fn positive_goldens_for_all_20_programs_and_cross_program_flag_rejection() {
    let line = console_command(
        ConsoleProgram::Systemctl,
        &[
            ConsoleToken::flag(ConsoleProgram::Systemctl, "--no-pager").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::Systemctl, "--no-ask-password").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::Systemctl, "clean").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::Systemctl, "--what").expect("flag"),
            ConsoleToken::clean_set(CleanSet::empty().with_runtime().with_state()).expect("what"),
            ConsoleToken::flag(ConsoleProgram::Systemctl, "--").expect("flag"),
            ConsoleToken::unit_name("demo.service").expect("unit"),
        ],
    )
    .expect("systemctl clean golden");
    assert_eq!(
        line.as_str(),
        "/usr/bin/systemctl --no-pager --no-ask-password clean --what state,runtime -- demo.service"
    );

    let local_clean = console_command(
        ConsoleProgram::OuroManagement,
        &[
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "priv").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "--local").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "apply").expect("flag"),
            ConsoleToken::recipe_id("unit-clean").expect("recipe"),
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "--unit").expect("flag"),
            ConsoleToken::unit_name("demo.service").expect("unit"),
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "--what").expect("flag"),
            ConsoleToken::clean_set(CleanSet::empty().with_state().with_cache()).expect("what"),
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "--expect-digest").expect("flag"),
            ConsoleToken::digest("abcd-1234").expect("digest"),
        ],
    )
    .expect("ouro-management unit-clean golden");
    assert_eq!(
        local_clean.as_str(),
        "/usr/bin/ouro-management priv --local apply unit-clean --unit demo.service --what state,cache --expect-digest abcd-1234"
    );

    let hw_auth = console_command(
        ConsoleProgram::OuroManagement,
        &[
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "priv").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "--local").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "apply").expect("flag"),
            ConsoleToken::recipe_id("hardware-auth").expect("recipe"),
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "--user").expect("flag"),
            ConsoleToken::user_name("alice").expect("user"),
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "--table").expect("flag"),
            ConsoleToken::table_path(),
            ConsoleToken::flag(ConsoleProgram::OuroManagement, "--expect-digest").expect("flag"),
            ConsoleToken::digest("deadbeef-0123").expect("digest"),
        ],
    )
    .expect("hardware-auth golden");
    assert_eq!(
        hw_auth.as_str(),
        "/usr/bin/ouro-management priv --local apply hardware-auth --user alice --table /root/workstation-choose.conf --expect-digest deadbeef-0123"
    );

    let mkdir_line = console_command(
        ConsoleProgram::Mkdir,
        &[
            ConsoleToken::flag(ConsoleProgram::Mkdir, "-m").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::Mkdir, "0755").expect("flag"),
            ConsoleToken::target_path("/etc/systemd/resolved.conf.d").expect("dir"),
        ],
    )
    .expect("mkdir golden");
    assert_eq!(
        mkdir_line.as_str(),
        "/usr/bin/mkdir -m 0755 /etc/systemd/resolved.conf.d"
    );

    let tmpfiles_line = console_command(
        ConsoleProgram::SystemdTmpfiles,
        &[
            ConsoleToken::flag(ConsoleProgram::SystemdTmpfiles, "--create").expect("flag"),
            ConsoleToken::tmpfiles_conf(),
        ],
    )
    .expect("tmpfiles golden");
    assert_eq!(
        tmpfiles_line.as_str(),
        "/usr/bin/systemd-tmpfiles --create /usr/lib/tmpfiles.d/ouro-base.conf"
    );

    let rm_stage = console_command(
        ConsoleProgram::Rm,
        &[
            ConsoleToken::stage_path("/etc/pam.d/.sudo.ouro-20261117t015759258701z.stage")
                .expect("stage path"),
        ],
    )
    .expect("rm stage golden");
    assert_eq!(
        rm_stage.as_str(),
        "/usr/bin/rm /etc/pam.d/.sudo.ouro-20261117t015759258701z.stage"
    );

    let wrong_flag = ConsoleToken::flag(ConsoleProgram::Mkdir, "-m").expect("mkdir flag");
    assert!(console_command(ConsoleProgram::Systemctl, &[wrong_flag]).is_none());

    for sub in ["reset-failed", "daemon-reload", "daemon-reexec"] {
        let tok = ConsoleToken::flag(ConsoleProgram::Systemctl, sub)
            .unwrap_or_else(|| panic!("systemctl must allow {sub}"));
        let cmd = console_command(ConsoleProgram::Systemctl, &[tok]).expect("systemctl cmd");
        assert_eq!(cmd.as_str(), format!("/usr/bin/systemctl {sub}"));
    }

    let install_line = console_command(
        ConsoleProgram::Install,
        &[
            ConsoleToken::flag(ConsoleProgram::Install, "-m").expect("flag"),
            ConsoleToken::octal_mode("0640").expect("mode"),
            ConsoleToken::flag(ConsoleProgram::Install, "-o").expect("flag"),
            ConsoleToken::numeric_id("0").expect("uid"),
            ConsoleToken::flag(ConsoleProgram::Install, "-g").expect("flag"),
            ConsoleToken::numeric_id("5").expect("gid"),
            ConsoleToken::store_path("/var/lib/ouro/privileged/backup").expect("src"),
            ConsoleToken::target_path("/etc/pam.d/sudo").expect("dst"),
        ],
    )
    .expect("install golden");
    assert_eq!(
        install_line.as_str(),
        "/usr/bin/install -m 0640 -o 0 -g 5 /var/lib/ouro/privileged/backup /etc/pam.d/sudo"
    );

    let grep_line = console_command(
        ConsoleProgram::Grep,
        &[
            ConsoleToken::flag(ConsoleProgram::Grep, "-l").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::Grep, "-R").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::Grep, "-F").expect("flag"),
            ConsoleToken::flag(ConsoleProgram::Grep, "--").expect("flag"),
            ConsoleToken::basename("pam_u2f.so").expect("pattern"),
            ConsoleToken::target_path("/etc/pam.d").expect("dir"),
        ],
    )
    .expect("grep golden");
    assert_eq!(
        grep_line.as_str(),
        "/usr/bin/grep -l -R -F -- pam_u2f.so /etc/pam.d"
    );

    assert_eq!(ConsoleProgram::ALL.len(), 20);
    for prog in ConsoleProgram::ALL {
        let cmd = console_command(*prog, &[]).expect("bare program");
        assert!(cmd.as_str().starts_with("/usr/"));
    }
}

#[test]
fn no_other_source_file_formats_console_commands() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src_dir];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read src dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs")
                && path.file_name().and_then(|s| s.to_str()) != Some("console.rs")
            {
                let content = fs::read_to_string(&path).expect("read rs file");
                assert!(
                    !content.contains("/usr/bin/ouro-management"),
                    "console command formatted outside console.rs in {}",
                    path.display()
                );
                assert!(
                    !content.contains("/usr/bin/systemctl"),
                    "console command formatted outside console.rs in {}",
                    path.display()
                );
            }
        }
    }
}
