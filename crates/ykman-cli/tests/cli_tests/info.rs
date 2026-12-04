use super::common::{device_serial, ykman, ykman_dev};
use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn test_device_selection_precedes_loading_scp_credentials() {
    let dir = tempfile::tempdir().unwrap();
    Command::cargo_bin("ykman")
        .unwrap()
        .args(["--device", "4294967295", "--scp"])
        .arg(dir.path().join("missing.pem"))
        .args(["piv", "info"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "YubiKey with serial 4294967295 not found.",
        ));
}

#[test]
fn test_list_devices() {
    require_device_configured!();
    ykman()
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::is_empty().not());
}

#[test]
fn test_list_devices_serial() {
    require_device_configured!();
    let serial = match device_serial() {
        Some(s) => s,
        None => return,
    };
    ykman()
        .args(["list", "--serials"])
        .assert()
        .success()
        .stdout(predicate::str::contains(serial));
}

#[test]
fn test_list_readers() {
    require_capability!("CCID");
    ykman()
        .args(["list", "--readers"])
        .assert()
        .success()
        .stdout(predicate::str::is_empty().not());
}

#[test]
fn test_info() {
    require_device_configured!();
    let assert = ykman_dev()
        .arg("info")
        .assert()
        .success()
        .stdout(predicate::str::contains("Firmware version:"));
    if device_serial().is_some() {
        assert.stdout(predicate::str::contains("Serial number:"));
    }
}

#[test]
fn test_diagnose() {
    require_device_configured!();
    ykman().arg("--diagnose").assert().success();
}
