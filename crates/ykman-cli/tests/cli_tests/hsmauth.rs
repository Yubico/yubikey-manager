use super::common::{
    DEFAULT_HSMAUTH_MANAGEMENT_KEY, device_version, fixture_path, hsmauth_reset,
    skip_before_version, ykman_dev,
};
use predicates::prelude::*;
use rstest::rstest;

const NON_DEFAULT_HSMAUTH_MANAGEMENT_KEY: &str = "Ru7!vN2$qL9#zX5%";
const HSMAUTH_CREDENTIAL_PASSWORD: &str = "T8#qZ2!mV7$rB4n%";
const HSMAUTH_DERIVATION_PASSWORD: &str = "K9$wQ3#nR6!tM2x%";

#[rstest]
#[case::generate(&["generate", "invalid-password"], "-c")]
#[case::symmetric(&["symmetric", "invalid-password", "--generate"], "-c")]
#[case::derive(&["derive", "invalid-password", "--derivation-password", "x"], "-c")]
#[case::import(&["import", "invalid-password", "missing.pem"], "-c")]
#[case::current_password(&["change-password", "invalid-password", "-n", "new"], "-c")]
#[case::new_password(&["change-password", "invalid-password", "-c", "current"], "-n")]
fn test_hsmauth_reject_long_credential_password(
    #[case] arguments: &[&str],
    #[case] option: &str,
    #[values("12345678901234567", "123456789012345\u{e9}")] password: &str,
) {
    require_capability!("YubiHSM Auth");
    let management_key = prepare_hsmauth_for_credentials();
    let mut command = ykman_dev();
    command
        .args(["hsmauth", "credentials"])
        .args(arguments)
        .args([option, password]);
    if arguments[0] != "change-password" {
        command.args(["-m", management_key]);
    }
    command
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains(
            "Credential password must be at most 16 UTF-8 bytes",
        ))
        .stderr(predicate::str::contains(password).not());
}

fn prepare_hsmauth_for_credentials() -> &'static str {
    hsmauth_reset();
    ykman_dev()
        .args([
            "hsmauth",
            "access",
            "change-management-password",
            "-m",
            DEFAULT_HSMAUTH_MANAGEMENT_KEY,
            "-n",
            NON_DEFAULT_HSMAUTH_MANAGEMENT_KEY,
        ])
        .assert()
        .success();
    NON_DEFAULT_HSMAUTH_MANAGEMENT_KEY
}

#[test]
fn test_hsmauth_info() {
    require_capability!("YubiHSM Auth");
    hsmauth_reset();
    ykman_dev()
        .args(["hsmauth", "info"])
        .assert()
        .success()
        .stdout(predicate::str::contains("version:").or(predicate::str::contains("Version:")));
}

#[test]
fn test_hsmauth_reset() {
    require_capability!("YubiHSM Auth");
    ykman_dev()
        .args(["hsmauth", "reset", "-f"])
        .assert()
        .success();
}

#[test]
fn test_hsmauth_add_symmetric_and_list() {
    require_capability!("YubiHSM Auth");
    let management_key = prepare_hsmauth_for_credentials();

    ykman_dev()
        .args([
            "hsmauth",
            "credentials",
            "symmetric",
            "test-cred",
            "--generate",
            "-c",
            HSMAUTH_CREDENTIAL_PASSWORD,
            "-m",
            management_key,
        ])
        .assert()
        .success();

    ykman_dev()
        .args(["hsmauth", "credentials", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("test-cred"));

    ykman_dev()
        .args([
            "hsmauth",
            "credentials",
            "delete",
            "test-cred",
            "-m",
            management_key,
            "-f",
        ])
        .assert()
        .success();

    ykman_dev()
        .args(["hsmauth", "credentials", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("test-cred").not());

    hsmauth_reset();
}

#[test]
fn test_hsmauth_change_credential_password() {
    require_capability!("YubiHSM Auth");
    if skip_before_version((5, 8, 0), "YubiHSM Auth credential password change") {
        return;
    }
    let management_key = prepare_hsmauth_for_credentials();
    const ADMIN_SET_PASSWORD: &str = "P4!sW7#kD2$hL8x%";

    ykman_dev()
        .args([
            "hsmauth",
            "credentials",
            "symmetric",
            "test-cred",
            "--generate",
            "-c",
            HSMAUTH_CREDENTIAL_PASSWORD,
            "-m",
            management_key,
        ])
        .assert()
        .success();

    ykman_dev()
        .args([
            "hsmauth",
            "credentials",
            "change-password",
            "test-cred",
            "-m",
            management_key,
            "-n",
            ADMIN_SET_PASSWORD,
        ])
        .assert()
        .success();

    // The password set with the management password is now the current one
    ykman_dev()
        .args([
            "hsmauth",
            "credentials",
            "change-password",
            "test-cred",
            "-c",
            ADMIN_SET_PASSWORD,
            "-n",
            HSMAUTH_CREDENTIAL_PASSWORD,
        ])
        .assert()
        .success();

    hsmauth_reset();
}

#[test]
fn test_hsmauth_change_credential_password_unsupported_firmware() {
    require_capability!("YubiHSM Auth");
    match device_version() {
        Some(version) if version < (5, 8, 0) => {}
        _ => skip!("requires firmware earlier than 5.8.0"),
    }

    let dir = tempfile::tempdir().unwrap();
    for scp_file in [None, Some(dir.path().join("missing.pem"))] {
        let mut command = ykman_dev();
        if let Some(path) = scp_file {
            command.arg("--scp").arg(path);
        }
        command
            .args(["hsmauth", "credentials", "change-password", "test-cred"])
            .timeout(std::time::Duration::from_secs(10))
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "Changing a YubiHSM Auth credential password requires YubiKey 5.8.0 or later",
            ))
            .stderr(predicate::str::contains("Choose authentication method").not());
    }
}

#[test]
fn test_hsmauth_add_derive_and_list() {
    require_capability!("YubiHSM Auth");
    let management_key = prepare_hsmauth_for_credentials();

    ykman_dev()
        .args([
            "hsmauth",
            "credentials",
            "derive",
            "derive-cred",
            "--derivation-password",
            HSMAUTH_DERIVATION_PASSWORD,
            "-c",
            HSMAUTH_CREDENTIAL_PASSWORD,
            "-m",
            management_key,
        ])
        .assert()
        .success();

    ykman_dev()
        .args(["hsmauth", "credentials", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("derive-cred"));

    hsmauth_reset();
}

#[test]
fn test_hsmauth_credential_import() {
    require_capability!("YubiHSM Auth");
    let management_key = prepare_hsmauth_for_credentials();

    let key_file = fixture_path("ec_p256_key.pem");
    ykman_dev()
        .args([
            "hsmauth",
            "credentials",
            "import",
            "import-cred",
            key_file.to_str().unwrap(),
            "-c",
            HSMAUTH_CREDENTIAL_PASSWORD,
            "-m",
            management_key,
        ])
        .assert()
        .success();

    ykman_dev()
        .args(["hsmauth", "credentials", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("import-cred"));

    hsmauth_reset();
}

// NOTE: hsmauth credential import with --password for encrypted keys
// is not currently supported by the CLI. Test would be:
// test_hsmauth_credential_import_encrypted

#[test]
fn test_hsmauth_change_management_password() {
    require_capability!("YubiHSM Auth");
    hsmauth_reset();

    // Change management password to non-default
    ykman_dev()
        .args([
            "hsmauth",
            "access",
            "change-management-password",
            "-m",
            DEFAULT_HSMAUTH_MANAGEMENT_KEY,
            "-n",
            NON_DEFAULT_HSMAUTH_MANAGEMENT_KEY,
        ])
        .assert()
        .success();

    // Verify the new key works by using it to add a credential
    ykman_dev()
        .args([
            "hsmauth",
            "credentials",
            "derive",
            "verify-key",
            "--derivation-password",
            HSMAUTH_DERIVATION_PASSWORD,
            "-c",
            HSMAUTH_CREDENTIAL_PASSWORD,
            "-m",
            NON_DEFAULT_HSMAUTH_MANAGEMENT_KEY,
        ])
        .assert()
        .success();

    // Reset to restore default key (PIN complexity may prevent changing
    // back to the all-zeros default directly)
    hsmauth_reset();
}
