use super::common::{
    device_info, skip_before_version, skip_if_fips, skip_interactive_on_windows, ykman_dev,
    ykman_dev_tty,
};
use anyhow::{Context, Result, ensure};
use assert_cmd::Command;
use predicates::prelude::*;
use std::process::Output;
use std::thread;
use std::time::{Duration, Instant};

fn ykman_standalone() -> Command {
    super::common::validate_device_if_configured();
    Command::cargo_bin("ykman").expect("binary 'ykman' not found")
}

const TEST_LOCK_CODE: &str = "01020304050607080102030405060708";
const LOCKED_MESSAGE: &str = "Configured capabilities are protected by a lock code";

struct LockCodeGuard {
    code: &'static str,
    armed: bool,
}

impl LockCodeGuard {
    fn set(code: &'static str) -> Self {
        ykman_dev()
            .args(["config", "set-lock-code", "-n", code, "-f"])
            .assert()
            .success();
        Self { code, armed: true }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for LockCodeGuard {
    fn drop(&mut self) {
        if self.armed
            && let Err(error) = clear_test_lock_code(self.code)
        {
            eprintln!("Failed to clear the test lock code: {error:#}");
        }
    }
}

fn clear_test_lock_code(code: &str) -> Result<()> {
    if read_info()?.contains(LOCKED_MESSAGE) {
        checked_output(&["config", "set-lock-code", "-L", code, "--clear", "-f"])?;
    }
    Ok(())
}

fn checked_output(args: &[&str]) -> Result<Output> {
    let output = ykman_dev()
        .args(args)
        .output()
        .with_context(|| format!("failed to run ykman {}", args[0]))?;
    ensure!(
        output.status.success(),
        "ykman {} failed: {}",
        args[0],
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output)
}

fn read_info() -> Result<String> {
    Ok(String::from_utf8_lossy(&checked_output(&["info"])?.stdout).into_owned())
}

fn fresh_info() -> String {
    read_info().expect("failed to read device configuration")
}

fn configuration_is_locked() -> bool {
    fresh_info().contains(LOCKED_MESSAGE)
}

fn app_is_enabled(info: &str, app: &str, transport: &str) -> Result<Option<bool>> {
    let header = info
        .lines()
        .find(|line| line.starts_with("APPLICATIONS "))
        .context("ykman info is missing the applications table")?;
    Ok((|| {
        let col = header.find(transport)?;
        let app_line = info.lines().find(|l| l.starts_with(app))?;
        let field = app_line.get(col..)?.split_whitespace().next()?;
        Some(field == "Enabled")
    })())
}

fn usb_piv_enabled() -> Result<bool> {
    app_is_enabled(&read_info()?, "PIV", "USB")?.context("no USB PIV state in ykman info")
}

fn allow_usb_reboot_to_start() {
    // The new config can be visible before the old USB connection disappears.
    thread::sleep(Duration::from_secs(3));
}

fn wait_for_usb_piv(enabled: bool) -> Result<()> {
    allow_usb_reboot_to_start();
    poll_usb_config(|| {
        ensure!(
            usb_piv_enabled()? == enabled,
            "USB PIV enabled != {enabled}"
        );
        Ok(())
    })
}

fn poll_usb_config(mut check: impl FnMut() -> Result<()>) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match check() {
            Ok(()) => return Ok(()),
            Err(error) if Instant::now() >= deadline => {
                return Err(error).context("timed out waiting for USB configuration");
            }
            Err(_) => thread::sleep(Duration::from_millis(250)),
        }
    }
}

struct UsbPivGuard<'a> {
    // Keep the lock code installed until PIV has been restored.
    lock: Option<&'a LockCodeGuard>,
    armed: bool,
}

impl<'a> UsbPivGuard<'a> {
    fn new(lock: Option<&'a LockCodeGuard>) -> Self {
        Self { lock, armed: true }
    }

    fn restored(mut self) {
        wait_for_usb_piv(true).expect("PIV should be enabled after USB config change");
        self.armed = false;
    }

    fn restore(&self) -> Result<()> {
        let mut args = vec!["config", "usb", "--enable", "piv", "-f"];
        if let Some(lock) = self.lock {
            args.extend(["--lock-code", lock.code]);
        }
        // The failure may have happened immediately after writing the config.
        allow_usb_reboot_to_start();
        poll_usb_config(|| {
            if !usb_piv_enabled()? {
                checked_output(&args)?;
            }
            Ok(())
        })?;
        wait_for_usb_piv(true)
    }
}

impl Drop for UsbPivGuard<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Err(error) = self.restore()
        {
            eprintln!("Failed to restore PIV over USB: {error:#}");
        }
    }
}

fn enable_piv_over_nfc() {
    if app_is_enabled(&fresh_info(), "PIV", "NFC").unwrap() != Some(true) {
        ykman_dev()
            .args(["config", "nfc", "--enable", "piv", "-f"])
            .assert()
            .success();
    }
}

fn has_nfc() -> bool {
    device_info().contains("NFC transport")
}

#[test]
fn test_config_application_state_uses_the_transport_column() {
    let info = format!(
        "{:<24}{:<14}{:<14}FIPS APPROVED\n\
         {:<24}{:<14}{:<14}Yes\n\
         {:<24}{:<14}{:<14}No\n",
        "APPLICATIONS",
        "USB",
        "NFC",
        "PIV",
        "Enabled",
        "Disabled",
        "OpenPGP",
        "Disabled",
        "Enabled",
    );
    assert_eq!(app_is_enabled(&info, "PIV", "USB").unwrap(), Some(true));
    assert_eq!(app_is_enabled(&info, "PIV", "NFC").unwrap(), Some(false));
    assert_eq!(
        app_is_enabled(&info, "OpenPGP", "USB").unwrap(),
        Some(false)
    );
    assert_eq!(app_is_enabled(&info, "OpenPGP", "NFC").unwrap(), Some(true));
    let usb_only = format!(
        "{:<24}{:<14}FIPS APPROVED\n{:<24}{:<14}No\n",
        "APPLICATIONS", "USB", "PIV", "Enabled",
    );
    assert_eq!(app_is_enabled(&usb_only, "PIV", "USB").unwrap(), Some(true));
    assert_eq!(app_is_enabled(&usb_only, "PIV", "NFC").unwrap(), None);
}

#[test]
fn test_config_application_state_rejects_a_missing_table() {
    assert!(app_is_enabled("Device type: YubiKey\n", "PIV", "USB").is_err());
}

#[test]
fn test_config_set_lock_code_help() {
    ykman_standalone()
        .args(["config", "set-lock-code", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "A lock code may be used to protect the application configuration.",
        ))
        .stdout(predicate::str::contains(
            "32 hexadecimal characters, representing 16 bytes",
        ))
        .stdout(predicate::str::contains("-L, --lock-code <HEX>"))
        .stdout(predicate::str::contains("-n, --new-lock-code <HEX>"));
}

#[test]
fn test_config_set_lock_code_conflicts() {
    ykman_standalone()
        .args([
            "config",
            "set-lock-code",
            "--new-lock-code",
            "01020304050607080102030405060708",
            "--generate",
        ])
        .assert()
        .failure();

    ykman_standalone()
        .args([
            "config",
            "set-lock-code",
            "--clear",
            "--new-lock-code",
            "01020304050607080102030405060708",
        ])
        .assert()
        .failure();
}

#[test]
fn test_config_usb_disable_enable_piv() {
    require_capability!("CCID");
    if skip_before_version((5, 0, 0), "device configuration") {
        return;
    }
    if !usb_piv_enabled().expect("failed to read USB PIV state") {
        skip!("PIV is not enabled over USB on this YubiKey");
    }

    let piv = UsbPivGuard::new(None);
    ykman_dev()
        .args(["config", "usb", "--disable", "piv", "-f"])
        .assert()
        .success();
    wait_for_usb_piv(false).expect("PIV should be disabled after USB config change");

    ykman_dev()
        .args(["config", "usb", "--enable", "piv", "-f"])
        .assert()
        .success();
    piv.restored();
}

#[test]
fn test_config_nfc_enable_disable() {
    require_capability!("CCID");
    if skip_before_version((5, 0, 0), "device configuration") {
        return;
    }
    if !has_nfc() {
        skip!("NFC is not supported on this YubiKey");
    }

    enable_piv_over_nfc();

    // Disable PIV over NFC
    ykman_dev()
        .args(["config", "nfc", "--disable", "piv", "-f"])
        .assert()
        .success();

    assert_eq!(
        app_is_enabled(&fresh_info(), "PIV", "NFC").unwrap(),
        Some(false),
        "PIV should be disabled over NFC after config change"
    );

    // Re-enable PIV over NFC
    ykman_dev()
        .args(["config", "nfc", "--enable", "piv", "-f"])
        .assert()
        .success();

    assert_eq!(
        app_is_enabled(&fresh_info(), "PIV", "NFC").unwrap(),
        Some(true),
        "PIV should be enabled over NFC after config change"
    );
}

#[test]
fn test_config_usb_enable_all() {
    require_capability!("CCID");
    if skip_before_version((5, 0, 0), "device configuration") {
        return;
    }
    if !usb_piv_enabled().expect("failed to read USB PIV state") {
        skip!("PIV is not enabled over USB on this YubiKey");
    }

    let piv = UsbPivGuard::new(None);
    // First disable PIV so --enable-all has something to do
    ykman_dev()
        .args(["config", "usb", "--disable", "piv", "-f"])
        .assert()
        .success();
    wait_for_usb_piv(false).expect("PIV should be disabled after USB config change");

    // Now enable-all should succeed
    ykman_dev()
        .args(["config", "usb", "--enable-all", "-f"])
        .assert()
        .success();
    piv.restored();
}

#[test]
fn test_config_nfc_disable_all_enable_all() {
    require_capability!("CCID");
    if skip_before_version((5, 0, 0), "device configuration") {
        return;
    }
    if !has_nfc() {
        skip!("NFC is not supported on this YubiKey");
    }

    ykman_dev()
        .args(["config", "nfc", "--disable-all", "-f"])
        .assert()
        .success();

    // Re-enable all NFC apps
    ykman_dev()
        .args(["config", "nfc", "--enable-all", "-f"])
        .assert()
        .success();
}

#[test]
fn test_config_set_lock_code() {
    require_capability!("CCID");
    if skip_before_version((5, 0, 0), "device configuration") {
        return;
    }
    let lock_code = TEST_LOCK_CODE;

    // Set a lock code
    ykman_dev()
        .args(["config", "set-lock-code", "-n", lock_code, "-f"])
        .assert()
        .success();

    // Clear the lock code (must supply current code)
    ykman_dev()
        .args(["config", "set-lock-code", "-L", lock_code, "--clear", "-f"])
        .assert()
        .success();
}

#[test]
fn test_config_set_lock_code_prompts_for_current_code() {
    require_capability!("CCID");
    if skip_before_version((5, 0, 0), "device configuration") {
        return;
    }
    if skip_interactive_on_windows() {
        return;
    }
    if configuration_is_locked() {
        skip!("configuration is already locked with an unknown code");
    }

    let guard = LockCodeGuard::set(TEST_LOCK_CODE);
    let output = ykman_dev_tty(
        &["config", "set-lock-code", "--clear", "-f"],
        &format!("{TEST_LOCK_CODE}\n"),
    );
    assert!(output.status.success(), "{output:?}");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("Current lock code"), "{combined}");
    guard.disarm();
}

#[test]
fn test_config_usb_lock_code_prompt_and_explicit_code() {
    require_capability!("CCID");
    if skip_before_version((5, 0, 0), "device configuration") {
        return;
    }
    if skip_interactive_on_windows() {
        return;
    }
    if configuration_is_locked() {
        skip!("configuration is already locked with an unknown code");
    }
    if !usb_piv_enabled().expect("failed to read USB PIV state") {
        skip!("PIV is not enabled over USB on this YubiKey");
    }

    let guard = LockCodeGuard::set(TEST_LOCK_CODE);
    let piv = UsbPivGuard::new(Some(&guard));
    let output = ykman_dev_tty(
        &["config", "usb", "--disable", "piv", "-f"],
        &format!("{TEST_LOCK_CODE}\n"),
    );
    assert!(output.status.success(), "{output:?}");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("Enter lock code"), "{combined}");
    wait_for_usb_piv(false).expect("PIV should be disabled after USB config change");

    ykman_dev()
        .args([
            "config",
            "usb",
            "--enable",
            "piv",
            "--lock-code",
            TEST_LOCK_CODE,
            "-f",
        ])
        .assert()
        .success();
    piv.restored();

    ykman_dev()
        .args([
            "config",
            "set-lock-code",
            "-L",
            TEST_LOCK_CODE,
            "--clear",
            "-f",
        ])
        .assert()
        .success();
    guard.disarm();
}

#[test]
fn test_config_usb_piv_is_restored_on_panic() {
    require_capability!("CCID");
    if skip_before_version((5, 0, 0), "device configuration") {
        return;
    }
    if configuration_is_locked() {
        skip!("configuration is already locked with an unknown code");
    }
    if !usb_piv_enabled().expect("failed to read USB PIV state") {
        skip!("PIV is not enabled over USB on this YubiKey");
    }

    struct SimulatedFailure;
    let result = std::panic::catch_unwind(|| {
        let lock = LockCodeGuard::set(TEST_LOCK_CODE);
        let _piv = UsbPivGuard::new(Some(&lock));
        ykman_dev()
            .args([
                "config",
                "usb",
                "--disable",
                "piv",
                "-L",
                TEST_LOCK_CODE,
                "-f",
            ])
            .assert()
            .success();
        wait_for_usb_piv(false).expect("PIV should be disabled before the simulated failure");
        std::panic::panic_any(SimulatedFailure);
    });
    assert!(result.unwrap_err().is::<SimulatedFailure>());
    assert!(usb_piv_enabled().expect("failed to read USB PIV state"));
    assert!(!configuration_is_locked());
    ykman_dev().args(["piv", "info"]).assert().success();
}

#[test]
fn test_config_nfc_lock_code_prompt_and_explicit_code() {
    require_capability!("CCID");
    if skip_before_version((5, 0, 0), "device configuration") {
        return;
    }
    if skip_interactive_on_windows() {
        return;
    }
    if skip_if_fips("mutable NFC configuration lock-code prompt test") {
        return;
    }
    if configuration_is_locked() {
        skip!("configuration is already locked with an unknown code");
    }
    if !has_nfc() {
        skip!("NFC is not supported on this YubiKey");
    }

    enable_piv_over_nfc();
    let guard = LockCodeGuard::set(TEST_LOCK_CODE);
    let output = ykman_dev_tty(
        &["config", "nfc", "--disable", "piv", "-f"],
        &format!("{TEST_LOCK_CODE}\n"),
    );
    assert!(output.status.success(), "{output:?}");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("Enter lock code"), "{combined}");

    ykman_dev()
        .args([
            "config",
            "nfc",
            "--enable",
            "piv",
            "--lock-code",
            TEST_LOCK_CODE,
            "-f",
        ])
        .assert()
        .success();

    ykman_dev()
        .args([
            "config",
            "set-lock-code",
            "-L",
            TEST_LOCK_CODE,
            "--clear",
            "-f",
        ])
        .assert()
        .success();
    guard.disarm();
}
