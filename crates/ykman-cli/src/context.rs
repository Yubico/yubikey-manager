use anyhow::{Result, anyhow};
use yubikit::core::{Transport, Version, set_override_version};
use yubikit::device::YubiKeyDevice;
use yubikit::management::{Capability, ReleaseType};

#[cfg(all(target_os = "windows", feature = "hardware"))]
use yubikit::platform::device::scan_usb_devices;

use crate::list;
use crate::scp::ScpParams;

pub struct CommandContext {
    serial: Option<u32>,
    scp_params: ScpParams,
}

impl CommandContext {
    pub fn new(serial: Option<u32>, scp_params: ScpParams) -> Self {
        Self { serial, scp_params }
    }

    pub fn device(&self) -> Result<Box<dyn YubiKeyDevice>> {
        let dev = get_device(self.serial)?;
        apply_version_override(dev.as_ref());
        Ok(dev)
    }

    pub fn device_for(&self, capability: Capability) -> Result<Box<dyn YubiKeyDevice>> {
        let dev = self.device()?;
        check_capability(dev.as_ref(), capability)?;
        self.check_scp_version(dev.as_ref())?;
        Ok(dev)
    }

    pub fn device_with_scp_check(&self) -> Result<Box<dyn YubiKeyDevice>> {
        let dev = self.device()?;
        self.check_scp_version(dev.as_ref())?;
        Ok(dev)
    }

    pub fn device_with_min_version(
        &self,
        required: Version,
        feature: &str,
    ) -> Result<Box<dyn YubiKeyDevice>> {
        let dev = self.device()?;
        check_version(dev.as_ref(), required, feature)?;
        self.check_scp_version(dev.as_ref())?;
        Ok(dev)
    }

    fn check_scp_version(&self, dev: &dyn YubiKeyDevice) -> Result<()> {
        check_scp_version(dev, &self.scp_params)
    }
}

pub fn get_device(serial: Option<u32>) -> Result<Box<dyn YubiKeyDevice>> {
    let mut source = ykman::device::get_device_source();
    let devices = source
        .list_devices()
        .map_err(|e| anyhow!("Failed to list devices: {e}"))?;

    match (serial, devices.len()) {
        (None, 0) => {
            #[cfg(all(target_os = "windows", feature = "hardware"))]
            if !source.is_service() {
                let (scan_pids, _) = scan_usb_devices();
                if !scan_pids.is_empty() {
                    return Err(anyhow!(
                        "A YubiKey was detected, but FIDO access on Windows requires \
                         running as Administrator."
                    ));
                }
            }
            Err(anyhow!("No YubiKey detected!"))
        }
        (None, 1) => Ok(devices.into_iter().next().unwrap()),
        (None, n) => {
            let mut msg = format!("Multiple YubiKeys detected ({n}):");
            for dev in &devices {
                msg.push_str(&format!("\n- {}", list::describe_device(dev.as_ref())));
            }
            msg.push('\n');
            msg.push_str(device_selection_hint(
                devices.iter().map(|dev| dev.info().serial),
            ));
            Err(anyhow!(msg))
        }
        (Some(s), _) => devices
            .into_iter()
            .find(|d| d.info().serial == Some(s))
            .ok_or_else(|| anyhow!("YubiKey with serial {s} not found.")),
    }
}

fn device_selection_hint(serials: impl Iterator<Item = Option<u32>>) -> &'static str {
    let mut has_serial = false;
    let mut has_no_serial = false;
    for serial in serials {
        has_serial |= serial.is_some();
        has_no_serial |= serial.is_none();
    }

    match (has_serial, has_no_serial) {
        (true, false) => "Use --device SERIAL to specify which one to use.",
        (true, true) => {
            "Use --device SERIAL to select a YubiKey with a serial number. \
             To use a YubiKey without a serial number, disconnect the other YubiKeys and retry."
        }
        (false, _) => "Disconnect all but the YubiKey you want to use, then retry.",
    }
}

pub fn check_capability(dev: &dyn YubiKeyDevice, capability: Capability) -> Result<()> {
    let info = dev.info();
    let transport = dev.transport();
    let name = capability_name(capability);

    let supported = info
        .supported_capabilities
        .get(&transport)
        .copied()
        .unwrap_or(Capability::NONE);

    if !supported.contains(capability) {
        return Err(anyhow!("{name} is not available on this YubiKey."));
    }

    let enabled = info
        .config
        .enabled_capabilities
        .get(&transport)
        .copied()
        .unwrap_or(Capability::NONE);

    if !enabled.contains(capability) {
        let transport_name = match transport {
            Transport::Usb => "USB",
            Transport::Nfc => "NFC",
        };
        return Err(anyhow!(
            "{name} is currently disabled on this YubiKey over {transport_name}.\n\n\
             Use 'ykman config {transport}' to enable it.",
            transport = transport_name.to_lowercase()
        ));
    }

    Ok(())
}

fn capability_name(cap: Capability) -> &'static str {
    if cap == Capability::OATH {
        "OATH"
    } else if cap == Capability::PIV {
        "PIV"
    } else if cap == Capability::OPENPGP {
        "OpenPGP"
    } else if cap == Capability::OTP {
        "OTP"
    } else if cap == Capability::HSMAUTH {
        "YubiHSM Auth"
    } else {
        "Application"
    }
}

pub fn check_version(dev: &dyn YubiKeyDevice, required: Version, feature: &str) -> Result<()> {
    let version = dev.info().version;
    if version < required {
        Err(anyhow!(
            "{feature} requires YubiKey {required} or later (this device has {version}).",
        ))
    } else {
        Ok(())
    }
}

fn check_scp_version(dev: &dyn YubiKeyDevice, scp: &ScpParams) -> Result<()> {
    if scp.scp03_keys.is_some() {
        check_version(dev, Version(5, 3, 0), "SCP03")?;
    }
    if scp.scp11_private_key.is_some()
        || !scp.scp11_certificates.is_empty()
        || scp.sd_ref.is_some()
        || scp.oce_ref.is_some()
        || scp.ca_cert.is_some()
    {
        check_version(dev, Version(5, 7, 2), "SCP11")?;
    }
    Ok(())
}

fn apply_version_override(dev: &dyn YubiKeyDevice) {
    let info = dev.info();
    if info.version_qualifier.release_type != ReleaseType::Final {
        set_override_version(info.version_qualifier.version);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_hint_for_keys_with_serials() {
        let hint = device_selection_hint([Some(123), Some(456)].into_iter());
        assert!(hint.contains("--device SERIAL"));
        assert!(!hint.contains("disconnect"));
    }

    #[test]
    fn selection_hint_for_mixed_serial_availability() {
        let hint = device_selection_hint([None, Some(123)].into_iter());
        assert!(hint.contains("--device SERIAL"));
        assert!(hint.contains("disconnect the other YubiKeys"));
    }

    #[test]
    fn selection_hint_for_keys_without_serials() {
        let hint = device_selection_hint([None, None].into_iter());
        assert!(!hint.contains("--device"));
        assert!(hint.contains("Disconnect all but the YubiKey you want to use"));
    }
}
