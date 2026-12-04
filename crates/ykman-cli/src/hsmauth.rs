use anyhow::{Result, anyhow};
use clap::Subcommand;
use yubikit::device::YubiKeyDevice;
use yubikit::hsmauth::{
    ASYMMETRIC_MIN_VERSION, CHANGE_CREDENTIAL_PASSWORD_MIN_VERSION, CredentialPassword,
    HsmAuthManagementKey, HsmAuthSession,
};
use yubikit::management::Capability;

use crate::cli_enums::CliFormat;
use crate::context::check_version;
use crate::scp::ScpParams;
use crate::util::{
    confirm, open_smartcard_session, print_table, require_fips_approved, write_file_or_stdout,
};

const MANAGEMENT_KEY_LEN: usize = 16;

#[derive(Subcommand)]
pub enum HsmauthAction {
    /// Display general status of the YubiHSM Auth application
    Info,
    /// Reset all YubiHSM Auth data
    ///
    /// This action will wipe all data and restore factory settings for the
    /// YubiHSM Auth application on the YubiKey.
    Reset {
        /// Confirm without prompting
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Manage YubiHSM Auth credentials
    #[command(subcommand)]
    Credentials(HsmauthCredAction),
    /// Manage YubiHSM Auth access (management password)
    #[command(subcommand)]
    Access(HsmauthAccessAction),
}

#[derive(Subcommand)]
pub enum HsmauthCredAction {
    /// List credentials
    List,
    /// Generate an asymmetric credential
    ///
    /// This will generate an asymmetric YubiHSM Auth credential (private key)
    /// on the YubiKey. Requires YubiKey 5.6 or later.
    Generate {
        /// Credential label
        label: String,
        /// Credential password (at most 16 UTF-8 bytes)
        #[arg(short = 'c', long, value_name = "PASSWORD")]
        credential_password: Option<String>,
        /// Management password
        #[arg(short = 'm', long, value_name = "PASSWORD")]
        management_password: Option<String>,
        /// Require touch to use the credential
        #[arg(short = 't', long)]
        touch: bool,
    },
    /// Import a symmetric credential
    ///
    /// This will import an encryption and MAC key as a symmetric YubiHSM Auth
    /// credential on the YubiKey.
    Symmetric {
        /// Credential label
        label: String,
        /// Encryption key in hex
        #[arg(short = 'E', long, value_name = "KEY")]
        enc_key: Option<String>,
        /// MAC key in hex
        #[arg(short = 'M', long, value_name = "KEY")]
        mac_key: Option<String>,
        /// Generate random encryption and MAC keys
        #[arg(short = 'g', long)]
        generate: bool,
        /// Credential password (at most 16 UTF-8 bytes)
        #[arg(short = 'c', long, value_name = "PASSWORD")]
        credential_password: Option<String>,
        /// Management password
        #[arg(short = 'm', long, value_name = "PASSWORD")]
        management_password: Option<String>,
        /// Require touch to use the credential
        #[arg(short = 't', long)]
        touch: bool,
    },
    /// Import a symmetric credential derived from a password
    ///
    /// This will import a symmetric YubiHSM Auth credential by deriving ENC and
    /// MAC keys from a password.
    Derive {
        /// Credential label
        label: String,
        /// Password to derive the ENC and MAC keys from
        #[arg(long, value_name = "PASSWORD")]
        derivation_password: Option<String>,
        /// Credential password (at most 16 UTF-8 bytes)
        #[arg(short = 'c', long, value_name = "PASSWORD")]
        credential_password: Option<String>,
        /// Management password
        #[arg(short = 'm', long, value_name = "PASSWORD")]
        management_password: Option<String>,
        /// Require touch to use the credential
        #[arg(short = 't', long)]
        touch: bool,
    },
    /// Delete a credential
    Delete {
        /// Credential label
        label: String,
        /// Management password
        #[arg(short = 'm', long, value_name = "PASSWORD")]
        management_password: Option<String>,
        /// Confirm without prompting
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Change the password of a credential
    ///
    /// Requires either the current credential password or the management
    /// password (not both). Requires YubiKey 5.8 or later.
    ChangePassword {
        /// Credential label
        label: String,
        /// Current credential password (at most 16 UTF-8 bytes)
        #[arg(short = 'c', long, value_name = "PASSWORD")]
        credential_password: Option<String>,
        /// Management password
        #[arg(
            short = 'm',
            long,
            conflicts_with = "credential_password",
            value_name = "PASSWORD"
        )]
        management_password: Option<String>,
        /// New credential password (at most 16 UTF-8 bytes)
        #[arg(short = 'n', long, value_name = "PASSWORD")]
        new_credential_password: Option<String>,
    },
    /// Import an asymmetric credential
    ///
    /// This will import a private key as an asymmetric YubiHSM Auth credential
    /// to the YubiKey. Requires YubiKey 5.6 or later.
    Import {
        /// Credential label
        label: String,
        /// File containing the private key (use '-' for stdin)
        #[arg(value_name = "PRIVATE-KEY")]
        private_key: String,
        /// Password to decrypt the private key
        #[arg(short = 'p', long)]
        password: Option<String>,
        /// Credential password (at most 16 UTF-8 bytes)
        #[arg(short = 'c', long, value_name = "PASSWORD")]
        credential_password: Option<String>,
        /// Management password
        #[arg(short = 'm', long, value_name = "PASSWORD")]
        management_password: Option<String>,
        /// Require touch
        #[arg(short = 't', long)]
        touch: bool,
    },
    /// Export the public key of an asymmetric credential
    ///
    /// This will export the long-term public key corresponding to the
    /// asymmetric YubiHSM Auth credential stored on the YubiKey. Requires
    /// YubiKey 5.6 or later.
    Export {
        /// Credential label
        label: String,
        /// Output file (- for stdout)
        output: String,
        /// Output format (pem or der)
        #[arg(short = 'F', long, default_value = "pem", hide_possible_values = true)]
        format: CliFormat,
    },
}

#[derive(Subcommand)]
pub enum HsmauthAccessAction {
    /// Change the management password
    ///
    /// Allows you to change the management password, which is required to add
    /// and delete YubiHSM Auth credentials stored on the YubiKey.
    #[command(name = "change-management-password")]
    ChangeManagementPassword {
        /// Current management password
        #[arg(short = 'm', long, value_name = "PASSWORD")]
        management_password: Option<String>,
        /// New management password
        #[arg(short = 'n', long, value_name = "PASSWORD")]
        new_management_password: Option<String>,
        /// Generate a random management password
        #[arg(short = 'g', long)]
        generate: bool,
    },
}

impl HsmauthAction {
    /// Validate input that doesn't depend on the YubiKey, so it's reported
    /// before any firmware requirement.
    fn check_arguments(&self) -> Result<()> {
        let Self::Credentials(action) = self else {
            return Ok(());
        };
        let passwords = match action {
            HsmauthCredAction::Generate {
                credential_password,
                ..
            }
            | HsmauthCredAction::Symmetric {
                credential_password,
                ..
            }
            | HsmauthCredAction::Derive {
                credential_password,
                ..
            }
            | HsmauthCredAction::Import {
                credential_password,
                ..
            } => [credential_password.as_deref(), None],
            HsmauthCredAction::ChangePassword {
                credential_password,
                new_credential_password,
                ..
            } => [
                credential_password.as_deref(),
                new_credential_password.as_deref(),
            ],
            _ => [None, None],
        };
        for password in passwords.into_iter().flatten() {
            CredentialPassword::from_password(password)?;
        }
        Ok(())
    }

    pub fn check_support(&self, dev: &dyn YubiKeyDevice) -> Result<()> {
        self.check_arguments()?;
        match self {
            Self::Credentials(
                HsmauthCredAction::Generate { .. } | HsmauthCredAction::Import { .. },
            ) => check_version(
                dev,
                ASYMMETRIC_MIN_VERSION,
                "Asymmetric YubiHSM Auth credentials",
            ),
            Self::Credentials(HsmauthCredAction::ChangePassword { .. }) => check_version(
                dev,
                CHANGE_CREDENTIAL_PASSWORD_MIN_VERSION,
                "Changing a YubiHSM Auth credential password",
            ),
            _ => Ok(()),
        }
    }

    pub fn run(self, dev: &dyn YubiKeyDevice, scp_params: &ScpParams) -> Result<()> {
        match self {
            Self::Info => run_info(dev, scp_params),
            Self::Reset { force } => run_reset(dev, scp_params, force),
            Self::Credentials(cred) => match cred {
                HsmauthCredAction::List => run_credentials_list(dev, scp_params),
                HsmauthCredAction::Generate {
                    label,
                    credential_password,
                    management_password,
                    touch,
                } => run_credentials_generate(
                    dev,
                    scp_params,
                    &label,
                    credential_password.as_deref(),
                    management_password.as_deref(),
                    touch,
                ),
                HsmauthCredAction::Symmetric {
                    label,
                    enc_key,
                    mac_key,
                    generate,
                    credential_password,
                    management_password,
                    touch,
                } => run_credentials_symmetric(
                    dev,
                    scp_params,
                    &label,
                    enc_key.as_deref(),
                    mac_key.as_deref(),
                    generate,
                    credential_password.as_deref(),
                    management_password.as_deref(),
                    touch,
                ),
                HsmauthCredAction::Derive {
                    label,
                    derivation_password,
                    credential_password,
                    management_password,
                    touch,
                } => run_credentials_derive(
                    dev,
                    scp_params,
                    &label,
                    derivation_password.as_deref(),
                    credential_password.as_deref(),
                    management_password.as_deref(),
                    touch,
                ),
                HsmauthCredAction::Delete {
                    label,
                    management_password,
                    force,
                } => run_credentials_delete(
                    dev,
                    scp_params,
                    &label,
                    management_password.as_deref(),
                    force,
                ),
                HsmauthCredAction::ChangePassword {
                    label,
                    credential_password,
                    management_password,
                    new_credential_password,
                } => run_credentials_change_password(
                    dev,
                    scp_params,
                    &label,
                    credential_password.as_deref(),
                    management_password.as_deref(),
                    new_credential_password.as_deref(),
                ),
                HsmauthCredAction::Export {
                    label,
                    output,
                    format,
                } => run_credentials_export(dev, scp_params, &label, &output, format),
                HsmauthCredAction::Import {
                    label,
                    private_key,
                    password,
                    credential_password,
                    management_password,
                    touch,
                } => run_credentials_import(
                    dev,
                    scp_params,
                    &label,
                    &private_key,
                    password.as_deref(),
                    credential_password.as_deref(),
                    management_password.as_deref(),
                    touch,
                ),
            },
            Self::Access(access) => match access {
                HsmauthAccessAction::ChangeManagementPassword {
                    management_password,
                    new_management_password,
                    generate,
                } => run_access_change_management_key(
                    dev,
                    scp_params,
                    management_password.as_deref(),
                    new_management_password.as_deref(),
                    generate,
                ),
            },
        }
    }
}

fn open_session(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
) -> Result<HsmAuthSession<Box<dyn yubikit::smartcard::SmartCardConnection + Send>>> {
    open_smartcard_session(
        dev,
        scp_params,
        Capability::HSMAUTH,
        "YubiHSM Auth",
        HsmAuthSession::new,
        HsmAuthSession::new_with_scp,
    )
}

/// Parse a management password: UTF-8 string (≤16 bytes, null-padded) or hex (32 chars).
fn parse_management_password(value: &str) -> Result<HsmAuthManagementKey> {
    let encoded = value.as_bytes();
    if encoded.len() <= MANAGEMENT_KEY_LEN {
        let mut key = [0u8; MANAGEMENT_KEY_LEN];
        key[..encoded.len()].copy_from_slice(encoded);
        return HsmAuthManagementKey::new(&key)
            .map_err(|e| anyhow!("Invalid management password: {e}"));
    }
    if encoded.len() == MANAGEMENT_KEY_LEN * 2
        && let Ok(bytes) = hex::decode(value)
    {
        return HsmAuthManagementKey::new(&bytes)
            .map_err(|e| anyhow!("Invalid management password: {e}"));
    }
    Err(anyhow!(
        "Management password must be at most 16 characters, or 32 hex digits."
    ))
}

/// Get the management password: from CLI arg, or prompt.
fn require_management_password(management_password: Option<&str>) -> Result<HsmAuthManagementKey> {
    match management_password {
        Some(p) => parse_management_password(p),
        None => {
            let p = crate::util::prompt_secret("Enter management password")?;
            parse_management_password(&p)
        }
    }
}

/// Get the credential password: from CLI arg, or prompt (with confirmation).
fn require_credential_password(credential_password: Option<&str>) -> Result<CredentialPassword> {
    match credential_password {
        Some(p) => Ok(CredentialPassword::from_password(p)?),
        None => {
            let p1 = crate::util::prompt_secret("Enter credential password")?;
            let p2 = crate::util::prompt_secret("Confirm credential password")?;
            if p1 != p2 {
                return Err(anyhow!("Passwords do not match."));
            }
            Ok(CredentialPassword::from_password(&p1)?)
        }
    }
}

/// Map HsmAuthError to user-friendly messages, matching Python's handle_credential_error.
fn format_credential_error(
    e: &yubikit::hsmauth::HsmAuthError,
    default_msg: &str,
    authentication: &str,
    new_password: Option<&str>,
) -> String {
    use yubikit::hsmauth::HsmAuthError;
    use yubikit::smartcard::SmartCardError;
    match e {
        HsmAuthError::NotSupported(message) => message.clone(),
        HsmAuthError::InvalidPin(retries) => {
            if *retries > 0 {
                format!(
                    "Wrong {}, {retries} attempt(s) remaining.",
                    authentication.to_ascii_lowercase()
                )
            } else {
                format!("{authentication} is blocked.")
            }
        }
        HsmAuthError::Connection(SmartCardError::Apdu { sw, .. }) => match *sw {
            0x6983 => "A credential with the provided label already exists.".into(),
            0x6A84 => "No space left on the YubiKey for YubiHSM Auth credentials.".into(),
            0x6A82 => "Credential with the provided label was not found.".into(),
            0x6982 => "The device was not touched.".into(),
            0x6985 => match new_password {
                Some(password) => format!("{password} does not meet complexity requirement."),
                None => default_msg.into(),
            },
            _ => default_msg.into(),
        },
        _ => default_msg.into(),
    }
}

pub fn run_info(dev: &dyn YubiKeyDevice, scp_params: &ScpParams) -> Result<()> {
    let mut session = open_session(dev, scp_params)?;
    let mut rows = vec![("YubiHSM Auth version", session.version().to_string())];
    if let Ok(retries) = session.get_management_key_retries() {
        rows.push(("Management key retries remaining", format!("{retries}/8")));
    }
    print_table(rows);
    Ok(())
}

pub fn run_reset(dev: &dyn YubiKeyDevice, scp_params: &ScpParams, force: bool) -> Result<()> {
    if !force {
        eprintln!("WARNING! This will delete all stored YubiHSM Auth credentials.");
        if !confirm("Proceed?") {
            return Err(anyhow!("Aborted by user."));
        }
    }
    let mut session = open_session(dev, scp_params)?;
    session
        .reset()
        .map_err(|e| anyhow!("Failed to reset: {e}"))?;
    eprintln!("YubiHSM Auth application has been reset.");
    Ok(())
}

pub fn run_credentials_list(dev: &dyn YubiKeyDevice, scp_params: &ScpParams) -> Result<()> {
    let mut session = open_session(dev, scp_params)?;
    let creds = session
        .list_credentials()
        .map_err(|e| anyhow!("Failed to list credentials: {e}"))?;

    if creds.is_empty() {
        eprintln!("No credentials stored.");
    } else {
        for cred in &creds {
            let touch = if cred.touch_required {
                " [touch required]"
            } else {
                ""
            };
            println!(
                "{}: {:?} (counter: {}){touch}",
                cred.label, cred.algorithm, cred.counter
            );
        }
    }
    Ok(())
}

pub fn run_credentials_generate(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    label: &str,
    credential_password: Option<&str>,
    management_key: Option<&str>,
    touch: bool,
) -> Result<()> {
    require_fips_approved(
        dev.info(),
        Capability::HSMAUTH,
        "prior to adding credentials",
    )?;
    let mgmt = require_management_password(management_key)?;
    let pw = require_credential_password(credential_password)?;

    let mut session = open_session(dev, scp_params)?;
    session
        .generate_credential_asymmetric(&mgmt, label, &pw, touch)
        .map_err(|e| {
            anyhow!(format_credential_error(
                &e,
                "Failed to generate credential.",
                "Management password",
                Some("Credential password"),
            ))
        })?;
    eprintln!("Asymmetric credential generated: {label}");
    Ok(())
}

pub fn run_credentials_delete(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    label: &str,
    management_key: Option<&str>,
    force: bool,
) -> Result<()> {
    if !force && !confirm(&format!("Delete credential '{label}'?")) {
        return Err(anyhow!("Aborted by user."));
    }
    let mgmt = require_management_password(management_key)?;
    let mut session = open_session(dev, scp_params)?;
    session.delete_credential(&mgmt, label).map_err(|e| {
        anyhow!(format_credential_error(
            &e,
            "Failed to delete credential.",
            "Management password",
            None
        ))
    })?;
    eprintln!("Credential deleted: {label}");
    Ok(())
}

pub fn run_credentials_symmetric(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    label: &str,
    enc_key: Option<&str>,
    mac_key: Option<&str>,
    generate: bool,
    credential_password: Option<&str>,
    management_key: Option<&str>,
    touch: bool,
) -> Result<()> {
    require_fips_approved(
        dev.info(),
        Capability::HSMAUTH,
        "prior to adding credentials",
    )?;
    let mgmt = require_management_password(management_key)?;
    let pw = require_credential_password(credential_password)?;

    let (enc, mac) = if generate {
        let mut e = [0u8; 16];
        let mut m = [0u8; 16];
        getrandom::fill(&mut e).map_err(|e| anyhow!("Failed to generate: {e}"))?;
        getrandom::fill(&mut m).map_err(|e| anyhow!("Failed to generate: {e}"))?;
        (e.to_vec(), m.to_vec())
    } else {
        let e = enc_key
            .ok_or_else(|| anyhow!("--enc-key is required (or use --generate)."))
            .and_then(|k| hex::decode(k).map_err(|_| anyhow!("ENC key must be hex-encoded.")))?;
        let m = mac_key
            .ok_or_else(|| anyhow!("--mac-key is required (or use --generate)."))
            .and_then(|k| hex::decode(k).map_err(|_| anyhow!("MAC key must be hex-encoded.")))?;
        (e, m)
    };

    let mut session = open_session(dev, scp_params)?;
    session
        .put_credential_symmetric(&mgmt, label, &enc, &mac, &pw, touch)
        .map_err(|e| {
            anyhow!(format_credential_error(
                &e,
                "Failed to store credential.",
                "Management password",
                Some("Credential password")
            ))
        })?;
    eprintln!("Symmetric credential stored: {label}");
    if generate {
        println!("ENC key: {}", hex::encode(&enc));
        println!("MAC key: {}", hex::encode(&mac));
    }
    Ok(())
}

pub fn run_credentials_derive(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    label: &str,
    derivation_password: Option<&str>,
    credential_password: Option<&str>,
    management_key: Option<&str>,
    touch: bool,
) -> Result<()> {
    require_fips_approved(
        dev.info(),
        Capability::HSMAUTH,
        "prior to adding credentials",
    )?;
    let mgmt = require_management_password(management_key)?;
    let pw = require_credential_password(credential_password)?;
    let derivation_password = match derivation_password {
        Some(p) => p.to_string(),
        None => crate::util::prompt_new_secret("Derivation password")?,
    };

    let mut session = open_session(dev, scp_params)?;
    session
        .put_credential_derived(&mgmt, label, &derivation_password, &pw, touch)
        .map_err(|e| {
            anyhow!(format_credential_error(
                &e,
                "Failed to derive credential.",
                "Management password",
                Some("Credential password")
            ))
        })?;
    eprintln!("Derived credential stored: {label}");
    Ok(())
}

enum ChangePasswordAuth {
    Credential(CredentialPassword),
    Management(HsmAuthManagementKey),
}

pub fn run_credentials_change_password(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    label: &str,
    credential_password: Option<&str>,
    management_password: Option<&str>,
    new_credential_password: Option<&str>,
) -> Result<()> {
    let auth = match (credential_password, management_password) {
        (Some(p), _) => ChangePasswordAuth::Credential(CredentialPassword::from_password(p)?),
        (None, Some(p)) => ChangePasswordAuth::Management(parse_management_password(p)?),
        (None, None) => {
            eprintln!("Choose authentication method:");
            eprintln!(" [1] Current credential password");
            eprintln!(" [2] Management password");
            let choice = crate::util::prompt("Enter selection [1]")?;
            match choice.as_str() {
                "" | "1" => {
                    let p = crate::util::prompt_secret("Enter current credential password")?;
                    ChangePasswordAuth::Credential(CredentialPassword::from_password(&p)?)
                }
                "2" => ChangePasswordAuth::Management(require_management_password(None)?),
                _ => return Err(anyhow!("Invalid selection: {choice}")),
            }
        }
    };
    let new_pw = match new_credential_password {
        Some(p) => CredentialPassword::from_password(p)?,
        None => {
            let p1 = crate::util::prompt_secret("Enter new credential password")?;
            let p2 = crate::util::prompt_secret("Confirm new credential password")?;
            if p1 != p2 {
                return Err(anyhow!("Passwords do not match."));
            }
            CredentialPassword::from_password(&p1)?
        }
    };

    let mut session = open_session(dev, scp_params)?;
    let result = match &auth {
        ChangePasswordAuth::Credential(old_pw) => {
            session.change_credential_password(label, old_pw, &new_pw)
        }
        ChangePasswordAuth::Management(mgmt) => {
            session.change_credential_password_admin(mgmt, label, &new_pw)
        }
    };
    let authentication = match auth {
        ChangePasswordAuth::Credential(_) => "Credential password",
        ChangePasswordAuth::Management(_) => "Management password",
    };
    result.map_err(|e| {
        anyhow!(format_credential_error(
            &e,
            "Failed to change password.",
            authentication,
            Some("Credential password")
        ))
    })?;
    eprintln!("Credential password changed for: {label}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_credentials_import(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    label: &str,
    private_key_file: &str,
    password: Option<&str>,
    credential_password: Option<&str>,
    management_key: Option<&str>,
    touch: bool,
) -> Result<()> {
    require_fips_approved(
        dev.info(),
        Capability::HSMAUTH,
        "prior to adding credentials",
    )?;
    let mgmt = require_management_password(management_key)?;
    let cred_pw = require_credential_password(credential_password)?;

    let data = crate::util::read_file_or_stdin(private_key_file)?;

    // Parse the private key, handling encrypted keys
    let secret_key = parse_ec_private_key(&data, password)?;

    let mut session = open_session(dev, scp_params)?;
    session
        .put_credential_asymmetric(&mgmt, label, &secret_key, &cred_pw, touch)
        .map_err(|e| {
            anyhow!(format_credential_error(
                &e,
                "Failed to import asymmetric credential.",
                "Management password",
                Some("Credential password"),
            ))
        })?;
    eprintln!("Asymmetric credential imported.");
    Ok(())
}

/// Parse an EC P-256 private key from PEM or DER data, with optional password decryption.
fn parse_ec_private_key(data: &[u8], password: Option<&str>) -> Result<p256::SecretKey> {
    use elliptic_curve::SecretKey;
    use elliptic_curve::pkcs8::DecodePrivateKey;
    use p256::NistP256;

    let data = &crate::util::load_private_key(data, password)?;

    // Try PKCS#8 DER
    if let Ok(sk) = SecretKey::<NistP256>::from_pkcs8_der(data) {
        return Ok(sk);
    }
    // Try SEC1 DER
    if let Ok(sk) = SecretKey::<NistP256>::from_sec1_der(data) {
        return Ok(sk);
    }

    Err(anyhow!(
        "Failed to parse EC P-256 private key. Expected PKCS#8 or SEC1 format."
    ))
}

pub fn run_credentials_export(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    label: &str,
    output: &str,
    format: CliFormat,
) -> Result<()> {
    let mut session = open_session(dev, scp_params)?;
    let public_key = session.get_public_key(label).map_err(|e| {
        anyhow!(format_credential_error(
            &e,
            "Failed to get public key.",
            "Credential password",
            None
        ))
    })?;

    // Export as SubjectPublicKeyInfo
    use p256::elliptic_curve::sec1::ToSec1Point;

    let pk_point = public_key.to_sec1_point(false);
    let pk_bytes = pk_point.as_bytes();

    // EC P256 AlgorithmIdentifier OID: 1.2.840.10045.2.1 + 1.2.840.10045.3.1.7
    let oid_bytes: &[u8] = &[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];
    let bitstring_len = pk_bytes.len() + 1; // +1 for unused bits byte
    let mut spki = Vec::new();
    // SEQUENCE
    let inner_len = oid_bytes.len() + 2 + bitstring_len;
    spki.push(0x30);
    if inner_len >= 128 {
        spki.push(0x81);
        spki.push(inner_len as u8);
    } else {
        spki.push(inner_len as u8);
    }
    spki.extend_from_slice(oid_bytes);
    // BIT STRING
    spki.push(0x03);
    if bitstring_len >= 128 {
        spki.push(0x81);
        spki.push(bitstring_len as u8);
    } else {
        spki.push(bitstring_len as u8);
    }
    spki.push(0x00); // unused bits
    spki.extend_from_slice(pk_bytes);

    match format {
        CliFormat::Der => {
            write_file_or_stdout(output, &spki)?;
            if output != "-" {
                eprintln!("Public key exported to {output}.");
            }
        }
        CliFormat::Pem => {
            let pem = ykman::pki::pem_encode("PUBLIC KEY", &spki);

            write_file_or_stdout(output, pem.as_bytes())?;
            if output != "-" {
                eprintln!("Public key exported to {output}.");
            }
        }
    }
    Ok(())
}

pub fn run_access_change_management_key(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    management_key: Option<&str>,
    new_management_key: Option<&str>,
    generate: bool,
) -> Result<()> {
    // Resolve old key: prompt if not given
    let old_mgmt = match management_key {
        Some(k) => parse_management_password(k)?,
        None => {
            let p = crate::util::prompt_secret("Enter your current management password")?;
            parse_management_password(&p)?
        }
    };

    let new_key = if generate {
        let mut k = [0u8; 16];
        getrandom::fill(&mut k).map_err(|e| anyhow!("Failed to generate: {e}"))?;
        HsmAuthManagementKey::new(&k)
            .map_err(|e| anyhow!("Failed to create management password: {e}"))?
    } else if let Some(k) = new_management_key {
        parse_management_password(k)?
    } else {
        let p1 = crate::util::prompt_secret("Enter a new management password")?;
        let p2 = crate::util::prompt_secret("Confirm new management password")?;
        if p1 != p2 {
            return Err(anyhow!("Passwords do not match."));
        }
        parse_management_password(&p1)?
    };

    let mut session = open_session(dev, scp_params)?;
    session
        .put_management_key(&old_mgmt, &new_key)
        .map_err(|e| {
            anyhow!(format_credential_error(
                &e,
                "Failed to change management password.",
                "Management password",
                Some("Management password"),
            ))
        })?;
    if generate {
        eprintln!(
            "Management password changed: {}",
            hex::encode(new_key.expose_secret())
        );
    } else {
        eprintln!("Management password changed.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::require_credential_password;

    #[test]
    fn parses_p256_private_key_formats() {
        use elliptic_curve::sec1::ToSec1Point;
        use x509_cert::der::DecodePem;

        let pem = include_bytes!("../tests/fixtures/ec_p256_key.pem");
        let der = include_bytes!("../tests/fixtures/ec_p256_key.der");
        let key = super::parse_ec_private_key(der, None).unwrap();
        let sec1_der = key.to_sec1_der().unwrap();
        let sec1_pem = key.to_sec1_pem(Default::default()).unwrap();
        let cert =
            x509_cert::Certificate::from_pem(include_str!("../tests/fixtures/ec_p256_cert.pem"))
                .unwrap();
        let expected = cert
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .as_bytes()
            .unwrap();

        for data in [
            pem.as_slice(),
            der.as_slice(),
            &sec1_der,
            sec1_pem.as_bytes(),
        ] {
            let parsed = super::parse_ec_private_key(data, None).unwrap();
            assert_eq!(
                parsed.public_key().to_sec1_point(false).as_bytes(),
                expected
            );
        }
    }

    #[test]
    fn rejects_non_p256_private_keys() {
        for data in [
            include_bytes!("../tests/fixtures/ec_p384_key.der").as_slice(),
            include_bytes!("../tests/fixtures/rsa_2048_key.der").as_slice(),
            b"invalid key",
        ] {
            assert!(super::parse_ec_private_key(data, None).is_err());
        }
    }

    #[test]
    fn password_errors_distinguish_authentication_and_complexity() {
        use yubikit::hsmauth::HsmAuthError;
        use yubikit::smartcard::SmartCardError;
        for authentication in ["Management password", "Credential password"] {
            assert_eq!(
                super::format_credential_error(
                    &HsmAuthError::InvalidPin(2),
                    "Failed",
                    authentication,
                    None,
                ),
                format!(
                    "Wrong {}, 2 attempt(s) remaining.",
                    authentication.to_ascii_lowercase()
                )
            );
            assert_eq!(
                super::format_credential_error(
                    &HsmAuthError::InvalidPin(0),
                    "Failed",
                    authentication,
                    None,
                ),
                format!("{authentication} is blocked.")
            );
            let error = HsmAuthError::Connection(SmartCardError::Apdu {
                sw: 0x6985,
                data: vec![],
            });
            assert_eq!(
                super::format_credential_error(
                    &error,
                    "Failed",
                    "Management password",
                    Some(authentication)
                ),
                format!("{authentication} does not meet complexity requirement.")
            );
            assert_eq!(
                super::format_credential_error(&error, "Failed", authentication, None),
                "Failed"
            );
        }
    }

    #[test]
    fn credential_password_byte_limits() {
        for password in [
            "",
            "1234567890123456",
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        ] {
            require_credential_password(Some(password)).unwrap();
        }
        for password in ["12345678901234567", "123456789012345\u{e9}"] {
            let error = require_credential_password(Some(password)).unwrap_err();
            assert!(error.to_string().contains("at most 16 UTF-8 bytes"));
        }
    }
}
