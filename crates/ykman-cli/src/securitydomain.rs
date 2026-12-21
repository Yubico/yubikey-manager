use anyhow::{Result, anyhow};
use clap::Subcommand;
use yubikit::core::Transport;
use yubikit::device::YubiKeyDevice;
use yubikit::securitydomain::{
    Curve, KeyRef, SCP11_EXTENDED_CURVES_MIN_VERSION, ScpKid, SecurityDomainSession,
};

use crate::cli_enums::{CliSdCurve, CliSdKeyType};
use crate::scp::{self, ScpParams};
use crate::util::{
    confirm, format_session_error, format_smartcard_connection_error, load_key_file, parse_hex_u8,
    read_file_or_stdin, write_file_or_stdout,
};
use ykman::pki::KeyFile;

#[derive(Subcommand)]
pub enum SecurityDomainAction {
    /// Display general status of the Security Domain
    ///
    /// Lists the SCP keys stored in the Security Domain of the YubiKey.
    Info,
    /// Reset all Security Domain data
    ///
    /// This action will wipe all keys and restore factory settings for the
    /// Security Domain on the YubiKey.
    Reset {
        /// Confirm without prompting
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Manage Security Domain keys
    #[command(subcommand)]
    Keys(SecurityDomainKeysAction),
}

#[derive(Subcommand)]
pub enum SecurityDomainKeysAction {
    /// Generate an EC key pair
    ///
    /// The private key is generated on the YubiKey, and stored under the given
    /// KID and KVN. The public key is written to OUTPUT in PEM format.
    ///
    /// Curves other than secp256r1 require YubiKey 5.8.1 or later.
    Generate {
        /// Key ID (hex)
        kid: String,
        /// Key Version Number (hex)
        kvn: String,
        /// Output file for public key
        output: String,
        /// Replace existing KVN
        #[arg(long, value_name = "KVN")]
        replace_kvn: Option<String>,
        /// Elliptic curve of the key
        #[arg(short = 'c', long, default_value = "secp256r1")]
        curve: CliSdCurve,
    },
    /// Export the certificate chain for a key
    Export {
        /// Key ID (hex)
        kid: String,
        /// Key Version Number (hex)
        kvn: String,
        /// Output file for certificate bundle
        output: String,
    },
    /// Delete a key or key set
    ///
    /// Deletes the key or key set with the given KID and KVN. Set either KID or
    /// KVN to 0 to use it as a wildcard and delete all keys matching the other
    /// value. SCP03 key sets (KID 1-3) can only be deleted by KVN.
    Delete {
        /// Key ID (hex)
        kid: String,
        /// Key Version Number (hex)
        kvn: String,
        /// Confirm without prompting
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Import a key or certificate
    ///
    /// With --key-type scp03, INPUT is a ":"-separated set of hex keys:
    /// K-ENC:K-MAC, optionally followed by :K-DEK.
    ///
    /// With --key-type scp11 (default), INPUT is a PEM, DER or PKCS#12 file.
    /// KID 0x11, 0x13 and 0x15 expect a private key and (optionally) a
    /// certificate chain. KID 0x10 and 0x20-0x2F expect a CA-KLOC certificate.
    /// EC keys must use secp256r1, or on YubiKey 5.8.1 or later, secp384r1,
    /// secp521r1, brainpoolP384r1 or brainpoolP512r1.
    Import {
        /// Key ID (hex)
        kid: String,
        /// Key Version Number (hex)
        kvn: String,
        /// Key type
        #[arg(short = 't', long, default_value = "scp11", value_name = "TYPE")]
        key_type: CliSdKeyType,
        /// For SCP03: K-ENC:K-MAC:K-DEK hex keys. For SCP11: PEM, DER or PKCS#12 file with certificate(s) and/or private key
        input: String,
        /// Replace existing KVN
        #[arg(long, value_name = "KVN")]
        replace_kvn: Option<String>,
        /// Password for decrypting private key files
        #[arg(short = 'p', long)]
        password: Option<String>,
    },
    /// Set an allowlist of certificate serial numbers for a key
    ///
    /// Each certificate in the chain used when authenticating an SCP11a/c
    /// session will be checked and rejected if its serial number is not in
    /// this allowlist.
    SetAllowlist {
        /// Key ID (hex)
        kid: String,
        /// Key Version Number (hex)
        kvn: String,
        /// Certificate serial numbers (hex)
        serials: Vec<String>,
    },
}

impl SecurityDomainAction {
    pub fn run(self, dev: &dyn YubiKeyDevice, scp_params: &ScpParams) -> Result<()> {
        match self {
            Self::Info => run_info(dev, scp_params),
            Self::Reset { force } => run_reset(dev, scp_params, force),
            Self::Keys(keys) => match keys {
                SecurityDomainKeysAction::Generate {
                    kid,
                    kvn,
                    output,
                    replace_kvn,
                    curve,
                } => {
                    let kid = parse_hex_u8(&kid)?;
                    let kvn = parse_hex_u8(&kvn)?;
                    let rkvn = replace_kvn.as_deref().map(parse_hex_u8).transpose()?;
                    run_keys_generate(dev, scp_params, kid, kvn, &output, rkvn, curve.into())
                }
                SecurityDomainKeysAction::Export { kid, kvn, output } => {
                    let kid = parse_hex_u8(&kid)?;
                    let kvn = parse_hex_u8(&kvn)?;
                    run_keys_export(dev, scp_params, kid, kvn, &output)
                }
                SecurityDomainKeysAction::Delete { kid, kvn, force } => {
                    let kid = parse_hex_u8(&kid)?;
                    let kvn = parse_hex_u8(&kvn)?;
                    run_keys_delete(dev, scp_params, kid, kvn, force)
                }
                SecurityDomainKeysAction::Import {
                    kid,
                    kvn,
                    key_type,
                    input,
                    replace_kvn,
                    password,
                } => {
                    let kid = parse_hex_u8(&kid)?;
                    let kvn = parse_hex_u8(&kvn)?;
                    let rkvn = replace_kvn.as_deref().map(parse_hex_u8).transpose()?;
                    run_keys_import(
                        dev,
                        scp_params,
                        kid,
                        kvn,
                        key_type,
                        &input,
                        rkvn,
                        password.as_deref(),
                    )
                }
                SecurityDomainKeysAction::SetAllowlist { kid, kvn, serials } => {
                    let kid = parse_hex_u8(&kid)?;
                    let kvn = parse_hex_u8(&kvn)?;
                    run_keys_set_allowlist(dev, scp_params, kid, kvn, &serials)
                }
            },
        }
    }
}

fn open_session<'a>(
    dev: &'a dyn YubiKeyDevice,
    scp_params: &ScpParams,
) -> Result<SecurityDomainSession<impl yubikit::smartcard::SmartCardConnection + use<'a>>> {
    if scp_params.is_explicit() {
        // SD doesn't use auto SCP11b (it manages those keys), but explicit SCP
        // is needed for authenticated operations like key management.
        let scp_config = scp::resolve_scp(dev, scp_params, yubikit::management::Capability::NONE)?;
        match scp_config {
            None => {}
            Some(params) => {
                let conn = dev
                    .open_smartcard()
                    .map_err(|e| format_smartcard_connection_error("Security Domain", e))?;
                return SecurityDomainSession::new_with_scp(conn, &params)
                    .map_err(|(e, _)| format_session_error("Security Domain with SCP", e));
            }
        }
    }
    let conn = dev
        .open_smartcard()
        .map_err(|e| format_smartcard_connection_error("Security Domain", e))?;
    SecurityDomainSession::new(conn).map_err(|(e, _)| format_session_error("Security Domain", e))
}

pub fn run_info(dev: &dyn YubiKeyDevice, scp_params: &ScpParams) -> Result<()> {
    let mut session = open_session(dev, scp_params)?;

    let keys = session
        .get_key_information()
        .map_err(|e| anyhow!("Failed to get key info: {e}"))?;

    let cas = session
        .get_supported_ca_identifiers(true, true)
        .unwrap_or_default();

    // Collect and sort keys: SCP03 (KID 1-3) first, then SCP11 by KID/KVN
    let mut key_refs: Vec<&KeyRef> = keys.keys().collect();
    key_refs.sort_by(|a, b| a.kid.cmp(&b.kid).then_with(|| a.kvn.cmp(&b.kvn)));

    println!("SCP keys:");

    let mut first = true;
    for key_ref in key_refs {
        // SCP03 key sets: KID 0x01-0x03 are always a group, skip 0x02/0x03
        if key_ref.kid == 0x02 || key_ref.kid == 0x03 {
            continue;
        }

        if !first {
            println!();
        }
        first = false;

        if key_ref.kid == 0x01 {
            // SCP03 key set
            let label = if key_ref.kvn == 0xFF {
                "Default key set"
            } else {
                "Imported key set"
            };
            println!("  SCP03 (KID=0x01-0x03, KVN=0x{:02X}):", key_ref.kvn);
            println!("    {label}");
        } else {
            // SCP11 variant
            let name = match ScpKid::from_u8(key_ref.kid) {
                Some(ScpKid::Scp11a) => "SCP11a",
                Some(ScpKid::Scp11b) => "SCP11b",
                Some(ScpKid::Scp11c) => "SCP11c",
                _ => "SCP11 OCE CA",
            };
            println!(
                "  {name} (KID=0x{:02X}, KVN=0x{:02X}):",
                key_ref.kid, key_ref.kvn
            );

            // Show CA Key Identifier if available
            if let Some(ca_id) = cas.get(key_ref) {
                let hex_str: Vec<String> = ca_id.iter().map(|b| format!("{b:02X}")).collect();
                println!("    CA Key Identifier: {}", hex_str.join(":"));
            }

            // Show certificate chain subjects
            match session.get_certificate_bundle(*key_ref) {
                Ok(certs) if !certs.is_empty() => {
                    println!("    Certificate chain:");
                    for cert_der in &certs {
                        let subject = extract_cert_subject(cert_der);
                        println!("      {subject}");
                    }
                }
                _ => {}
            }
        }
    }
    println!();
    Ok(())
}

/// Extract the subject CN from a DER-encoded certificate.
fn extract_cert_subject(der: &[u8]) -> String {
    use x509_cert::Certificate;
    use x509_cert::der::Decode;
    match Certificate::from_der(der) {
        Ok(cert) => cert.tbs_certificate().subject().to_string(),
        Err(_) => "(unable to parse certificate)".to_string(),
    }
}

pub fn run_reset(dev: &dyn YubiKeyDevice, scp_params: &ScpParams, force: bool) -> Result<()> {
    if dev.transport() == Transport::Nfc && dev.info().is_fips {
        return Err(anyhow!(
            "Security Domain reset is not supported for FIPS YubiKeys over NFC. \
             Connect the YubiKey over USB and try again."
        ));
    }

    if !force {
        eprintln!("WARNING! This will reset all Security Domain data.");
        if !confirm("Proceed?") {
            return Err(anyhow!("Aborted by user."));
        }
    }
    let mut session = open_session(dev, scp_params)?;
    session
        .reset()
        .map_err(|e| anyhow!("Failed to reset: {e}"))?;
    eprintln!("Security Domain has been reset.");
    Ok(())
}

pub fn run_keys_generate(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    kid: u8,
    kvn: u8,
    output: &str,
    replace_kvn: Option<u8>,
    curve: Curve,
) -> Result<()> {
    check_curve_version(dev, curve)?;
    let key_ref = KeyRef::new(kid, kvn);
    let mut session = open_session(dev, scp_params)?;
    let pub_key = session
        .generate_ec_key(key_ref, curve, replace_kvn.unwrap_or(0))
        .map_err(|e| anyhow!("Failed to generate key: {e}"))?;

    let pem = ykman::pki::pem_encode("PUBLIC KEY", &ec_public_key_spki(curve, &pub_key)?);
    write_file_or_stdout(output, pem.as_bytes())?;
    println!(
        "EC key generated (KID=0x{kid:02X}, KVN=0x{kvn:02X}). Public key written to {output}."
    );
    Ok(())
}

pub fn run_keys_delete(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    kid: u8,
    kvn: u8,
    force: bool,
) -> Result<()> {
    if !force && !confirm(&format!("Delete key (KID=0x{kid:02X}, KVN=0x{kvn:02X})?")) {
        return Err(anyhow!("Aborted by user."));
    }
    let mut session = open_session(dev, scp_params)?;
    session
        .delete_key(kid, kvn, false)
        .map_err(|e| anyhow!("Failed to delete key: {e}"))?;
    eprintln!("Key deleted.");
    Ok(())
}

pub fn run_keys_export(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    kid: u8,
    kvn: u8,
    output: &str,
) -> Result<()> {
    let key_ref = KeyRef::new(kid, kvn);
    let mut session = open_session(dev, scp_params)?;
    let certs = session
        .get_certificate_bundle(key_ref)
        .map_err(|e| anyhow!("Failed to get certificates: {e}"))?;

    if certs.is_empty() {
        return Err(anyhow!("No certificate bundle found."));
    }

    // Write all certs concatenated as PEM
    let pem_out: String = certs
        .iter()
        .map(|cert_der| ykman::pki::pem_encode("CERTIFICATE", cert_der))
        .collect();
    write_file_or_stdout(output, pem_out.as_bytes())?;
    println!("Exported {} certificate(s) to {output}.", certs.len());
    Ok(())
}

pub fn run_keys_import(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    kid: u8,
    kvn: u8,
    key_type: CliSdKeyType,
    input: &str,
    replace_kvn: Option<u8>,
    password: Option<&str>,
) -> Result<()> {
    let key_ref = KeyRef::new(kid, kvn);
    let mut session = open_session(dev, scp_params)?;

    match key_type {
        CliSdKeyType::Scp03 => {
            // Input is K-ENC:K-MAC[:K-DEK] hex
            let parts: Vec<&str> = input.split(':').collect();
            if parts.len() < 2 || parts.len() > 3 {
                return Err(anyhow!("SCP03 keys format: K-ENC:K-MAC[:K-DEK]"));
            }
            let enc = hex::decode(parts[0]).map_err(|_| anyhow!("Invalid K-ENC hex"))?;
            let mac = hex::decode(parts[1]).map_err(|_| anyhow!("Invalid K-MAC hex"))?;
            let dek = if parts.len() == 3 {
                Some(hex::decode(parts[2]).map_err(|_| anyhow!("Invalid K-DEK hex"))?)
            } else {
                None
            };
            let static_keys = yubikit::securitydomain::StaticKeys::new(
                enc.as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("K-ENC must be 16 bytes"))?,
                mac.as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("K-MAC must be 16 bytes"))?,
                dek.map(|v| {
                    v.as_slice()
                        .try_into()
                        .map_err(|_| anyhow!("K-DEK must be 16 bytes"))
                })
                .transpose()?,
            );
            session
                .put_key_static(key_ref, &static_keys, replace_kvn.unwrap_or(0))
                .map_err(|e| anyhow!("Failed to import SCP03 keys: {e}"))?;
            eprintln!("SCP03 keys imported (KID=0x{kid:02X}, KVN=0x{kvn:02X}).");
        }
        CliSdKeyType::Scp11 => {
            // Input contains certificate(s) and/or a private key
            let data = read_file_or_stdin(input)?;
            let KeyFile {
                private_key,
                certificates: certs,
            } = load_key_file(&data, password)?;

            // OCE CA key references (KID=0x10 or 0x20-0x2F): extract public key
            // from cert and import as public key + store CA issuer (SKI).
            if kid == 0x10 || (0x20..=0x2F).contains(&kid) {
                if certs.is_empty() {
                    return Err(anyhow!(
                        "Input does not contain a certificate for CA key import."
                    ));
                }
                let (pubkey, curve) = extract_ec_pubkey_and_curve(&certs[0])?;
                check_curve_version(dev, curve)?;
                session
                    .put_key_ec_public(key_ref, &pubkey, curve, replace_kvn.unwrap_or(0))
                    .map_err(|e| anyhow!("Failed to import CA public key: {e}"))?;
                eprintln!("CA public key imported (KID=0x{kid:02X}, KVN=0x{kvn:02X}).");

                // Extract and store Subject Key Identifier (SKI) if present
                if let Some(ski) = extract_ski_from_cert(&certs[0]) {
                    session
                        .store_ca_issuer(key_ref, &ski)
                        .map_err(|e| anyhow!("Failed to store CA issuer: {e}"))?;
                    eprintln!("CA key identifier stored.");
                }
                return Ok(());
            }

            // SCP11a/b/c key references: import private key + cert bundle
            if let Some(pk_der) = &private_key {
                let (curve, scalar) = scp::parse_ec_private_key(pk_der)?;
                check_curve_version(dev, curve)?;
                session
                    .put_key_ec_private(key_ref, &scalar, curve, replace_kvn.unwrap_or(0))
                    .map_err(|e| anyhow!("Failed to import EC private key: {e}"))?;
                eprintln!("EC private key imported (KID=0x{kid:02X}, KVN=0x{kvn:02X}).");
            }

            if !certs.is_empty() {
                let cert_refs: Vec<&[u8]> = certs.iter().map(|c| c.as_slice()).collect();
                session
                    .store_certificate_bundle(key_ref, &cert_refs)
                    .map_err(|e| anyhow!("Failed to store certificate bundle: {e}"))?;
                println!(
                    "{} certificate(s) imported (KID=0x{kid:02X}, KVN=0x{kvn:02X}).",
                    certs.len()
                );
            }

            if private_key.is_none() && certs.is_empty() {
                return Err(anyhow!("No certificate or private key found in PEM file."));
            }
        }
    }
    Ok(())
}

pub fn run_keys_set_allowlist(
    dev: &dyn YubiKeyDevice,
    scp_params: &ScpParams,
    kid: u8,
    kvn: u8,
    serials: &[String],
) -> Result<()> {
    let key_ref = KeyRef::new(kid, kvn);
    let serial_bytes: Vec<Vec<u8>> = serials
        .iter()
        .map(|s| hex::decode(s).map_err(|_| anyhow!("Invalid hex serial: {s}")))
        .collect::<Result<_, _>>()?;

    let mut session = open_session(dev, scp_params)?;
    session
        .store_allowlist(key_ref, &serial_bytes)
        .map_err(|e| anyhow!("Failed to set allowlist: {e}"))?;
    println!(
        "Allowlist set for KID=0x{kid:02X}, KVN=0x{kvn:02X} ({} serial(s)).",
        serial_bytes.len()
    );
    Ok(())
}

/// Check that the device supports SCP11 keys on `curve`.
fn check_curve_version(dev: &dyn YubiKeyDevice, curve: Curve) -> Result<()> {
    if curve == Curve::Secp256r1 {
        return Ok(());
    }
    crate::context::check_version(
        dev,
        SCP11_EXTENDED_CURVES_MIN_VERSION,
        &format!("SCP11 key on curve {curve:?}"),
    )
}

/// Encode an uncompressed EC public key as a DER SubjectPublicKeyInfo.
fn ec_public_key_spki(curve: Curve, point: &[u8]) -> Result<Vec<u8>> {
    use x509_cert::der::asn1::{BitString, ObjectIdentifier};
    use x509_cert::der::{Encode, asn1::Any};
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

    let curve_oid = ObjectIdentifier::from_bytes(curve.oid())?;
    Ok(SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
            parameters: Some(Any::from(&curve_oid)),
        },
        subject_public_key: BitString::from_bytes(point)?,
    }
    .to_der()?)
}

/// Extract an EC public key and its curve from a DER-encoded X.509 certificate.
fn extract_ec_pubkey_and_curve(
    cert_der: &[u8],
) -> Result<(Vec<u8>, yubikit::securitydomain::Curve)> {
    use x509_cert::Certificate;
    use x509_cert::der::{Decode, Encode, oid::ObjectIdentifier};

    let cert =
        Certificate::from_der(cert_der).map_err(|e| anyhow!("Failed to parse certificate: {e}"))?;

    let spki = cert.tbs_certificate().subject_public_key_info();
    let pk_bits = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| anyhow!("Public key has unused bits"))?;

    // Determine curve from the algorithm parameters

    let params = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or_else(|| anyhow!("Missing EC curve parameters in certificate"))?;
    let curve_oid = ObjectIdentifier::from_der(
        &params
            .to_der()
            .map_err(|e| anyhow!("Failed to encode algorithm parameters: {e}"))?,
    )
    .map_err(|e| anyhow!("Failed to parse curve OID: {e}"))?;

    let curve = scp::sd_curve_from_oid(&curve_oid)
        .ok_or_else(|| anyhow!("Unsupported EC curve (OID: {curve_oid})"))?;

    Ok((pk_bits.to_vec(), curve))
}

/// Extract Subject Key Identifier (SKI) from a DER-encoded X.509 certificate.
fn extract_ski_from_cert(cert_der: &[u8]) -> Option<Vec<u8>> {
    use x509_cert::Certificate;
    use x509_cert::der::{Decode, oid::ObjectIdentifier};

    let cert = Certificate::from_der(cert_der).ok()?;
    let exts = cert.tbs_certificate().extensions()?;

    // SubjectKeyIdentifier OID: 2.5.29.14
    const SKI_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");

    for ext in exts.iter() {
        if ext.extn_id == SKI_OID {
            // Extension value is DER: OCTET STRING wrapping the key identifier
            let bytes = ext.extn_value.as_bytes();
            // Parse the outer OCTET STRING to get the raw SKI
            let ski = x509_cert::der::asn1::OctetString::from_der(bytes).ok()?;
            return Some(ski.as_bytes().to_vec());
        }
    }
    None
}
