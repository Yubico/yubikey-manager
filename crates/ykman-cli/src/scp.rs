//! SCP (Secure Channel Protocol) utilities for automatic SCP11b negotiation
//! and explicit SCP from CLI flags.

use anyhow::{Context, Result, anyhow};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use yubikit::core::Transport;
use yubikit::device::YubiKeyDevice;
use yubikit::management::Capability;
use yubikit::securitydomain::{Curve, KeyRef, SecurityDomainSession};
use yubikit::smartcard::{ScpKeyParams, SmartCardConnection, SmartCardProtocol};
use zeroize::Zeroizing;

use crate::util::{
    format_session_error, format_smartcard_connection_error, load_key_file, parse_hex_u8,
    read_file_or_stdin,
};

/// Parsed SCP parameters from CLI flags (before device interaction).
#[derive(Clone, Default)]
pub struct ScpParams {
    /// SCP03 keys: (K-ENC, K-MAC, K-DEK?)
    pub scp03_keys: Option<(Vec<u8>, Vec<u8>, Option<Vec<u8>>)>,
    /// SCP11 private key (raw scalar, zero-padded to the curve size)
    pub scp11_private_key: Option<Zeroizing<Vec<u8>>>,
    /// SCP11 certificate chain (DER)
    pub scp11_certificates: Vec<Vec<u8>>,
    /// Card key reference (kid, kvn)
    pub sd_ref: Option<(u8, u8)>,
    /// OCE key reference (kid, kvn)
    pub oce_ref: Option<(u8, u8)>,
    /// CA certificate for SCP11 verification (DER)
    pub ca_cert: Option<Vec<u8>>,
}

impl ScpParams {
    /// Returns true if the user specified any SCP flags.
    pub fn is_explicit(&self) -> bool {
        self.scp03_keys.is_some()
            || self.scp11_private_key.is_some()
            || self.sd_ref.is_some()
            || self.ca_cert.is_some()
    }
}

pub struct ScpInputs<'a> {
    pub scp_cred: &'a [String],
    pub scp_ca: Option<&'a str>,
    pub scp_sd: Option<&'a [String]>,
    pub scp_oce: Option<&'a [String]>,
    pub scp_password: Option<&'a str>,
}

impl<'a> ScpInputs<'a> {
    fn scp03_parts(&self) -> Option<Vec<&'a str>> {
        let parts: Vec<_> = self.scp_cred.first()?.split(':').collect();
        ((2..=3).contains(&parts.len())
            && parts
                .iter()
                .all(|p| p.len() == 32 && p.bytes().all(|b| b.is_ascii_hexdigit())))
        .then_some(parts)
    }

    pub fn check_version(&self, dev: &dyn YubiKeyDevice) -> Result<()> {
        use crate::context::check_version;
        use yubikit::core::Version;

        let is_scp03 = self.scp03_parts().is_some();
        if is_scp03 {
            if self.scp_ca.is_some() {
                return Err(anyhow!("--scp-ca cannot be used with SCP03 credentials."));
            }
            check_version(dev, Version(5, 3, 0), "SCP03")?;
        }
        if (!is_scp03 && !self.scp_cred.is_empty())
            || self.scp_ca.is_some()
            || self.scp_sd.is_some()
            || self.scp_oce.is_some()
        {
            check_version(dev, Version(5, 7, 2), "SCP11")?;
        }
        Ok(())
    }
}

pub fn parse_scp_params(input: ScpInputs<'_>) -> Result<ScpParams> {
    let mut params = ScpParams::default();

    if let Some(sd) = input.scp_sd {
        let kid = parse_hex_u8(&sd[0])?;
        let kvn = parse_hex_u8(&sd[1])?;
        params.sd_ref = Some((kid, kvn));
    }

    if let Some(oce) = input.scp_oce {
        let kid = parse_hex_u8(&oce[0])?;
        let kvn = parse_hex_u8(&oce[1])?;
        params.oce_ref = Some((kid, kvn));
    }

    if let Some(parts) = input.scp03_parts() {
        if input.scp_ca.is_some() {
            return Err(anyhow!("--scp-ca cannot be used with SCP03 credentials."));
        }
        let key_enc = hex::decode(parts[0]).map_err(|_| anyhow!("Invalid SCP03 K-ENC hex."))?;
        let key_mac = hex::decode(parts[1]).map_err(|_| anyhow!("Invalid SCP03 K-MAC hex."))?;
        let key_dek = if parts.len() == 3 {
            Some(hex::decode(parts[2]).map_err(|_| anyhow!("Invalid SCP03 K-DEK hex."))?)
        } else {
            None
        };
        params.scp03_keys = Some((key_enc, key_mac, key_dek));
        return Ok(params);
    }

    if let Some(ca_path) = input.scp_ca {
        let data = read_file_or_stdin(ca_path)?;
        params.ca_cert = Some(ykman::pki::pem_or_der(&data)?);
    }

    for path in input.scp_cred {
        let data = read_file_or_stdin(path)?;
        let file = load_key_file(&data, input.scp_password)?;
        if let Some(der) = file.private_key {
            params.scp11_private_key = Some(parse_ec_private_key(&der)?.1);
        }
        params.scp11_certificates.extend(file.certificates);
    }

    Ok(params)
}

/// Check if a device is connected over NFC (external reader).
pub fn is_nfc(dev: &dyn YubiKeyDevice) -> bool {
    dev.transport() == Transport::Nfc
}

/// Check if automatic SCP11b should be used for a given capability.
pub fn needs_scp11b(dev: &dyn YubiKeyDevice, capability: Capability) -> bool {
    is_nfc(dev) && dev.info().fips_capable.contains(capability)
}

/// Resolve SCP configuration for a command.
///
/// If the user explicitly specified SCP flags, those take priority.
/// Otherwise, if the device is NFC + FIPS-capable for the given capability,
/// auto-negotiate SCP11b.
pub fn resolve_scp(
    dev: &dyn YubiKeyDevice,
    params: &ScpParams,
    capability: Capability,
) -> Result<Option<ScpKeyParams>> {
    // 1. Explicit SCP03
    if let Some((ref key_enc, ref key_mac, ref key_dek)) = params.scp03_keys {
        if params.ca_cert.is_some() {
            return Err(anyhow!("--scp-ca cannot be used with SCP03 credentials."));
        }
        let kvn = params.sd_ref.map(|(_, kvn)| kvn).unwrap_or(0);
        return Ok(Some(ScpKeyParams::Scp03 {
            kvn,
            key_enc: key_enc
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("SCP03 K-ENC must be 16 bytes."))?,
            key_mac: key_mac
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("SCP03 K-MAC must be 16 bytes."))?,
            key_dek: key_dek
                .as_deref()
                .map(<[u8; 16]>::try_from)
                .transpose()
                .map_err(|_| anyhow!("SCP03 K-DEK must be 16 bytes."))?,
        }));
    }

    // 2. Explicit SCP11a/c (has private key + certs)
    if let Some(ref sk) = params.scp11_private_key {
        let (kid, kvn) = params.sd_ref.unwrap_or((0x11, 0));
        let pk = find_scp11_pk(dev, kid, kvn, params.ca_cert.as_deref())?;
        return Ok(Some(ScpKeyParams::Scp11ac {
            kid,
            kvn,
            pk_sd_ecka: pk,
            sk_oce_ecka: sk.to_vec(),
            certificates: params.scp11_certificates.clone(),
            oce_ref: params.oce_ref,
        }));
    }

    // 3. Explicit --scp-sd without --scp (SCP11b with explicit ref)
    if let Some((kid, kvn)) = params.sd_ref {
        let pk = find_scp11_pk(dev, kid, kvn, params.ca_cert.as_deref())?;
        return Ok(Some(ScpKeyParams::Scp11b {
            kid,
            kvn,
            pk_sd_ecka: pk,
        }));
    }

    // 4. SCP11b requested by CA, or automatic SCP11b for NFC + FIPS.
    if params.ca_cert.is_some() || needs_scp11b(dev, capability) {
        let (kid, kvn, pk) = find_scp11b_params(dev, params.ca_cert.as_deref())?;
        return Ok(Some(ScpKeyParams::Scp11b {
            kid,
            kvn,
            pk_sd_ecka: pk,
        }));
    }

    Ok(None)
}

pub fn resolve_scp_for_app(
    dev: &dyn YubiKeyDevice,
    params: &ScpParams,
    capability: Capability,
    app_name: &str,
) -> Result<Option<ScpKeyParams>> {
    match resolve_scp(dev, params, capability) {
        Ok(config) => Ok(config),
        Err(_) if !params.is_explicit() && needs_scp11b(dev, capability) => {
            Err(anyhow!("Unable to manage {app_name} over NFC without SCP"))
        }
        Err(e) => Err(e),
    }
}

/// Apply SCP configuration to a SmartCardProtocol.
/// The AID must already be selected before calling this.
pub fn apply_scp<C: SmartCardConnection>(
    protocol: &mut SmartCardProtocol<C>,
    params: &ScpKeyParams,
) -> Result<()> {
    protocol
        .init_scp(params)
        .map_err(|e| anyhow!("SCP initialization failed: {e}"))?;
    Ok(())
}

/// Find SCP11b key parameters from the Security Domain on a separate connection.
/// Returns (kid, kvn, pk_sd_ecka_bytes).
pub fn find_scp11b_params(
    dev: &dyn YubiKeyDevice,
    ca_cert: Option<&[u8]>,
) -> Result<(u8, u8, Vec<u8>)> {
    find_scp11_pk_with_kid(dev, 0x13, ca_cert).map(|(kvn, pk)| (0x13, kvn, pk))
}

/// Find public key for a given SCP11 kid/kvn from the Security Domain.
fn find_scp11_pk(
    dev: &dyn YubiKeyDevice,
    kid: u8,
    kvn: u8,
    ca_cert: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let conn = dev
        .open_smartcard()
        .map_err(|e| format_smartcard_connection_error("Security Domain", e))?;
    let mut sd = SecurityDomainSession::new(conn)
        .map_err(|(e, _)| format_session_error("Security Domain", e))?;

    let key_ref = KeyRef::new(kid, kvn);
    let certs = sd
        .get_certificate_bundle(key_ref)
        .map_err(|e| anyhow!("Failed to get certificate bundle: {e}"))?;

    if certs.is_empty() {
        return Err(anyhow!(
            "No certificate chain stored for SCP key (KID=0x{kid:02X}, KVN=0x{kvn:02X})"
        ));
    }

    verified_scp11_public_key(&certs, ca_cert)
}

fn find_scp11_pk_with_kid(
    dev: &dyn YubiKeyDevice,
    kid: u8,
    ca_cert: Option<&[u8]>,
) -> Result<(u8, Vec<u8>)> {
    let conn = dev
        .open_smartcard()
        .map_err(|e| format_smartcard_connection_error("Security Domain", e))?;
    let mut sd = SecurityDomainSession::new(conn)
        .map_err(|(e, _)| format_session_error("Security Domain", e))?;

    let keys = sd
        .get_key_information()
        .map_err(|e| anyhow!("Failed to get key info: {e}"))?;

    let mut kvn = None;
    for key_ref in keys.keys() {
        if key_ref.kid == kid {
            kvn = Some(key_ref.kvn);
            break;
        }
    }
    let kvn = kvn.ok_or_else(|| anyhow!("No SCP key (KID=0x{kid:02X}) found on device"))?;

    let key_ref = KeyRef::new(kid, kvn);
    let certs = sd
        .get_certificate_bundle(key_ref)
        .map_err(|e| anyhow!("Failed to get certificate bundle: {e}"))?;

    if certs.is_empty() {
        return Err(anyhow!(
            "No certificate chain stored for SCP key (KVN=0x{kvn:02X})"
        ));
    }

    let pk_bytes = verified_scp11_public_key(&certs, ca_cert)?;

    Ok((kvn, pk_bytes))
}

/// Verify only the cryptographic signature. The caller must check issuer names
/// and inner/outer signature algorithm consistency. This does not check validity
/// periods, revocation, or certificate extensions.
fn verify_certificate_signature(cert: &Certificate, parent: &Certificate) -> Result<()> {
    use ed25519_dalek::Verifier;
    use elliptic_curve::pkcs8::DecodePublicKey;
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use sha2::{Digest, Sha256, Sha384, Sha512};

    let algorithm = cert.signature_algorithm().oid.to_string();
    let message = cert.tbs_certificate().to_der()?;
    let signature = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| anyhow!("Invalid certificate signature bit string"))?;
    let public_key = parent
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?;

    if algorithm == "1.3.101.112" {
        let key = ed25519_dalek::VerifyingKey::from_public_key_der(&public_key)?;
        let signature = ed25519_dalek::Signature::from_slice(signature)?;
        return key
            .verify(&message, &signature)
            .map_err(|e| anyhow!("Invalid Ed25519 certificate signature: {e}"));
    }

    let digest = match algorithm.as_str() {
        "1.2.840.10045.4.3.2" | "1.2.840.113549.1.1.11" => Sha256::digest(&message).to_vec(),
        "1.2.840.10045.4.3.3" | "1.2.840.113549.1.1.12" => Sha384::digest(&message).to_vec(),
        "1.2.840.10045.4.3.4" | "1.2.840.113549.1.1.13" => Sha512::digest(&message).to_vec(),
        _ => {
            return Err(anyhow!(
                "Unsupported certificate signature algorithm: {algorithm}"
            ));
        }
    };

    match algorithm.as_str() {
        "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" | "1.2.840.10045.4.3.4" => {
            if let Ok(key) = p256::ecdsa::VerifyingKey::from_public_key_der(&public_key) {
                let signature = p256::ecdsa::Signature::from_der(signature)?;
                key.verify_prehash(&digest, &signature)?;
            } else if let Ok(key) = p384::ecdsa::VerifyingKey::from_public_key_der(&public_key) {
                let signature = p384::ecdsa::Signature::from_der(signature)?;
                key.verify_prehash(&digest, &signature)?;
            } else {
                let key = p521::ecdsa::VerifyingKey::from_public_key_der(&public_key)
                    .map_err(|e| anyhow!("Unsupported ECDSA certificate issuer key: {e}"))?;
                let signature = p521::ecdsa::Signature::from_der(signature)?;
                key.verify_prehash(&digest, &signature)?;
            }
        }
        _ => {
            use rsa::pkcs1v15::{Signature, VerifyingKey};
            let signature = Signature::try_from(signature)?;
            match algorithm.as_str() {
                "1.2.840.113549.1.1.11" => {
                    VerifyingKey::<Sha256>::from_public_key_der(&public_key)?
                        .verify_prehash(&digest, &signature)
                }
                "1.2.840.113549.1.1.12" => {
                    VerifyingKey::<Sha384>::from_public_key_der(&public_key)?
                        .verify_prehash(&digest, &signature)
                }
                "1.2.840.113549.1.1.13" => {
                    VerifyingKey::<Sha512>::from_public_key_der(&public_key)?
                        .verify_prehash(&digest, &signature)
                }
                _ => unreachable!(),
            }?;
        }
    }
    Ok(())
}

/// Verify issuer names and signatures in a leaf-last chain against the supplied CA.
/// This is not full PKIX validation: validity periods, revocation, basic
/// constraints, key usage, path length, name constraints, certificate policies,
/// and critical extensions are not checked.
/// Without a supplied CA, no chain verification is performed.
fn verified_scp11_public_key(certs: &[Vec<u8>], ca_cert: Option<&[u8]>) -> Result<Vec<u8>> {
    let leaf = certs
        .last()
        .ok_or_else(|| anyhow!("No certificate chain stored for SCP key"))?;
    if let Some(ca_cert) = ca_cert {
        let mut parent = Certificate::from_der(ca_cert).context("Invalid SCP CA certificate")?;
        for (index, der) in certs.iter().enumerate() {
            let cert = Certificate::from_der(der)
                .with_context(|| format!("Invalid SCP certificate at chain index {index}"))?;
            if cert.tbs_certificate().issuer() != parent.tbs_certificate().subject() {
                return Err(anyhow!(
                    "SCP certificate chain verification failed at index {index}: issuer mismatch"
                ));
            }
            if cert.signature_algorithm() != cert.tbs_certificate().signature() {
                return Err(anyhow!(
                    "SCP certificate chain verification failed at index {index}: signature algorithm mismatch"
                ));
            }
            verify_certificate_signature(&cert, &parent).map_err(|e| {
                anyhow!("SCP certificate chain verification failed at index {index}: {e}")
            })?;
            parent = cert;
        }
        log::info!("SCP card certificate chain verified using supplied CA");
    } else {
        log::info!("No CA supplied, skipping SCP card certificate chain verification");
    }
    extract_ec_pubkey_from_cert(leaf)
}

/// Extract the uncompressed EC public key bytes from a DER-encoded X.509 cert.
fn extract_ec_pubkey_from_cert(cert_der: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0;

    // Outer SEQUENCE
    let (_, content_start, _) = parse_der_tag(cert_der, &mut pos, 0x30)?;

    // TBSCertificate SEQUENCE
    pos = content_start;
    let (_, tbs_start, tbs_end) = parse_der_tag(cert_der, &mut pos, 0x30)?;
    pos = tbs_start;

    // version [0] EXPLICIT (optional)
    if pos < tbs_end && cert_der[pos] == 0xA0 {
        let (_, _, end) = parse_der_tag(cert_der, &mut pos, 0xA0)?;
        pos = end;
    }

    // serialNumber, signature, issuer, validity, subject (skip 5 elements)
    for _ in 0..5 {
        skip_der_element(cert_der, &mut pos)?;
    }

    // subjectPublicKeyInfo SEQUENCE
    let (_, spki_start, _) = parse_der_tag(cert_der, &mut pos, 0x30)?;
    pos = spki_start;

    // algorithm SEQUENCE (skip)
    skip_der_element(cert_der, &mut pos)?;

    // BIT STRING containing the public key
    let (_, bs_start, bs_end) = parse_der_tag(cert_der, &mut pos, 0x03)?;

    if bs_start >= bs_end {
        return Err(anyhow!("Empty BIT STRING in certificate"));
    }
    if cert_der[bs_start] != 0 {
        return Err(anyhow!("Unexpected unused bits in BIT STRING"));
    }

    let pk_bytes = &cert_der[bs_start + 1..bs_end];

    if Curve::from_public_key_bytes(pk_bytes).is_some() {
        Ok(pk_bytes.to_vec())
    } else {
        Err(anyhow!(
            "Unexpected public key format ({} bytes)",
            pk_bytes.len()
        ))
    }
}

fn parse_der_tag(data: &[u8], pos: &mut usize, expected_tag: u8) -> Result<(u8, usize, usize)> {
    if *pos >= data.len() {
        return Err(anyhow!("DER parse: unexpected end"));
    }
    let tag = data[*pos];
    if tag != expected_tag {
        return Err(anyhow!(
            "DER parse: expected 0x{expected_tag:02X}, got 0x{tag:02X}"
        ));
    }
    *pos += 1;
    let (len, content_start) = parse_der_length(data, *pos)?;
    let content_end = content_start + len;
    if content_end > data.len() {
        return Err(anyhow!("DER parse: content extends beyond data"));
    }
    *pos = content_end;
    Ok((tag, content_start, content_end))
}

fn skip_der_element(data: &[u8], pos: &mut usize) -> Result<()> {
    if *pos >= data.len() {
        return Err(anyhow!("DER parse: unexpected end"));
    }
    *pos += 1;
    let (len, content_start) = parse_der_length(data, *pos)?;
    *pos = content_start + len;
    if *pos > data.len() {
        return Err(anyhow!("DER parse: element extends beyond data"));
    }
    Ok(())
}

fn parse_der_length(data: &[u8], pos: usize) -> Result<(usize, usize)> {
    if pos >= data.len() {
        return Err(anyhow!("DER parse: unexpected end of length"));
    }
    let first = data[pos];
    if first < 0x80 {
        Ok((first as usize, pos + 1))
    } else if first == 0x81 {
        if pos + 1 >= data.len() {
            return Err(anyhow!("DER parse: truncated length"));
        }
        Ok((data[pos + 1] as usize, pos + 2))
    } else if first == 0x82 {
        if pos + 2 >= data.len() {
            return Err(anyhow!("DER parse: truncated length"));
        }
        let len = ((data[pos + 1] as usize) << 8) | data[pos + 2] as usize;
        Ok((len, pos + 3))
    } else {
        Err(anyhow!(
            "DER parse: unsupported length encoding 0x{first:02X}"
        ))
    }
}

/// Map a named curve OID to a Security Domain [`Curve`].
pub(crate) fn sd_curve_from_oid(oid: &pkcs8::ObjectIdentifier) -> Option<Curve> {
    [
        Curve::Secp256r1,
        Curve::Secp384r1,
        Curve::Secp521r1,
        Curve::BrainpoolP256r1,
        Curve::BrainpoolP384r1,
        Curve::BrainpoolP512r1,
    ]
    .into_iter()
    .find(|curve| curve.oid() == oid.as_bytes())
}

/// Parse a PKCS#8 or SEC1 DER EC private key into its curve and raw scalar,
/// zero-padded to the curve size.
pub(crate) fn parse_ec_private_key(der: &[u8]) -> Result<(Curve, Zeroizing<Vec<u8>>)> {
    use pkcs8::PrivateKeyInfoRef;

    const EC_PUBLIC_KEY_OID: pkcs8::ObjectIdentifier =
        pkcs8::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

    let (pkcs8_curve, sec1_der) = match PrivateKeyInfoRef::from_der(der) {
        Ok(info) => {
            if info.algorithm.oid != EC_PUBLIC_KEY_OID {
                return Err(anyhow!("Private key is not an EC key."));
            }
            let curve = info
                .algorithm
                .parameters_oid()
                .map_err(|_| anyhow!("Missing EC curve parameters in private key."))?;
            (Some(curve), info.private_key.as_bytes())
        }
        Err(_) => (None, der),
    };
    let key = sec1::EcPrivateKey::from_der(sec1_der)
        .map_err(|_| anyhow!("Could not parse EC private key."))?;
    let oid = pkcs8_curve
        .or_else(|| key.parameters.and_then(|p| p.named_curve()))
        .ok_or_else(|| anyhow!("Missing EC curve parameters in private key."))?;
    let curve =
        sd_curve_from_oid(&oid).ok_or_else(|| anyhow!("Unsupported EC curve (OID: {oid})."))?;
    let len = curve.scalar_len();
    let scalar = key.private_key;
    let unpadded = &scalar[scalar.iter().take_while(|&&b| b == 0).count()..];
    if unpadded.is_empty() || unpadded.len() > len {
        return Err(anyhow!("Invalid {curve:?} private key."));
    }
    let mut padded = Zeroizing::new(vec![0; len]);
    padded[len - unpadded.len()..].copy_from_slice(unpadded);
    Ok((curve, padded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_cert::der::Tagged;
    use yubikit::core::{Connection, Version};
    use yubikit::device::{DeviceError, ReinsertStatus};
    use yubikit::fido::FidoConnection;
    use yubikit::management::{DeviceInfo, UsbInterface};
    use yubikit::otp::OtpConnection;
    use yubikit::smartcard::SmartCardError;

    fn certificate_chain() -> (Vec<u8>, Vec<Vec<u8>>) {
        let ca = ykman::pki::pem_decode(include_str!(
            "../../../tests/files/scp/cert.ca-kloc.ecdsa.pem"
        ))
        .unwrap();
        let chain = [
            include_str!("../../../tests/files/scp/cert.ka-kloc.ecdsa.pem"),
            include_str!("../../../tests/files/scp/cert.oce.ecka.pem"),
        ]
        .into_iter()
        .map(|pem| ykman::pki::pem_decode(pem).unwrap())
        .collect();
        (ca, chain)
    }

    fn unrelated_ca() -> Vec<u8> {
        ykman::pki::pem_decode(include_str!("../tests/fixtures/ec_p256_cert.pem")).unwrap()
    }

    // Work on DER fields so tests can create certificates with inconsistent signatures.
    fn modify_cert(
        cert: &Certificate,
        modify: impl FnOnce(&mut [x509_cert::der::asn1::Any], &mut [x509_cert::der::asn1::Any]),
    ) -> Certificate {
        use x509_cert::der::asn1::Any;
        let mut fields = Vec::<Any>::from_der(&cert.to_der().unwrap()).unwrap();
        let mut tbs = fields[0].decode_as::<Vec<Any>>().unwrap();
        modify(&mut fields, &mut tbs);
        fields[0] = Any::encode_from(&tbs).unwrap();
        Certificate::from_der(&fields.to_der().unwrap()).unwrap()
    }

    fn change_serial(cert: &Certificate) -> Certificate {
        modify_cert(cert, |_, tbs| {
            let index = usize::from(tbs[0].tag().is_context_specific());
            tbs[index] = x509_cert::der::asn1::Any::encode_from(&123u32).unwrap();
        })
    }

    fn ec_private_key_ders(curve_oid: &str, scalar: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use x509_cert::der::asn1::OctetStringRef;
        use x509_cert::spki::AlgorithmIdentifier;

        let oid: pkcs8::ObjectIdentifier = curve_oid.parse().unwrap();
        let sec1_der = |parameters| {
            sec1::EcPrivateKey {
                private_key: scalar,
                parameters,
                public_key: None,
            }
            .to_der()
            .unwrap()
        };
        let inner = sec1_der(None);
        let pkcs8 = pkcs8::PrivateKeyInfoRef::new(
            AlgorithmIdentifier {
                oid: "1.2.840.10045.2.1".parse().unwrap(),
                parameters: Some((&oid).into()),
            },
            OctetStringRef::new(&inner).unwrap(),
        )
        .to_der()
        .unwrap();
        (pkcs8, sec1_der(Some(sec1::EcParameters::NamedCurve(oid))))
    }

    #[test]
    fn parses_ec_private_keys_for_all_sd_curves() {
        for (oid, curve) in [
            ("1.2.840.10045.3.1.7", Curve::Secp256r1),
            ("1.3.132.0.34", Curve::Secp384r1),
            ("1.3.132.0.35", Curve::Secp521r1),
            ("1.3.36.3.3.2.8.1.1.11", Curve::BrainpoolP384r1),
            ("1.3.36.3.3.2.8.1.1.13", Curve::BrainpoolP512r1),
        ] {
            let len = curve.scalar_len();
            let mut expected = vec![0x5a; len];
            expected[0] = 0;
            for scalar in [&expected[..], &expected[1..]] {
                let (pkcs8, sec1) = ec_private_key_ders(oid, scalar);
                for der in [pkcs8, sec1] {
                    let (parsed_curve, parsed) = parse_ec_private_key(&der).unwrap();
                    assert_eq!(parsed_curve, curve);
                    assert_eq!(parsed.as_slice(), expected.as_slice());
                }
            }
            let (pkcs8, _) = ec_private_key_ders(oid, &vec![1; len + 1]);
            assert!(parse_ec_private_key(&pkcs8).is_err());
        }
        let (pkcs8, sec1) = ec_private_key_ders("1.3.132.0.10", &[1; 32]);
        assert!(parse_ec_private_key(&pkcs8).is_err());
        assert!(parse_ec_private_key(&sec1).is_err());
    }

    #[test]
    fn parses_ec_private_key_fixtures() {
        let der = include_bytes!("../tests/fixtures/ec_p384_key.der");
        assert_eq!(parse_ec_private_key(der).unwrap().0, Curve::Secp384r1);
        let der = include_bytes!("../tests/fixtures/ec_p256_key.der");
        assert_eq!(parse_ec_private_key(der).unwrap().0, Curve::Secp256r1);
    }

    #[test]
    fn verifies_rustcrypto_certificate_signatures() {
        for pem in [
            include_str!("../tests/fixtures/ec_p256_cert.pem"),
            include_str!("../tests/fixtures/ec_p384_cert.pem"),
            include_str!("../tests/fixtures/ec_p521_cert.pem"),
            include_str!("../tests/fixtures/rsa_2048_cert.pem"),
        ] {
            let cert = Certificate::from_der(&ykman::pki::pem_decode(pem).unwrap()).unwrap();
            verify_certificate_signature(&cert, &cert).unwrap();
            let tampered = change_serial(&cert);
            assert!(verify_certificate_signature(&tampered, &cert).is_err());
        }
    }

    #[test]
    fn verifies_ed25519_certificate_signatures() {
        use ed25519_dalek::Signer;
        use ed25519_dalek::pkcs8::EncodePublicKey;
        use x509_cert::der::asn1::{Any, BitString};
        use x509_cert::spki::AlgorithmIdentifierOwned;

        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let cert = Certificate::from_der(&unrelated_ca()).unwrap();
        let cert = modify_cert(&cert, |fields, tbs| {
            let index = usize::from(tbs[0].tag().is_context_specific());
            fields[1] = Any::encode_from(&AlgorithmIdentifierOwned {
                oid: "1.3.101.112".parse().unwrap(),
                parameters: None,
            })
            .unwrap();
            tbs[index + 1] = fields[1].clone();
            tbs[index + 5] =
                Any::from_der(key.verifying_key().to_public_key_der().unwrap().as_bytes()).unwrap();
            let signature = key.sign(&tbs.to_vec().to_der().unwrap());
            fields[2] =
                Any::encode_from(&BitString::from_bytes(&signature.to_bytes()).unwrap()).unwrap();
        });
        verify_certificate_signature(&cert, &cert).unwrap();
        let tampered = change_serial(&cert);
        assert!(verify_certificate_signature(&tampered, &cert).is_err());
    }

    #[test]
    fn rejects_unsupported_certificate_signature_algorithms() {
        let cert = Certificate::from_der(&unrelated_ca()).unwrap();
        let cert = change_outer_algorithm(&cert, "1.2.840.113549.1.1.10");
        let error = verify_certificate_signature(&cert, &cert).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Unsupported certificate signature algorithm")
        );
    }

    fn change_outer_algorithm(cert: &Certificate, oid: &str) -> Certificate {
        let mut algorithm = cert.signature_algorithm().clone();
        algorithm.oid = oid.parse().unwrap();
        modify_cert(cert, |fields, _| {
            fields[1] = x509_cert::der::asn1::Any::encode_from(&algorithm).unwrap();
        })
    }

    #[test]
    fn verifies_all_certificates_before_accepting_leaf_key() {
        let (ca, chain) = certificate_chain();
        let expected = extract_ec_pubkey_from_cert(chain.last().unwrap()).unwrap();
        assert_eq!(
            verified_scp11_public_key(&chain, Some(&ca)).unwrap(),
            expected
        );
        assert_eq!(verified_scp11_public_key(&chain, None).unwrap(), expected);
        assert!(verified_scp11_public_key(&[], Some(&ca)).is_err());
        assert!(verified_scp11_public_key(&chain, Some(b"invalid")).is_err());
        assert!(verified_scp11_public_key(&chain, Some(&unrelated_ca())).is_err());
        let mut with_root = vec![ca.clone()];
        with_root.extend(chain.clone());
        assert_eq!(
            verified_scp11_public_key(&with_root, Some(&ca)).unwrap(),
            expected
        );
        assert!(verified_scp11_public_key(&chain[1..], Some(&ca)).is_err());
        assert!(verified_scp11_public_key(&[unrelated_ca()], Some(&ca)).is_err());
        let mut reversed = chain.clone();
        reversed.reverse();
        assert!(verified_scp11_public_key(&reversed, Some(&ca)).is_err());

        for index in 0..chain.len() {
            let mut tampered = chain.clone();
            *tampered[index].last_mut().unwrap() ^= 1;
            let error = verified_scp11_public_key(&tampered, Some(&ca)).unwrap_err();
            assert!(error.to_string().contains(&format!("index {index}")));
        }
    }

    #[test]
    fn rejects_issuer_and_signature_algorithm_mismatches() {
        use x509_cert::der::{Decode, Encode};

        let (ca, chain) = certificate_chain();
        use x509_cert::der::asn1::Any;
        let wrong_key_ca = x509_cert::Certificate::from_der(&ca).unwrap();
        let unrelated = Certificate::from_der(&unrelated_ca()).unwrap();
        let wrong_key_ca = modify_cert(&wrong_key_ca, |_, tbs| {
            let index = usize::from(tbs[0].tag().is_context_specific());
            tbs[index + 5] =
                Any::encode_from(unrelated.tbs_certificate().subject_public_key_info()).unwrap();
        });
        assert!(verified_scp11_public_key(&chain, Some(&wrong_key_ca.to_der().unwrap())).is_err());

        let cert = Certificate::from_der(&chain[0]).unwrap();
        let wrong_issuer = modify_cert(&cert, |_, tbs| {
            let index = usize::from(tbs[0].tag().is_context_specific());
            tbs[index + 2] = tbs[index + 4].clone();
        });
        let error =
            verified_scp11_public_key(&[wrong_issuer.to_der().unwrap()], Some(&ca)).unwrap_err();
        assert!(error.to_string().contains("issuer mismatch"));

        let cert = change_outer_algorithm(&cert, "1.2.840.10045.4.3.3");
        let error = verified_scp11_public_key(&[cert.to_der().unwrap()], Some(&ca)).unwrap_err();
        assert!(error.to_string().contains("signature algorithm mismatch"));
    }

    #[derive(Clone)]
    struct DiscoveryDevice {
        info: DeviceInfo,
        transport: Transport,
        certs: Vec<Vec<u8>>,
    }

    struct DiscoveryConnection {
        transport: Transport,
        certs: Vec<Vec<u8>>,
    }

    impl Connection for DiscoveryConnection {
        type Error = SmartCardError;

        fn close(&mut self) {}
    }

    impl SmartCardConnection for DiscoveryConnection {
        fn transport(&self) -> Transport {
            self.transport
        }

        fn send_and_receive(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16), SmartCardError> {
            let data = match &apdu[..4] {
                [0x00, 0xa4, 0x04, 0x00] => Vec::new(),
                [0x00, 0xca, 0x00, 0xe0] => vec![0xc0, 0x02, 0x13, 0x01],
                [0x00, 0xca, 0xbf, 0x21] => self.certs.concat(),
                _ => panic!("Unexpected APDU (only discovery is allowed): {apdu:02x?}"),
            };
            Ok((data, 0x9000))
        }
    }

    impl YubiKeyDevice for DiscoveryDevice {
        fn info(&self) -> &DeviceInfo {
            &self.info
        }

        fn transport(&self) -> Transport {
            self.transport
        }

        fn name(&self) -> String {
            "Test YubiKey".into()
        }

        fn usb_interfaces(&self) -> UsbInterface {
            UsbInterface::CCID
        }

        fn open_smartcard(&self) -> Result<Box<dyn SmartCardConnection + Send>, DeviceError> {
            Ok(Box::new(DiscoveryConnection {
                transport: self.transport,
                certs: self.certs.clone(),
            }))
        }

        fn open_fido(&self) -> Result<Box<dyn FidoConnection + Send>, DeviceError> {
            panic!("Discovery must use a smartcard connection")
        }

        fn open_otp(&self) -> Result<Box<dyn OtpConnection + Send>, DeviceError> {
            panic!("Discovery must use a smartcard connection")
        }

        fn reinsert(
            &mut self,
            _: &dyn Fn(ReinsertStatus),
            _: &dyn Fn() -> bool,
        ) -> Result<(), DeviceError> {
            panic!("Discovery must not reinsert")
        }

        fn clone_box(&self) -> Box<dyn YubiKeyDevice> {
            Box::new(self.clone())
        }
    }

    #[test]
    fn discovery_enforces_ca_for_explicit_and_automatic_scp11() {
        let (ca, chain) = certificate_chain();
        let mut device = DiscoveryDevice {
            info: DeviceInfo::parse(&[0], Version(5, 7, 0)).unwrap(),
            transport: Transport::Nfc,
            certs: chain.clone(),
        };
        device.info.fips_capable = Capability::PIV;
        let expected = extract_ec_pubkey_from_cert(chain.last().unwrap()).unwrap();
        for mut params in [
            ScpParams {
                sd_ref: Some((0x13, 1)),
                ..Default::default()
            },
            ScpParams {
                sd_ref: Some((0x11, 1)),
                scp11_private_key: Some(Zeroizing::new(vec![1; 32])),
                ..Default::default()
            },
            ScpParams::default(),
        ] {
            params.ca_cert = Some(ca.clone());
            let resolved = resolve_scp(&device, &params, Capability::PIV)
                .unwrap()
                .unwrap();
            match &resolved {
                ScpKeyParams::Scp11b { pk_sd_ecka, .. }
                | ScpKeyParams::Scp11ac { pk_sd_ecka, .. } => assert_eq!(pk_sd_ecka, &expected),
                _ => panic!("Expected SCP11"),
            }
            params.ca_cert = Some(unrelated_ca());
            let error = resolve_scp_for_app(&device, &params, Capability::PIV, "PIV").unwrap_err();
            assert!(error.to_string().contains("chain verification failed"));
        }

        assert!(
            resolve_scp(&device, &ScpParams::default(), Capability::PIV)
                .unwrap()
                .is_some()
        );
        device.transport = Transport::Usb;
        let params = ScpParams {
            ca_cert: Some(ca),
            ..Default::default()
        };
        assert!(params.is_explicit());
        assert!(
            resolve_scp(&device, &params, Capability::PIV)
                .unwrap()
                .is_some()
        );
        assert!(
            resolve_scp(&device, &ScpParams::default(), Capability::PIV)
                .unwrap()
                .is_none()
        );

        // Exercise the automatic discovery helper with and without a CA.
        assert!(find_scp11b_params(&device, Some(&unrelated_ca())).is_err());
        assert!(find_scp11b_params(&device, None).is_ok());
    }

    #[test]
    fn rejects_ca_with_scp03() {
        let credentials = [format!("{}:{}", "00".repeat(16), "01".repeat(16))];
        let error = parse_scp_params(ScpInputs {
            scp_cred: &credentials,
            scp_ca: Some(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/files/scp/cert.ca-kloc.ecdsa.pem"
            )),
            scp_sd: None,
            scp_oce: None,
            scp_password: None,
        })
        .err()
        .expect("SCP03 with --scp-ca must be rejected");
        assert!(error.to_string().contains("SCP03"));

        let params = ScpParams {
            scp03_keys: Some((vec![0; 16], vec![0; 16], None)),
            ca_cert: Some(unrelated_ca()),
            ..Default::default()
        };
        let device = DiscoveryDevice {
            info: DeviceInfo::parse(&[0], Version(5, 7, 0)).unwrap(),
            transport: Transport::Usb,
            certs: Vec::new(),
        };
        let error = resolve_scp(&device, &params, Capability::PIV).unwrap_err();
        assert!(error.to_string().contains("SCP03"));
    }
}
