//! Curve-generic ECDH used by SCP11.

use elliptic_curve::{
    AffinePoint, CurveArithmetic, FieldBytesSize, Generate, PublicKey, SecretKey,
    array::typenum::Unsigned,
    sec1::{FromSec1Point, ModulusSize, ToSec1Point},
};
use zeroize::Zeroizing;

use super::bp512::BrainpoolP512r1;
use crate::securitydomain::Curve;

/// Curves usable for SCP11 key agreement, in detection order.
const SCP11_CURVES: [Curve; 5] = [
    Curve::Secp256r1,
    Curve::Secp384r1,
    Curve::Secp521r1,
    Curve::BrainpoolP384r1,
    Curve::BrainpoolP512r1,
];

macro_rules! dispatch {
    ($curve:expr, $func:ident($($arg:expr),*)) => {
        match $curve {
            Curve::Secp256r1 => $func::<p256::NistP256>($($arg),*),
            Curve::Secp384r1 => $func::<p384::NistP384>($($arg),*),
            Curve::Secp521r1 => $func::<p521::NistP521>($($arg),*),
            Curve::BrainpoolP384r1 => $func::<bp384::BrainpoolP384r1>($($arg),*),
            Curve::BrainpoolP512r1 => $func::<BrainpoolP512r1>($($arg),*),
            other => Err(format!("Unsupported curve for ECDH: {other:?}")),
        }
    };
}

/// Determine the curve of an uncompressed SEC1 public key.
///
/// Curves sharing a coordinate size (such as P-384 and brainpoolP384r1) are
/// distinguished by checking which curve equation the point satisfies.
pub(crate) fn curve_of_public_key(point: &[u8]) -> Option<Curve> {
    if point.first() != Some(&0x04) {
        return None;
    }
    SCP11_CURVES
        .into_iter()
        .find(|curve| dispatch!(curve, check_public_key(point)).is_ok())
}

/// Length in bytes of private scalars and shared secrets for `curve`.
pub(crate) fn scalar_len(curve: Curve) -> usize {
    curve.scalar_len()
}

/// Generate a key pair, returning the private scalar and uncompressed public key.
pub(crate) fn generate(curve: Curve) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), String> {
    dispatch!(curve, generate_impl())
}

/// Compute the ECDH shared secret (the x-coordinate) between `scalar` and `peer`.
pub(crate) fn diffie_hellman(
    curve: Curve,
    scalar: &[u8],
    peer: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    dispatch!(curve, diffie_hellman_impl(scalar, peer))
}

fn parse_public_key<C>(point: &[u8]) -> Result<PublicKey<C>, String>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    let expected = 1 + 2 * C::FieldBytesSize::USIZE;
    if point.len() != expected || point[0] != 0x04 {
        return Err("Public key must be an uncompressed point".into());
    }
    PublicKey::<C>::from_sec1_bytes(point).map_err(|_| "Public key not on curve".into())
}

fn check_public_key<C>(point: &[u8]) -> Result<(), String>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    parse_public_key::<C>(point).map(|_| ())
}

fn generate_impl<C>() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), String>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    let sk = SecretKey::<C>::try_generate().map_err(|e| format!("Key generation failed: {e}"))?;
    let pk = sk.public_key().to_sec1_point(false);
    Ok((
        Zeroizing::new(sk.to_bytes().to_vec()),
        pk.as_bytes().to_vec(),
    ))
}

fn diffie_hellman_impl<C>(scalar: &[u8], peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, String>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    if scalar.len() != C::FieldBytesSize::USIZE {
        return Err(format!(
            "Private key must be {} bytes",
            C::FieldBytesSize::USIZE
        ));
    }
    let sk = SecretKey::<C>::from_slice(scalar).map_err(|_| "Invalid private key".to_string())?;
    let pk = parse_public_key::<C>(peer)?;
    let shared = elliptic_curve::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    Ok(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ecdh_and_curve_detection_for_all_scp11_curves() {
        for curve in SCP11_CURVES {
            let (sk_a, pk_a) = generate(curve).unwrap();
            let (sk_b, pk_b) = generate(curve).unwrap();
            assert_eq!(curve_of_public_key(&pk_a), Some(curve), "{curve:?}");
            let shared_ab = diffie_hellman(curve, &sk_a, &pk_b).unwrap();
            let shared_ba = diffie_hellman(curve, &sk_b, &pk_a).unwrap();
            assert_eq!(shared_ab, shared_ba, "{curve:?}");
            assert_eq!(shared_ab.len(), sk_a.len(), "{curve:?}");
        }
    }

    #[test]
    fn test_ecdh_rejects_invalid_input() {
        let (sk, pk) = generate(Curve::Secp384r1).unwrap();
        let mut off_curve = pk.clone();
        *off_curve.last_mut().unwrap() ^= 1;
        assert_eq!(curve_of_public_key(&off_curve), None);
        assert!(diffie_hellman(Curve::Secp384r1, &sk, &off_curve).is_err());
        // A P-384 point is not a valid brainpoolP384r1 point
        assert!(diffie_hellman(Curve::BrainpoolP384r1, &sk, &pk).is_err());
        assert!(diffie_hellman(Curve::Secp384r1, &sk[1..], &pk).is_err());
        assert!(generate(Curve::BrainpoolP256r1).is_err());
    }
}
