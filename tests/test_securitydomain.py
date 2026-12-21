import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from yubikit.core import NotSupportedError
from yubikit.securitydomain import Curve


@pytest.mark.parametrize("curve", Curve, ids=lambda curve: curve.name)
@pytest.mark.parametrize("public", (False, True), ids=("private", "public"))
def test_curve_from_key(curve, public):
    private_key = ec.generate_private_key(curve._curve)
    key = private_key.public_key() if public else private_key
    if curve == Curve.BrainpoolP256R1:
        with pytest.raises(NotSupportedError, match="Unsupported EC curve"):
            Curve._from_key(key)
    else:
        assert Curve._from_key(key) == curve


def test_curve_from_key_rejects_other_curves():
    with pytest.raises(NotSupportedError, match="Unsupported EC curve"):
        Curve._from_key(ec.generate_private_key(ec.SECP224R1()))
