import os

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from yubikit.core import TRANSPORT, NotSupportedError, Tlv
from yubikit.core.smartcard import AID, SW, ApduError, SmartCardProtocol
from yubikit.core.smartcard.scp import (
    KeyRef,
    Scp03KeyParams,
    Scp11KeyParams,
    ScpKid,
    StaticKeys,
)
from yubikit.securitydomain import Curve, SecurityDomainSession

from ..util import open_file
from . import condition


@pytest.fixture
@condition.min_version(5, 7, 2)
def session(ccid_connection):
    with SecurityDomainSession(ccid_connection) as sd:
        # Check for the default keyset and only reset if not present, to save time
        default_key = KeyRef(0x1, 0xFF)
        if default_key not in sd.get_key_information():
            sd.reset()
        yield sd


def test_card_recognition_data(session):
    data = session.get_card_recognition_data()
    tlvs = Tlv.parse_list(data)
    tags = [x.tag for x in tlvs]
    assert tags[:5] == [0x06, 0x60, 0x63, 0x64, 0x64]


def _verify_auth(sd):
    ref = KeyRef(0x13, 0x7F)
    sd.generate_ec_key(ref)
    sd.delete_key(ref.kid, ref.kvn)


class TestScp03:
    @pytest.fixture(autouse=True)
    def preconditions(self, info, transport):
        if info.is_fips and transport != TRANSPORT.USB:
            pytest.skip("SCP management on YK FIPS over NFC")

    def test_ok(self, session):
        session.authenticate(Scp03KeyParams())
        _verify_auth(session)

    def test_wrong_key(self, session):
        with pytest.raises(ValueError):
            session.authenticate(Scp03KeyParams(keys=StaticKeys(*((b"\1" * 16,) * 3))))

        with pytest.raises(ApduError):
            _verify_auth(session)

    def test_change_key(self, ccid_connection, session):
        with session:
            session.authenticate(Scp03KeyParams())
            ref = KeyRef(0x1, 0x2)
            keys = StaticKeys(os.urandom(16), os.urandom(16), os.urandom(16))
            session.put_key(ref, keys)

        # Test new key
        with SecurityDomainSession(ccid_connection) as new_session:
            new_session.authenticate(Scp03KeyParams(keys=keys))
            _verify_auth(new_session)

        # Verify default key is removed
        with (
            SecurityDomainSession(ccid_connection) as new_session,
            pytest.raises(ValueError),
        ):
            new_session.authenticate(Scp03KeyParams())


def _load_scp11_keys(session, kid, kvn):
    sd_ref = KeyRef(kid, kvn)
    oce_ref = KeyRef(0x10, kvn)

    pub_key = session.generate_ec_key(sd_ref)
    with open_file("scp/cert.ca-kloc.ecdsa.pem") as f:
        ca = x509.load_pem_x509_certificate(f.read())
    session.put_key(oce_ref, ca.public_key())
    session.store_ca_issuer(
        oce_ref,
        ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest,
    )

    with open_file("scp/cert.ka-kloc.ecdsa.pem") as f:
        ka = x509.load_pem_x509_certificate(f.read())

    with open_file("scp/cert.oce.ecka.pem") as f:
        ecka = x509.load_pem_x509_certificate(f.read())

    with open_file("scp/sk.oce.ecka.pem") as f:
        sk = serialization.load_pem_private_key(f.read(), None)

    return Scp11KeyParams(
        sd_ref,
        pub_key,
        oce_ref,
        sk,
        [ka, ecka],
    )


def _supports_extended_curves(info):
    return info.version >= (5, 8, 1)


class TestScp11:
    @pytest.fixture(autouse=True)
    def preconditions(self, info, transport):
        if info.is_fips and transport != TRANSPORT.USB:
            pytest.skip("SCP management on YK FIPS over NFC")

    @pytest.fixture
    def curve_session(self, session):
        # Provisioning removes factory SCP03 keys; the session fixture restores them.
        session.authenticate(Scp03KeyParams())
        return session

    @pytest.fixture
    def curve_key(self, curve_session, operation):
        kid = 0x10 if operation == "import_public" else 0x13
        keys = curve_session.get_key_information()
        ref = next(
            (
                KeyRef(kid, kvn)
                for kvn in range(0x70, 0x80)
                if KeyRef(kid, kvn) not in keys
            ),
            None,
        )
        if ref is None:
            pytest.skip("No unused temporary SCP key reference available")
        try:
            yield ref
        finally:
            if ref in curve_session.get_key_information():
                curve_session.delete_key(ref.kid, ref.kvn)

    @pytest.mark.parametrize("curve", Curve, ids=lambda curve: curve.name)
    @pytest.mark.parametrize(
        "operation", ("generate", "import_private", "import_public")
    )
    def test_curve_support(self, info, curve_session, curve_key, operation, curve):
        def provision():
            if operation == "generate":
                return curve_session.generate_ec_key(curve_key, curve)
            private_key = ec.generate_private_key(curve._curve)
            key = (
                private_key.public_key()
                if operation == "import_public"
                else private_key
            )
            curve_session.put_key(curve_key, key)

        if curve == Curve.BrainpoolP256R1:
            with pytest.raises(NotSupportedError):
                provision()
            assert curve_key not in curve_session.get_key_information()
        elif curve == Curve.SECP256R1 or _supports_extended_curves(info):
            public_key = provision()
            if operation == "generate":
                assert isinstance(public_key.curve, type(curve._curve))
            assert curve_key in curve_session.get_key_information()
        else:
            with pytest.raises(ApduError) as exc:
                provision()
            assert exc.value.sw == SW.INCORRECT_PARAMETERS
            assert curve_key not in curve_session.get_key_information()

    @pytest.mark.parametrize(
        "curve",
        [curve for curve in Curve if curve != Curve.SECP256R1],
        ids=lambda curve: curve.name,
    )
    def test_unsupported_curve_generation_rejected_by_device(
        self, info, session, ccid_connection, curve
    ):
        if curve != Curve.BrainpoolP256R1 and _supports_extended_curves(info):
            pytest.skip("Curve is supported by this YubiKey")
        keys = session.get_key_information()
        ref = next(
            (
                KeyRef(0x13, kvn)
                for kvn in range(0x70, 0x80)
                if KeyRef(0x13, kvn) not in keys
            ),
            None,
        )
        if ref is None:
            pytest.skip("No unused temporary SCP key reference available")
        session.close()
        with SmartCardProtocol(ccid_connection) as protocol:
            protocol.select(AID.SECURE_DOMAIN)
            protocol.init_scp(Scp03KeyParams())
            try:
                # Probe the device directly, bypassing host curve restrictions.
                with pytest.raises(ApduError) as exc:
                    protocol.send_apdu(
                        0x80,
                        0xF1,
                        0,
                        ref.kid,
                        bytes([ref.kvn]) + Tlv(0xF0, bytes([curve])),
                    )
                assert exc.value.sw == SW.INCORRECT_PARAMETERS
            finally:
                keys = Tlv.parse_list(protocol.send_apdu(0, 0xCA, 0, 0xE0))
                if any(key.tag == 0xC0 and key.value[:2] == ref for key in keys):
                    protocol.send_apdu(
                        0x80,
                        0xE4,
                        0,
                        0,
                        Tlv(0xD0, bytes([ref.kid])) + Tlv(0xD2, bytes([ref.kvn])),
                    )

    @condition.min_version(5, 8, 1)
    @pytest.mark.parametrize(
        "curve",
        [
            Curve.SECP384R1,
            Curve.SECP521R1,
            Curve.BrainpoolP384R1,
            Curve.BrainpoolP512R1,
        ],
        ids=lambda curve: curve.name,
    )
    @pytest.mark.parametrize("operation", ("generate", "import_private"))
    def test_scp11b_extended_curves(self, ccid_connection, session, curve, operation):
        with session:
            session.authenticate(Scp03KeyParams())
            ref = KeyRef(0x13, 0x2)
            if operation == "generate":
                pk = session.generate_ec_key(ref, curve)
            else:
                sk = ec.generate_private_key(curve._curve)
                session.put_key(ref, sk)
                pk = sk.public_key()

        with SecurityDomainSession(ccid_connection) as new_session:
            new_session.authenticate(Scp11KeyParams(ref, pk))
            new_session.reset()

    def test_scp11b_ok(self, session):
        ref = KeyRef(0x13, 0x1)
        chain = session.get_certificate_bundle(ref)
        session.authenticate(Scp11KeyParams(ref, chain[-1].public_key()))
        with pytest.raises(ApduError):
            _verify_auth(session)

    def test_scp11b_wrong_pubkey(self, session):
        ref = KeyRef(0x13, 0x1)
        chain = session.get_certificate_bundle(ref)
        with pytest.raises(InvalidSignature):
            # Using the public key from the intermediate cert instead of the leaf
            session.authenticate(Scp11KeyParams(ref, chain[0].public_key()))

    def test_scp11b_import(self, ccid_connection, session):
        with session:
            session.authenticate(Scp03KeyParams())

            ref = KeyRef(0x13, 0x2)
            sk = ec.generate_private_key(ec.SECP256R1())
            session.put_key(ref, sk)

            params = Scp11KeyParams(ref, sk.public_key())

        # Authenticate
        with SecurityDomainSession(ccid_connection) as new_session:
            new_session.authenticate(params)

    def test_scp11a_ok(self, ccid_connection, session):
        with session:
            session.authenticate(Scp03KeyParams())
            kvn = 0x3
            params = _load_scp11_keys(session, ScpKid.SCP11a, kvn)

        # Authenticate
        with SecurityDomainSession(ccid_connection) as new_session:
            new_session.authenticate(params)

            # Verify by deleting keys
            new_session.delete_key(kvn=kvn)

    def test_scp11a_allowlist(self, ccid_connection, session):
        with session:
            session.authenticate(Scp03KeyParams())
            kvn = 0x3
            params = _load_scp11_keys(session, ScpKid.SCP11a, kvn)
            serials = [c.serial_number for c in params.certificates]
            session.store_allowlist(params.oce_ref, serials)

        # Authenticate
        with SecurityDomainSession(ccid_connection) as new_session:
            new_session.authenticate(params)

            # Verify by deleting keys
            new_session.delete_key(kvn=kvn)

    def test_scp11a_allowlist_blocked(self, ccid_connection, session):
        with session:
            session.authenticate(Scp03KeyParams())

            # Replace default SCP03 keys
            ref = KeyRef(0x1, 0x2)
            keys = StaticKeys(os.urandom(16), os.urandom(16), os.urandom(16))
            session.put_key(ref, keys)
            session.delete_key(kid=ScpKid.SCP11b)

            kvn = 0x3
            params = _load_scp11_keys(session, ScpKid.SCP11a, kvn)
            serials = [1, 2, 3, 4, 5]
            session.store_allowlist(params.oce_ref, serials)

        # Fail authentication
        with SecurityDomainSession(ccid_connection) as new_session:
            with pytest.raises(ApduError):
                new_session.authenticate(params)

            # Remove allowlist
            new_session.authenticate(Scp03KeyParams(keys=keys))
            new_session.store_allowlist(params.oce_ref, [])

        # Authenticate
        with SecurityDomainSession(ccid_connection) as new_session:
            new_session.authenticate(params)

    def test_scp11c_ok(self, ccid_connection, session):
        with session:
            session.authenticate(Scp03KeyParams())
            kvn = 0x3
            params = _load_scp11_keys(session, ScpKid.SCP11c, kvn)

        # Authenticate
        with SecurityDomainSession(ccid_connection) as new_session:
            new_session.authenticate(params)

            # Verify not authenticated
            with pytest.raises(ApduError):
                new_session.delete_key(kvn=kvn)
