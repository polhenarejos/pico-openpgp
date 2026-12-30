import pytest

from card_const import FACTORY_PASSPHRASE_PW3
from constants_for_test import PW3_TEST0


ATTR_ED25519 = bytes.fromhex("162b06010401da470f01")
ATTR_ED25519_MODERN = bytes.fromhex("162b6570")
ATTR_ED448 = bytes.fromhex("162b6571")
ATTR_CV25519 = bytes.fromhex("122b060104019755010501")
ATTR_CV25519_MODERN = bytes.fromhex("122b656e")
ATTR_X448 = bytes.fromhex("122b656f")

CRT_SIG = 0xB6
CRT_DEC = 0xB8
CRT_AUT = 0xA4


def _verify_pw3(card):
    last_error = None
    for passwd in (FACTORY_PASSPHRASE_PW3, PW3_TEST0):
        try:
            assert card.verify(3, passwd)
            return
        except ValueError as exc:
            if not (exc.args and isinstance(exc.args[0], str) and exc.args[0].startswith("63c")):
                raise
            last_error = exc
    raise last_error


def _import_ec_apdu(crt, scalar):
    scalar = bytes(scalar)
    template = bytes([0x7F, 0x48, 0x02, 0x92, len(scalar)])
    private_data = bytes([0x5F, 0x48, len(scalar)]) + scalar
    body = bytes([crt, 0x00]) + template + private_data
    return bytes([0x4D, len(body)]) + body


def _parse_ec_point(data):
    assert data[:2] == b"\x7f\x49"
    offset = 2
    outer_length = data[offset]
    offset += 1
    if outer_length == 0x81:
        outer_length = data[offset]
        offset += 1
    elif outer_length == 0x82:
        outer_length = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2
    end = offset + outer_length
    assert end == len(data) and data[offset] == 0x86
    offset += 1
    point_length = data[offset]
    offset += 1
    if point_length == 0x81:
        point_length = data[offset]
        offset += 1
    elif point_length == 0x82:
        point_length = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2
    assert offset + point_length == end
    return data[offset:end]


def _decipher_input(peer_point):
    peer_point = bytes([0x40]) + bytes(peer_point)
    field = bytes([0x86, len(peer_point)]) + peer_point
    template = bytes([0x7F, 0x49, len(field)]) + field
    return bytes([0xA6, len(template)]) + template


def test_librepgp_curve_oids_are_listed_in_algorithm_information(card):
    info = card.cmd_get_data(0x00, 0xFA)
    assert info

    for tag, attribute in (
        (0xC1, ATTR_ED25519),
        (0xC1, ATTR_ED25519_MODERN),
        (0xC1, ATTR_ED448),
        (0xC2, ATTR_CV25519),
        (0xC2, ATTR_CV25519_MODERN),
        (0xC2, ATTR_X448),
        (0xC3, ATTR_ED25519),
        (0xC3, ATTR_ED25519_MODERN),
        (0xC3, ATTR_ED448),
    ):
        assert bytes([tag, len(attribute)]) + attribute in info


@pytest.mark.parametrize(
    ("attribute", "curve"),
    ((ATTR_ED25519_MODERN, "ed25519"), (ATTR_ED448, "ed448")),
)
def test_librepgp_eddsa_keygen_import_sign_and_authenticate(card, attribute, curve):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, ed448

    key_types = {"ed25519": ed25519.Ed25519PrivateKey, "ed448": ed448.Ed448PrivateKey}
    public_key_types = {"ed25519": ed25519.Ed25519PublicKey, "ed448": ed448.Ed448PublicKey}
    key_type = key_types[curve]
    public_key_type = public_key_types[curve]
    _verify_pw3(card)

    old_attributes = {0xC1: card.cmd_get_data(0x00, 0xC1), 0xC3: card.cmd_get_data(0x00, 0xC3)}
    try:
        card.cmd_put_data(0x00, 0xC1, attribute)
        public = public_key_type.from_public_bytes(_parse_ec_point(card.cmd_genkey(1)))
        message = b"LibrePGP EdDSA card operation"
        public.verify(card.cmd_pso(0x9E, 0x9A, message), message)

        imported = key_type.generate()
        seed = imported.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        card.cmd_put_data_odd(0x3F, 0xFF, _import_ec_apdu(CRT_SIG, seed))
        imported.public_key().verify(card.cmd_pso(0x9E, 0x9A, message), message)
        if curve == "ed448":
            imported_public = card.cmd_get_public_key(1)
            for seed_length in (56, 58):
                with pytest.raises(ValueError):
                    card.cmd_put_data_odd(0x3F, 0xFF, _import_ec_apdu(CRT_SIG, bytes(range(seed_length))))
                assert card.cmd_get_public_key(1) == imported_public
                imported.public_key().verify(card.cmd_pso(0x9E, 0x9A, message), message)

        card.cmd_put_data(0x00, 0xC3, attribute)
        auth_public = public_key_type.from_public_bytes(_parse_ec_point(card.cmd_genkey(3)))
        challenge = b"LibrePGP internal authentication"
        auth_public.verify(card.cmd_internal_authenticate(challenge), challenge)
    finally:
        for tag, old_attribute in old_attributes.items():
            if old_attribute is not None:
                card.cmd_put_data(0x00, tag, old_attribute)


@pytest.mark.parametrize(
    ("attribute", "curve"),
    ((ATTR_CV25519_MODERN, "x25519"), (ATTR_X448, "x448")),
)
def test_librepgp_montgomery_keygen_import_and_decrypt(card, attribute, curve):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519, x448

    private_key_types = {"x25519": x25519.X25519PrivateKey, "x448": x448.X448PrivateKey}
    public_key_types = {"x25519": x25519.X25519PublicKey, "x448": x448.X448PublicKey}
    private_key_type = private_key_types[curve]
    public_key_type = public_key_types[curve]
    _verify_pw3(card)

    old_attribute = card.cmd_get_data(0x00, 0xC2)
    try:
        card.cmd_put_data(0x00, 0xC2, attribute)
        public = public_key_type.from_public_bytes(_parse_ec_point(card.cmd_genkey(2)))
        ephemeral = private_key_type.generate()
        peer_public = ephemeral.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        shared = card.cmd_pso(0x80, 0x86, _decipher_input(peer_public))
        assert shared == ephemeral.exchange(public)

        imported = private_key_type.generate()
        scalar = imported.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        card.cmd_put_data_odd(0x3F, 0xFF, _import_ec_apdu(CRT_DEC, scalar[::-1]))
        imported_public = _parse_ec_point(card.cmd_get_public_key(2))
        expected_public = imported.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        assert imported_public == expected_public

        ephemeral = private_key_type.generate()
        peer_public = ephemeral.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        shared = card.cmd_pso(0x80, 0x86, _decipher_input(peer_public))
        assert shared == ephemeral.exchange(imported.public_key())
    finally:
        if old_attribute is not None:
            card.cmd_put_data(0x00, 0xC2, old_attribute)
