import hashlib
import os

import pytest

from card_const import FACTORY_PASSPHRASE_PW3

ALGORITHM_INFO_TAG = 0xFA
ALGORITHM_ATTRIBUTES = {
    0xC1: b"\x1e",
    0xC2: b"\x23",
    0xC3: b"\x1e",
}
PUBLIC_KEY_SIZES = {
    1: (32, 1952),
    2: (32, 1184),
    3: (32, 1952),
}
MLKEM768_CIPHERTEXT_SIZE = 1088


def _encode_length(length):
    if length < 0 or length > 0xFFFF:
        raise ValueError("BER length is outside the supported range")
    if length < 0x80:
        return bytes([length])
    if length <= 0xFF:
        return bytes([0x81, length])
    return bytes([0x82, length >> 8, length & 0xFF])


def _read_length(data, offset):
    if offset < 0 or offset >= len(data):
        raise ValueError("missing BER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    count = first & 0x7F
    if count == 0 or count > 2 or offset + count > len(data):
        raise ValueError("invalid BER length")
    length = int.from_bytes(data[offset:offset + count], "big")
    if length < 0x80 or (count == 2 and length <= 0xFF):
        raise ValueError("non-minimal BER length")
    return length, offset + count


def _tlv(tag, value):
    return tag + _encode_length(len(value)) + value


def _parse_public_pair(data):
    if not data.startswith(b"\x7f\x49"):
        raise ValueError("unexpected public-key template")
    outer_length, offset = _read_length(data, 2)
    outer_end = offset + outer_length
    if outer_end != len(data):
        raise ValueError("invalid public-key template length")

    fields = {}
    while offset < outer_end:
        tag = data[offset]
        offset += 1
        field_length, offset = _read_length(data, offset)
        field_end = offset + field_length
        if field_end > outer_end or tag in fields:
            raise ValueError("invalid public-key field")
        fields[tag] = data[offset:field_end]
        offset = field_end
    if set(fields) != {0x86, 0x87}:
        raise ValueError("missing composite public-key field")
    return fields


def _decapsulation_input(ephemeral_public, ciphertext):
    fields = _tlv(b"\x86", ephemeral_public) + _tlv(b"\x87", ciphertext)
    template = b"\x7f\x49" + _encode_length(len(fields)) + fields
    return _tlv(b"\xa6", template)


def _private_key_import_apdu(crt, descriptors, private_data, trailing=b""):
    body = bytes([crt, 0x00]) + _tlv(b"\x7f\x48", descriptors) + _tlv(b"\x5f\x48", private_data)
    return _tlv(b"\x4d", body) + trailing


def _pqc_private_key_import_apdu(crt, fields, trailing=b""):
    descriptors = b"".join(bytes([tag]) + _encode_length(len(value)) for tag, value in fields)
    private_data = b"".join(value for _, value in fields)
    return _private_key_import_apdu(crt, descriptors, private_data, trailing)


@pytest.fixture(scope="module")
def pqc_card(card):
    algorithm_info = card.cmd_get_data(0x00, ALGORITHM_INFO_TAG)
    if not algorithm_info or b"\xc1\x01\x1e" not in algorithm_info or b"\xc2\x01\x23" not in algorithm_info or b"\xc3\x01\x1e" not in algorithm_info:
        pytest.skip("emulator firmware was not built with the required PQC algorithms")

    original_attributes = {tag: card.cmd_get_data(0x00, tag) for tag in ALGORITHM_ATTRIBUTES}
    if any(attribute is None for attribute in original_attributes.values()):
        pytest.skip("card does not expose restorable algorithm attributes")

    try:
        card.verify(3, FACTORY_PASSPHRASE_PW3)
    except ValueError:
        pytest.skip("factory PW3 did not verify")

    try:
        for tag, attribute in ALGORITHM_ATTRIBUTES.items():
            if original_attributes[tag] != attribute:
                assert card.cmd_put_data(0x00, tag, attribute)

        public_keys = {keyno: card.cmd_genkey(keyno) for keyno in (1, 2, 3)}

        yield {"card": card, "public_keys": public_keys}
    finally:
        for tag, attribute in original_attributes.items():
            if attribute != ALGORITHM_ATTRIBUTES[tag]:
                card.cmd_put_data(0x00, tag, attribute)


def test_pqc_keygen(pqc_card):
    for keyno in PUBLIC_KEY_SIZES:
        assert pqc_card["public_keys"][keyno]
    assert pqc_card["card"].cmd_get_data(0x00, 0xDE) == b"\x01\x01\x02\x01\x03\x01"


def test_pqc_public_key_readback(pqc_card):
    card = pqc_card["card"]
    for keyno, expected_sizes in PUBLIC_KEY_SIZES.items():
        public_key = pqc_card["public_keys"][keyno]
        assert card.cmd_get_public_key(keyno) == public_key
        fields = _parse_public_pair(public_key)
        assert (len(fields[0x86]), len(fields[0x87])) == expected_sizes


@pytest.mark.parametrize(
    ("tag", "attribute"),
    [
        (0xC1, b"\x1e\x00"),
        (0xC1, b"\x23"),
        (0xC2, b"\x1e"),
        (0xC3, b"\x23"),
    ],
)
def test_pqc_rejects_invalid_algorithm_attributes(pqc_card, tag, attribute):
    card = pqc_card["card"]

    with pytest.raises(ValueError):
        card.cmd_put_data(0x00, tag, attribute)

    assert card.cmd_get_data(0x00, tag) == ALGORITHM_ATTRIBUTES[tag]


def test_pqc_pso_signature_layout_and_eddsa_component(pqc_card):
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    card = pqc_card["card"]
    public = _parse_public_pair(pqc_card["public_keys"][1])
    digest = bytes(range(32))
    first = card.cmd_pso(0x9E, 0x9A, digest)
    second = card.cmd_pso(0x9E, 0x9A, digest)

    assert len(first) == 64 + 3309
    assert len(second) == 64 + 3309
    assert first[:64] == second[:64]
    assert first[64:] != second[64:]
    Ed25519PublicKey.from_public_bytes(public[0x86]).verify(first[:64], digest)
    Ed25519PublicKey.from_public_bytes(public[0x86]).verify(second[:64], digest)


def test_pqc_internal_auth_signature(pqc_card):
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    card = pqc_card["card"]
    public = _parse_public_pair(pqc_card["public_keys"][3])
    digest = hashlib.sha256(b"OpenPGP PQC internal authentication").digest()
    signature = card.cmd_internal_authenticate(digest)

    assert len(signature) == 64 + 3309
    Ed25519PublicKey.from_public_bytes(public[0x86]).verify(signature[:64], digest)


@pytest.mark.parametrize("digest_length", [0, 1, 31])
def test_pqc_mldsa_rejects_short_digest(pqc_card, digest_length):
    with pytest.raises(ValueError):
        pqc_card["card"].cmd_pso(0x9E, 0x9A, bytes(digest_length))


@pytest.mark.parametrize("digest_length", [0, 1, 31])
def test_pqc_mldsa_rejects_short_digest_on_internal_auth(pqc_card, digest_length):
    with pytest.raises(ValueError):
        pqc_card["card"].cmd_internal_authenticate(bytes(digest_length))


def test_pqc_kem_decapsulation_returns_both_shared_secrets(pqc_card):
    x25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.x25519")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")

    card = pqc_card["card"]
    public = _parse_public_pair(pqc_card["public_keys"][2])
    ephemeral_private = x25519.X25519PrivateKey.generate()
    ephemeral_public = ephemeral_private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    ciphertext = os.urandom(MLKEM768_CIPHERTEXT_SIZE)
    response = card.cmd_pso(0x80, 0x86, _decapsulation_input(ephemeral_public, ciphertext))
    shared = _parse_public_pair(response)

    assert shared[0x86] == ephemeral_private.exchange(x25519.X25519PublicKey.from_public_bytes(public[0x86]))
    assert len(shared[0x87]) == 32


def test_pqc_kem_rejects_low_order_x25519_peer(pqc_card):
    malformed_input = _decapsulation_input(bytes(32), os.urandom(MLKEM768_CIPHERTEXT_SIZE))

    with pytest.raises(ValueError):
        pqc_card["card"].cmd_pso(0x80, 0x86, malformed_input)


@pytest.mark.parametrize(
    "malformation",
    [
        "wrong outer tag",
        "wrong template tag",
        "truncated outer length",
        "trailing outer data",
        "wrong public-key tag",
        "short public key",
        "long public key",
        "wrong ciphertext tag",
        "short ciphertext",
        "long ciphertext",
        "reordered fields",
        "duplicate public key",
        "trailing template field",
        "template length mismatch",
    ],
)
def test_pqc_kem_rejects_malformed_decapsulation_inputs(pqc_card, malformation):
    card = pqc_card["card"]
    ephemeral_public = os.urandom(32)
    ciphertext = os.urandom(MLKEM768_CIPHERTEXT_SIZE)
    public_field = _tlv(b"\x86", ephemeral_public)
    kem_field = _tlv(b"\x87", ciphertext)
    fields = public_field + kem_field
    template = _tlv(b"\x7f\x49", fields)
    valid_input = _tlv(b"\xa6", template)

    def wrap_fields(value):
        return _tlv(b"\xa6", _tlv(b"\x7f\x49", value))

    malformed_inputs = {
        "wrong outer tag": _tlv(b"\xa5", template),
        "wrong template tag": _tlv(b"\xa6", _tlv(b"\x7f\x48", fields)),
        "truncated outer length": valid_input[:-1],
        "trailing outer data": valid_input + b"\x00",
        "wrong public-key tag": wrap_fields(_tlv(b"\x85", ephemeral_public) + kem_field),
        "short public key": _decapsulation_input(ephemeral_public[:-1], ciphertext),
        "long public key": _decapsulation_input(ephemeral_public + b"\x00", ciphertext),
        "wrong ciphertext tag": wrap_fields(public_field + _tlv(b"\x86", ciphertext)),
        "short ciphertext": _decapsulation_input(ephemeral_public, ciphertext[:-1]),
        "long ciphertext": _decapsulation_input(ephemeral_public, ciphertext + b"\x00"),
        "reordered fields": wrap_fields(kem_field + public_field),
        "duplicate public key": wrap_fields(public_field + public_field + kem_field),
        "trailing template field": wrap_fields(fields + b"\x88\x00"),
        "template length mismatch": _tlv(b"\xa6", b"\x7f\x49\x00" + public_field + kem_field),
    }

    with pytest.raises(ValueError):
        card.cmd_pso(0x80, 0x86, malformed_inputs[malformation])


@pytest.mark.parametrize(
    ("length", "encoded"),
    [
        (0, b"\x00"),
        (1, b"\x01"),
        (0x7F, b"\x7f"),
        (0x80, b"\x81\x80"),
        (0xFF, b"\x81\xff"),
        (0x100, b"\x82\x01\x00"),
        (1088, b"\x82\x04\x40"),
        (1952, b"\x82\x07\xa0"),
    ],
)
def test_pqc_ber_length_encoding_boundaries(length, encoded):
    assert _encode_length(length) == encoded
    assert _read_length(encoded, 0) == (length, len(encoded))


@pytest.mark.parametrize("length", [-1, 0x10000])
def test_pqc_ber_length_encoder_rejects_unsupported_lengths(length):
    with pytest.raises(ValueError):
        _encode_length(length)


@pytest.mark.parametrize(
    ("data", "offset"),
    [
        (b"", 0),
        (b"\x01", -1),
        (b"\x80", 0),
        (b"\x81", 0),
        (b"\x82\x01", 0),
        (b"\x83\x00\x00\x80", 0),
        (b"\x81\x7f", 0),
        (b"\x82\x00\x80", 0),
        (b"\x82\x00\xff", 0),
    ],
)
def test_pqc_ber_length_reader_rejects_invalid_encodings(data, offset):
    with pytest.raises(ValueError):
        _read_length(data, offset)


def test_pqc_public_key_pair_parser_accepts_short_and_long_lengths():
    classical_key = bytes(range(32))
    pqc_key = bytes((index % 256 for index in range(1952)))
    data = b"\x7f\x49" + _encode_length(len(_tlv(b"\x86", classical_key) + _tlv(b"\x87", pqc_key)))
    data += _tlv(b"\x86", classical_key) + _tlv(b"\x87", pqc_key)

    assert _parse_public_pair(data) == {0x86: classical_key, 0x87: pqc_key}


@pytest.mark.parametrize(
    "data",
    [
        b"\x7f\x48\x00",
        b"\x7f\x49",
        b"\x7f\x49\x00\x00",
        b"\x7f\x49\x81\x02\x86\x00",
        b"\x7f\x49\x05\x86\x05abc",
        b"\x7f\x49\x01\x86",
        b"\x7f\x49\x02\x86\x80",
        b"\x7f\x49\x02\x86\x81\x00",
        b"\x7f\x49\x02\x86\x00",
        b"\x7f\x49\x02\x87\x00",
        b"\x7f\x49\x06\x86\x00\x86\x00\x87\x00",
        b"\x7f\x49\x06\x86\x00\x87\x00\x87\x00",
        b"\x7f\x49\x06\x86\x00\x87\x00\x88\x00",
    ],
)
def test_pqc_public_key_pair_parser_rejects_malformed_templates(data):
    with pytest.raises(ValueError):
        _parse_public_pair(data)


def test_pqc_decapsulation_input_encodes_expected_nested_fields():
    ephemeral_public = bytes(range(32))
    ciphertext = bytes((index % 256 for index in range(MLKEM768_CIPHERTEXT_SIZE)))
    data = _decapsulation_input(ephemeral_public, ciphertext)
    outer_length, offset = _read_length(data, 1)

    assert data[0] == 0xA6
    assert outer_length == len(data) - offset
    assert _parse_public_pair(data[offset:]) == {0x86: ephemeral_public, 0x87: ciphertext}


@pytest.mark.parametrize(
    "malformation",
    [
        "missing PQ seed",
        "short classical key",
        "short ML-DSA seed",
        "unknown descriptor",
        "duplicate classical descriptor",
        "reordered descriptors",
        "cross-slot algorithm",
        "truncated private data",
        "trailing APDU data",
    ],
)
def test_pqc_private_key_import_rejects_malformed_data_without_replacing_key(pqc_card, malformation):
    card = pqc_card["card"]
    original_public = card.cmd_get_public_key(1)
    classical_private = bytes(range(32))
    pqc_seed = bytes(range(32, 64))

    if malformation == "missing PQ seed":
        data = _pqc_private_key_import_apdu(0xB6, [(0x92, classical_private)])
    elif malformation == "short classical key":
        data = _pqc_private_key_import_apdu(0xB6, [(0x92, classical_private[:-1]), (0x9A, pqc_seed)])
    elif malformation == "short ML-DSA seed":
        data = _pqc_private_key_import_apdu(0xB6, [(0x92, classical_private), (0x9A, pqc_seed[:-1])])
    elif malformation == "unknown descriptor":
        data = _pqc_private_key_import_apdu(0xB6, [(0x92, classical_private), (0x98, pqc_seed)])
    elif malformation == "duplicate classical descriptor":
        data = _pqc_private_key_import_apdu(0xB6, [(0x92, classical_private), (0x92, classical_private), (0x9A, pqc_seed)])
    elif malformation == "reordered descriptors":
        data = _pqc_private_key_import_apdu(0xB6, [(0x9A, pqc_seed), (0x92, classical_private)])
    elif malformation == "cross-slot algorithm":
        data = _pqc_private_key_import_apdu(0xB8, [(0x92, classical_private), (0x9A, pqc_seed)])
    elif malformation == "truncated private data":
        descriptors = b"\x92\x20\x9a\x20"
        data = _private_key_import_apdu(0xB6, descriptors, classical_private + pqc_seed[:-1])
    else:
        data = _pqc_private_key_import_apdu(0xB6, [(0x92, classical_private), (0x9A, pqc_seed)], b"\x00")

    with pytest.raises(ValueError):
        card.cmd_put_data_odd(0x3F, 0xFF, data)

    assert card.cmd_get_public_key(1) == original_public


@pytest.mark.parametrize(("keyno", "crt"), [(1, 0xB6), (3, 0xA4)])
def test_pqc_mldsa_ed25519_private_key_import(pqc_card, keyno, crt):
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    card = pqc_card["card"]
    classical_private = bytes(range(32))
    mldsa_seed = bytes(range(32, 64))
    import_data = _pqc_private_key_import_apdu(crt, [(0x92, classical_private), (0x9A, mldsa_seed)])

    assert card.cmd_put_data_odd(0x3F, 0xFF, import_data)
    imported_public = card.cmd_get_public_key(keyno)
    public = _parse_public_pair(imported_public)
    expected_ed25519_public = Ed25519PrivateKey.from_private_bytes(classical_private).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    assert public[0x86] == expected_ed25519_public

    digest = hashlib.sha256(b"Pico OpenPGP imported ML-DSA key").digest()
    signature = card.cmd_pso(0x9E, 0x9A, digest) if keyno == 1 else card.cmd_internal_authenticate(digest)
    assert len(signature) == 64 + 3309
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(public[0x86]).verify(signature[:64], digest)

    assert card.cmd_put_data_odd(0x3F, 0xFF, import_data)
    assert card.cmd_get_public_key(keyno) == imported_public


def test_pqc_mlkem_x25519_private_key_import(pqc_card):
    x25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.x25519")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")

    card = pqc_card["card"]
    classical_private = bytes(range(32))
    mlkem_seed = bytes(range(32, 96))
    import_data = _pqc_private_key_import_apdu(0xB8, [(0x92, classical_private), (0x9A, mlkem_seed)])

    assert card.cmd_put_data_odd(0x3F, 0xFF, import_data)
    imported_public = card.cmd_get_public_key(2)
    public = _parse_public_pair(imported_public)
    expected_x25519_public = x25519.X25519PrivateKey.from_private_bytes(classical_private).public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    assert public[0x86] == expected_x25519_public

    ephemeral_private = x25519.X25519PrivateKey.generate()
    ephemeral_public = ephemeral_private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ciphertext = os.urandom(MLKEM768_CIPHERTEXT_SIZE)
    response = card.cmd_pso(0x80, 0x86, _decapsulation_input(ephemeral_public, ciphertext))
    shared = _parse_public_pair(response)
    assert shared[0x86] == ephemeral_private.exchange(x25519.X25519PublicKey.from_public_bytes(public[0x86]))
    assert len(shared[0x87]) == 32

    assert card.cmd_put_data_odd(0x3F, 0xFF, import_data)
    assert card.cmd_get_public_key(2) == imported_public
