#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

gpg_pqc_apdu() {
    local description="$1"
    local apdu="$2"
    local output
    local response_hex

    apdu="${apdu//[[:space:]]/}"
    if ! output="$(gpg-connect-agent --hex "SCD APDU --more --exlen=4096 $apdu" /bye 2>&1)"; then
        fail "GnuPG could not relay $description through scdaemon"
    fi
    response_hex="$(gpg_pqc_decode "$output")"
    [[ "$response_hex" == *9000 ]] || fail "GnuPG APDU $description did not return 9000 (scdaemon output: $output)"
    printf '%s' "${response_hex%9000}"
}

gpg_pqc_expect_sw() {
    local description="$1"
    local expected_sw="$2"
    local apdu="$3"
    local output
    local response_hex

    apdu="${apdu//[[:space:]]/}"
    output="$(gpg-connect-agent --hex "SCD APDU --more --exlen=4096 $apdu" /bye 2>&1)" || true
    response_hex="$(gpg_pqc_decode "$output")"
    [[ "${response_hex: -4}" == "$expected_sw" ]] || fail "GnuPG APDU $description did not return $expected_sw (scdaemon output: $output)"
}

pin_hex() {
    printf '%s' "$1" | od -An -v -tx1 | tr -d '[:space:]'
}

gpg_pqc_decode() {
    python3 - "$1" <<'PY'
import re
import sys

records = []
record = bytearray()
for line in sys.argv[1].splitlines():
    match = re.match(r"^D\[([0-9A-Fa-f]{4})\] ", line)
    if not match:
        continue
    if int(match.group(1), 16) == 0 and record:
        records.append(record)
        record = bytearray()
    hex_column = line[9:57]
    record.extend(bytes.fromhex("".join(re.findall(r"[0-9A-Fa-f]{2}", hex_column))))

if record:
    records.append(record)

encoded = b"".join(records)
decoded = bytearray()
offset = 0
while offset < len(encoded):
    if encoded[offset] == ord("%"):
        if offset + 2 >= len(encoded):
            raise SystemExit("truncated Assuan percent escape")
        decoded.append(int(encoded[offset + 1:offset + 3], 16))
        offset += 3
    else:
        decoded.append(encoded[offset])
        offset += 1

sys.stdout.write(decoded.hex())
PY
}

printf 'Checking GnuPG card discovery and PQC algorithm information...\n'
status="$(gpg_test --card-status)" || fail 'gpg --card-status failed with the PQC emulator'
[[ "$status" == *'Application ID'* ]] || fail 'GnuPG did not report the OpenPGP application ID'
algorithm_info="$(gpg_pqc_apdu 'GET DATA algorithm information' '00 CA 00 FA 00')"
for algorithm in c1011e c20123 c3011e; do
    [[ "$algorithm_info" == *"$algorithm"* ]] || fail "GnuPG APDU relay did not return PQC algorithm entry $algorithm"
done

admin_pin_hex="$(pin_hex "$PICO_OPENPGP_GPG_TEST_ADMIN_PIN")"
user_pin_hex="$(pin_hex "$PICO_OPENPGP_GPG_TEST_USER_PIN")"
[[ "${#admin_pin_hex}" == 16 ]] || fail 'the GPG test admin PIN must contain 8 bytes'
[[ "${#user_pin_hex}" == 12 ]] || fail 'the GPG test user PIN must contain 6 bytes'

printf 'Selecting ML-DSA-65+Ed25519 and ML-KEM-768+X25519...\n'
gpg_pqc_apdu 'admin PIN verification' "00 20 00 83 08 $admin_pin_hex" >/dev/null
gpg_pqc_expect_sw 'unsupported signature algorithm' '6700' '00 DA 00 C1 01 00'
gpg_pqc_expect_sw 'algorithm in the wrong key slot' '6700' '00 DA 00 C1 01 23'
gpg_pqc_apdu 'signature algorithm selection' '00 DA 00 C1 01 1E' >/dev/null
gpg_pqc_apdu 'decryption algorithm selection' '00 DA 00 C2 01 23' >/dev/null
gpg_pqc_apdu 'authentication algorithm selection' '00 DA 00 C3 01 1E' >/dev/null

printf 'Generating and reading back hybrid keys through GnuPG APDU passthrough...\n'
sign_public="$(gpg_pqc_apdu 'signature key generation' '00 47 80 00 00 00 02 B6 00 02 00')"
auth_public="$(gpg_pqc_apdu 'authentication key generation' '00 47 80 00 00 00 02 A4 00 02 00')"
kem_public="$(gpg_pqc_apdu 'decryption key generation' '00 47 80 00 00 00 02 B8 00 02 00')"
[[ "${#sign_public}" == 3990 && "$sign_public" == 7f498207c68620* && "${sign_public:78:8}" == 878207a0 ]] || fail "GnuPG received an unexpected ML-DSA-65+Ed25519 public key (hex length ${#sign_public}, prefix ${sign_public:0:24}, field tag ${sign_public:78:8})"
[[ "${#auth_public}" == 3990 && "$auth_public" == 7f498207c68620* && "${auth_public:78:8}" == 878207a0 ]] || fail 'GnuPG did not receive the expected authentication public key'
[[ "${#kem_public}" == 2454 && "$kem_public" == 7f498204c68620* && "${kem_public:78:8}" == 878204a0 ]] || fail 'GnuPG did not receive the expected ML-KEM-768+X25519 public key'

sign_readback="$(gpg_pqc_apdu 'signature public-key readback' '00 47 81 00 00 00 02 B6 00 02 00')"
auth_readback="$(gpg_pqc_apdu 'authentication public-key readback' '00 47 81 00 00 00 02 A4 00 02 00')"
kem_readback="$(gpg_pqc_apdu 'decryption public-key readback' '00 47 81 00 00 00 02 B8 00 02 00')"
[[ "$sign_readback" == "$sign_public" ]] || fail 'signature public-key readback differed from key generation output'
[[ "$auth_readback" == "$auth_public" ]] || fail 'authentication public-key readback differed from key generation output'
[[ "$kem_readback" == "$kem_public" ]] || fail 'decryption public-key readback differed from key generation output'

printf 'Signing and authenticating through GnuPG APDU passthrough...\n'
digest='000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
gpg_pqc_apdu 'signature user PIN verification' "00 20 00 81 06 $user_pin_hex" >/dev/null
gpg_pqc_expect_sw 'short ML-DSA digest' '6700' '00 2A 9E 9A 01 00 00'
signature_1="$(gpg_pqc_apdu 'ML-DSA signature' "00 2A 9E 9A 00 00 20 $digest 01 00")"
signature_2="$(gpg_pqc_apdu 'second ML-DSA signature' "00 2A 9E 9A 00 00 20 $digest 01 00")"
[[ "${#signature_1}" == 6746 && "${#signature_2}" == 6746 ]] || fail 'GnuPG did not receive the full 3373-byte hybrid signature'
[[ "${signature_1:0:128}" == "${signature_2:0:128}" ]] || fail 'the Ed25519 signature component changed for identical input'
[[ "${signature_1:128}" != "${signature_2:128}" ]] || fail 'the ML-DSA signature component was not randomized'

gpg_pqc_apdu 'authentication user PIN verification' "00 20 00 82 06 $user_pin_hex" >/dev/null
auth_signature="$(gpg_pqc_apdu 'internal authentication signature' "00 88 00 00 00 00 20 $digest 01 00")"
[[ "${#auth_signature}" == 6746 ]] || fail 'GnuPG did not receive the full internal-authentication signature'

printf 'Decapsulating an ML-KEM ciphertext through chained GnuPG APDUs...\n'
kem_material="$(python3 - "$kem_public" <<'PY'
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey


def encode_length(length):
    if length < 0x80:
        return bytes([length])
    if length <= 0xFF:
        return b"\x81" + bytes([length])
    return b"\x82" + length.to_bytes(2, "big")


kem_public = bytes.fromhex(sys.argv[1])
if kem_public[:7] != bytes.fromhex("7f498204c68620"):
    raise SystemExit("unexpected ML-KEM public-key template")
card_x25519_public = kem_public[7:39]
ephemeral_private = X25519PrivateKey.generate()
ephemeral_public = ephemeral_private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
expected_shared = ephemeral_private.exchange(X25519PublicKey.from_public_bytes(card_x25519_public))
ciphertext = os.urandom(1088)
fields = b"\x86\x20" + ephemeral_public + b"\x87\x82\x04\x40" + ciphertext
template = b"\x7f\x49" + encode_length(len(fields)) + fields
apdu_data = b"\xa6" + encode_length(len(template)) + template
print(expected_shared.hex(), apdu_data.hex())
PY
)" || fail 'could not prepare an X25519/ML-KEM decapsulation input'
read -r expected_x25519_shared kem_input_hex <<< "$kem_material"
[[ "${#kem_input_hex}" == 2270 ]] || fail 'the generated ML-KEM decapsulation input had an unexpected length'
gpg_pqc_expect_sw 'malformed ML-KEM decapsulation input' '6700' '00 2A 80 86 01 00 00'

offset=0
chunk_hex_length=256
while (( ${#kem_input_hex} - offset > chunk_hex_length )); do
    chunk="${kem_input_hex:offset:chunk_hex_length}"
    chunk_lc="$(printf '%02x' "$(( ${#chunk} / 2 ))")"
    gpg_pqc_apdu 'chained ML-KEM decapsulation input' "10 2A 80 86 $chunk_lc $chunk" >/dev/null
    offset=$((offset + chunk_hex_length))
done
final_chunk="${kem_input_hex:offset}"
final_chunk_lc="$(printf '%02x' "$(( ${#final_chunk} / 2 ))")"
kem_shared="$(gpg_pqc_apdu 'ML-KEM/X25519 decapsulation' "00 2A 80 86 $final_chunk_lc $final_chunk 00")"
[[ "${#kem_shared}" == 142 && "$kem_shared" == 7f49448620* && "${kem_shared:74:4}" == 8720 ]] || fail 'GnuPG did not receive both 32-byte decapsulation secrets'
[[ "${kem_shared:10:64}" == "$expected_x25519_shared" ]] || fail 'GnuPG APDU relay returned the wrong X25519 shared secret'

printf 'PASS: GnuPG 2.5.x relayed PQC algorithm discovery, key generation, public-key readback, signing, internal authentication, and chained ML-KEM/X25519 decapsulation over the isolated PC/SC emulator.\n'
