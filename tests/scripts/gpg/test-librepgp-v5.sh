#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

test_name='Pico LibrePGP v5 card test'
test_email='pico-librepgp-v5@example.invalid'
peer_home="$PICO_OPENPGP_GPG_TEST_ROOT/peer-gnupg"
message="$PICO_OPENPGP_GPG_TEST_ROOT/message.txt"
signature="$PICO_OPENPGP_GPG_TEST_ROOT/message.sig"
public_key="$PICO_OPENPGP_GPG_TEST_ROOT/public-key.gpg"
encrypted="$PICO_OPENPGP_GPG_TEST_ROOT/message.gpg"
decrypted="$PICO_OPENPGP_GPG_TEST_ROOT/decrypted.txt"

wait_for_card_status() {
    local status=''
    local attempt

    for attempt in 1 2 3 4 5; do
        if status="$(gpg_test --card-status 2>&1)" && [[ "$status" == *'Application ID'* ]]; then
            return 0
        fi
        if ((attempt < 5)); then
            sleep 1
        fi
    done

    printf '%s\n' "$status" >&2
    return 1
}

mkdir -m 700 "$peer_home"
printf 'GnuPG LibrePGP v5 card round-trip.\n' > "$message"
admin_pin_hex="$(printf '%s' "$PICO_OPENPGP_GPG_TEST_ADMIN_PIN" | od -An -v -tx1 | tr -d '[:space:]')"
user_pin_hex="$(printf '%s' "$PICO_OPENPGP_GPG_TEST_USER_PIN" | od -An -v -tx1 | tr -d '[:space:]')"
[[ "${#admin_pin_hex}" == 16 ]] || fail 'the GPG test admin PIN must contain 8 bytes'
[[ "${#user_pin_hex}" == 12 ]] || fail 'the GPG test user PIN must contain 6 bytes'

status="$(gpg_test --card-status)" || fail 'GnuPG could not discover the card'
[[ "$status" == *'Application ID'* ]] || fail 'GnuPG did not report the OpenPGP application ID'
printf 'Selecting Ed448/X448 card attributes through standard C1-C3 data objects...\n'
gpg_apdu 'admin PIN verification' "00 20 00 83 08 $admin_pin_hex" >/dev/null
gpg_apdu 'Ed448 signature attribute' '00 DA 00 C1 04 16 2B 65 71' >/dev/null
gpg_apdu 'X448 decryption attribute' '00 DA 00 C2 04 12 2B 65 6F' >/dev/null
gpg_apdu 'Ed448 authentication attribute' '00 DA 00 C3 04 16 2B 65 71' >/dev/null
algorithm_info="$(gpg_apdu 'GET DATA algorithm information' '00 CA 00 FA 00')"
for algorithm in c104162b6571 c204122b656f c304162b6571; do
    [[ "$algorithm_info" == *"$algorithm"* ]] || fail "GnuPG APDU relay did not return algorithm entry $algorithm"
done

GNUPGHOME="$GNUPGHOME" gpgconf --kill all >/dev/null 2>&1 || true
wait_for_card_status || fail 'GnuPG could not rediscover the card after its algorithm attributes changed'

printf 'Generating Ed448/X448 card keys through unmodified GnuPG...\n'
{
    printf 'admin\ngenerate\nn\n0\ny\n%s\n%s\n\nO\nquit\n' "$test_name" "$test_email"
} | GNUPGHOME="$GNUPGHOME" gpg --no-tty --command-fd 0 --card-edit || fail 'GnuPG card key generation failed with Ed448/X448 attributes'

card_fingerprints="$(gpg_apdu 'C5 fingerprint readback' '00 CA 00 C5 00')"
signature_fingerprint="$(gpg_apdu 'C7 signature fingerprint readback' '00 CA 00 C7 00')"
[[ "${#card_fingerprints}" == 120 ]] || fail 'C5 must return three 20-byte fingerprint fields'
[[ "${#signature_fingerprint}" == 40 ]] || fail 'C7 must return one 20-byte fingerprint field'
printf 'Card fingerprint sizes: C5 aggregate=%s bytes, C7 signature field=%s bytes.\n' "$(( ${#card_fingerprints} / 2 ))" "$(( ${#signature_fingerprint} / 2 ))"

gpg_test --batch --export "$test_email" > "$public_key" || fail 'GnuPG could not export its 448-bit card keys'
[[ -s "$public_key" ]] || fail 'GnuPG exported an empty 448-bit public key'
packet_dump="$(gpg_test --list-packets "$public_key" 2>&1)" || fail 'GnuPG could not parse the exported card key packets'
python3 - "$packet_dump" <<'PY' || fail 'GnuPG did not export v5 Ed448 and X448 packets'
import re
import sys

dump = sys.argv[1]
versions = re.findall(r"^:public(?: sub)? key packet:\s*\n\s*version (\d+), algo \d+", dump, re.MULTILINE)
if len(versions) < 2 or any(version != "5" for version in versions):
    raise SystemExit(f"expected only v5 primary/subkey packets, got {versions}")
if "1.3.101.113" not in dump or "1.3.101.111" not in dump:
    raise SystemExit("exported packets do not identify Ed448 and X448 OIDs")
PY

GNUPGHOME="$peer_home" gpg --batch --import "$public_key" >/dev/null || fail 'a separate GnuPG home could not import the v5 public key'
GNUPGHOME="$peer_home" gpg --batch --yes --trust-model always --recipient "$test_email" --output "$encrypted" --encrypt "$message" || fail 'peer GnuPG could not encrypt to the v5 X448 card subkey'
GNUPGHOME="$GNUPGHOME" gpgconf --kill all >/dev/null 2>&1 || true
wait_for_card_status || fail 'GnuPG could not rediscover the card before Ed448 signing'
: > "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG"
gpg_test --yes --local-user "$test_email" --output "$signature" --detach-sign "$message" || fail 'GnuPG could not sign with the v5 Ed448 card key'
grep -q '^user$' "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG" || fail 'GnuPG signing did not request the card user PIN'
signature_dump="$(gpg_test --list-packets "$signature" 2>&1)" || fail 'GnuPG could not parse its Ed448 card signature'
python3 - "$signature_dump" <<'PY' || fail 'GnuPG did not create a v5 signature with the Ed448 card key'
import re
import sys

versions = re.findall(r"^:signature packet:.*\n\s*version (\d+), created", sys.argv[1], re.MULTILINE)
if not versions or any(version != "5" for version in versions):
    raise SystemExit(f"expected only v5 signature packets, got {versions}")
PY
GNUPGHOME="$peer_home" gpg --batch --verify "$signature" "$message" || fail 'the peer GnuPG home could not verify the v5 Ed448 card signature'

GNUPGHOME="$GNUPGHOME" gpgconf --kill all >/dev/null 2>&1 || true
wait_for_card_status || fail 'GnuPG could not rediscover the card before X448 decryption'
: > "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG"
gpg_test --yes --output "$decrypted" --decrypt "$encrypted" || fail 'GnuPG could not decrypt with the v5 X448 card key'
grep -q '^user$' "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG" || fail 'GnuPG decryption did not request the card user PIN'
cmp -s "$message" "$decrypted" || fail 'v5 decrypted data did not match the original message'

printf 'Checking Ed448 internal authentication through GnuPG scdaemon...\n'
gpg_apdu 'authentication admin PIN verification' "00 20 00 83 08 $admin_pin_hex" >/dev/null
gpg_apdu 'authentication key generation' '00 47 80 00 00 00 02 A4 00 02 00' >/dev/null
auth_public="$(gpg_apdu 'authentication public key readback' '00 47 81 00 00 00 02 A4 00 02 00')"
auth_challenge='000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
gpg_apdu 'authentication PIN verification' "00 20 00 82 06 $user_pin_hex" >/dev/null
auth_signature="$(gpg_apdu 'Ed448 internal authentication' "00 88 00 00 20 $auth_challenge 00")"
python3 - "$auth_public" "$auth_signature" "$auth_challenge" <<'PY' || fail 'GnuPG scdaemon returned an invalid Ed448 internal-authentication signature'
import sys

from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey

data = bytes.fromhex(sys.argv[1])
signature = bytes.fromhex(sys.argv[2])
challenge = bytes.fromhex(sys.argv[3])
if data[:2] != b"\x7f\x49":
    raise SystemExit("missing public-key template")
offset = 2
length = data[offset]
offset += 1
if length == 0x81:
    length = data[offset]
    offset += 1
elif length == 0x82:
    length = int.from_bytes(data[offset:offset + 2], "big")
    offset += 2
end = offset + length
if data[offset] != 0x86:
    raise SystemExit("missing Ed448 public point")
offset += 1
point_length = data[offset]
offset += 1
if point_length == 0x81:
    point_length = data[offset]
    offset += 1
elif point_length == 0x82:
    point_length = int.from_bytes(data[offset:offset + 2], "big")
    offset += 2
point = data[offset:offset + point_length]
if offset + point_length != end or len(signature) != 114:
    raise SystemExit("malformed Ed448 public-key or signature length")
if len(point) == 58 and point[0] == 0x40:
    point = point[1:]
Ed448PublicKey.from_public_bytes(point).verify(signature, challenge)
PY

printf 'PASS: unmodified GnuPG generated v5 Ed448/X448 card keys, signed, verified, encrypted, decrypted, and relayed Ed448 authentication.\n'
