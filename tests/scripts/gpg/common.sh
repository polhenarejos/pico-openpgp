#!/usr/bin/env bash
set -euo pipefail

if [[ "${PICO_OPENPGP_GPG_TEST_SANDBOX:-}" != "1" || -z "${GNUPGHOME:-}" || -z "${PICO_OPENPGP_GPG_TEST_ROOT:-}" ]]; then
    printf 'Run GPG tests through tests/scripts/gpg/run.sh.\n' >&2
    exit 2
fi

case "$GNUPGHOME/" in
    "$PICO_OPENPGP_GPG_TEST_ROOT/"*) ;;
    *) printf 'Refusing to use a GnuPG home outside the test sandbox.\n' >&2; exit 2 ;;
esac

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

gpg_apdu_decode() {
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
    record.extend(bytes.fromhex("".join(re.findall(r"[0-9A-Fa-f]{2}", line[9:57]))))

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

gpg_apdu_response() {
    local apdu="$1"
    local output

    apdu="${apdu//[[:space:]]/}"
    output="$(gpg-connect-agent --hex "SCD APDU --more --exlen=4096 $apdu" /bye 2>&1)" || true
    gpg_apdu_decode "$output"
}

gpg_apdu() {
    local description="$1"
    local apdu="$2"
    local response_hex

    response_hex="$(gpg_apdu_response "$apdu")" || fail "GnuPG could not decode APDU response for $description"
    [[ "$response_hex" == *9000 ]] || fail "GnuPG APDU $description did not return 9000 (response: $response_hex)"
    printf '%s' "${response_hex%9000}"
}

gpg_apdu_expect_sw() {
    local description="$1"
    local expected_sw="$2"
    local apdu="$3"
    local response_hex

    response_hex="$(gpg_apdu_response "$apdu")" || true
    [[ "${response_hex: -4}" == "$expected_sw" ]] || fail "GnuPG APDU $description did not return $expected_sw (response: $response_hex)"
}

gpg_test() {
    GNUPGHOME="$GNUPGHOME" gpg --batch --no-tty "$@"
}

gpg_card_test() {
    GNUPGHOME="$GNUPGHOME" gpg-card -- "$@"
}

gpg_card_test_tty() {
    local card_command="$1"
    shift

    if [[ "$(uname -s)" == 'Darwin' ]]; then
        printf '%s\n' "$@" | script -q -e /dev/null gpg-card -- "$card_command"
    else
        local quoted_command
        printf -v quoted_command '%q' "$card_command"
        printf '%s\n' "$@" | script -q -e -c "gpg-card -- $quoted_command" /dev/null
    fi
}
