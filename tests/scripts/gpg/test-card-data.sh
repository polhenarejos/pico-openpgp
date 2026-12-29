#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

login_value='pico-gpg-login'
login_data="$PICO_OPENPGP_GPG_TEST_ROOT/login-data"
login_clear_data="$PICO_OPENPGP_GPG_TEST_ROOT/empty-login-data"
name_surname='Pico'
name_given='OpenPGP Test'
name_value="$name_given $name_surname"
url_value='https://example.invalid/openpgp.asc'
language_value='en'
salutation_value='Ms.'
salutation_code='F'
fingerprint_1='0011223344556677889900112233445566778899'
fingerprint_2='1122334455667788990011223344556677889900'
fingerprint_3='2233445566778899001122334455667788990011'
private_do_1="$PICO_OPENPGP_GPG_TEST_ROOT/private-do-1"
private_do_2="$PICO_OPENPGP_GPG_TEST_ROOT/private-do-2"
private_do_3="$PICO_OPENPGP_GPG_TEST_ROOT/private-do-3"
private_do_4="$PICO_OPENPGP_GPG_TEST_ROOT/private-do-4"

expect_gpg_card_failure() {
    local command="$1"

    if gpg_card_test_tty "$command" >/dev/null 2>&1; then
        fail "gpg-card unexpectedly accepted: $command"
    fi
}

printf 'Checking invalid private DO and CA fingerprint indexes...\n'
expect_gpg_card_failure 'privatedo 0'
expect_gpg_card_failure 'privatedo 5'
expect_gpg_card_failure 'cafpr 4'

printf 'Checking login data and cardholder metadata...\n'
printf '%s' "$login_value" > "$login_data"
gpg_card_test "login < $login_data" || fail 'gpg-card could not set login data'
gpg_card_test_tty name "$name_surname" "$name_given" || fail 'gpg-card could not set the cardholder name'
gpg_card_test_tty url "$url_value" || fail 'gpg-card could not set the public-key URL'
gpg_card_test_tty lang "$language_value" || fail 'gpg-card could not set language preferences'
gpg_card_test_tty salutation "$salutation_code" || fail 'gpg-card could not set the cardholder salutation'
card="$(gpg_card_test list)" || fail 'gpg-card could not list cardholder metadata'
for value in "$login_value" "$name_value" "$url_value" "$language_value" "$salutation_value"; do
    [[ "$card" == *"$value"* ]] || fail "gpg-card list did not show cardholder value: $value"
done

printf 'Setting and reading all three CA fingerprints...\n'
gpg_card_test_tty 'cafpr 1' "$fingerprint_1" || fail 'gpg-card could not set CA fingerprint 1'
gpg_card_test_tty 'cafpr 2' "$fingerprint_2" || fail 'gpg-card could not set CA fingerprint 2'
gpg_card_test_tty 'cafpr 3' "$fingerprint_3" || fail 'gpg-card could not set CA fingerprint 3'
card="$(gpg_card_test list)" || fail 'gpg-card could not list CA fingerprints'
card_lower="$(tr '[:upper:]' '[:lower:]' <<< "$card" | tr -d '[:space:]:')"
for fingerprint in "$fingerprint_1" "$fingerprint_2" "$fingerprint_3"; do
    [[ "$card_lower" == *"$fingerprint"* ]] || fail "gpg-card list did not show CA fingerprint $fingerprint"
done

printf 'Generating a Curve25519 encryption key for GnuPG user-PIN reference 82...\n'
gpg_card_test 'generate --force --algo=cv25519 OpenPGP.2' || fail 'gpg-card could not generate a Curve25519 encryption key'

printf 'Writing and reading all four private data objects...\n'
printf '%s' 'private-do-1-value' > "$private_do_1"
printf '%s' 'private-do-2-value' > "$private_do_2"
printf '%s' 'private-do-3-value' > "$private_do_3"
printf '%s' 'private-do-4-value' > "$private_do_4"
gpg_card_test_tty "privatedo 1 < $private_do_1" || fail 'gpg-card could not write private DO 1'
gpg_card_test_tty "privatedo 2 < $private_do_2" || fail 'gpg-card could not write private DO 2'
gpg_card_test_tty "privatedo 3 < $private_do_3" || fail 'gpg-card could not write private DO 3'
gpg_card_test_tty "privatedo 4 < $private_do_4" || fail 'gpg-card could not write private DO 4'
gpg_card_test verify || fail 'GnuPG could not verify the user PINs'
card="$(gpg_card_test list)" || fail 'gpg-card could not list private data objects'
for value in private-do-1-value private-do-2-value private-do-3-value private-do-4-value; do
    [[ "$card" == *"$value"* ]] || fail "gpg-card list did not show $value"
done

printf 'Clearing all card data objects...\n'
# GnuPG drops LOGIN --clear before dispatching it; its clear path writes one space.
printf ' ' > "$login_clear_data"
gpg_card_test "login < $login_clear_data" || fail 'gpg-card could not clear login data'
gpg_card_test_tty 'name --clear' || fail 'gpg-card could not clear the cardholder name'
gpg_card_test_tty 'url --clear' || fail 'gpg-card could not clear the public-key URL'
gpg_card_test_tty 'lang --clear' || fail 'gpg-card could not clear language preferences'
gpg_card_test_tty 'salutation --clear' || fail 'gpg-card could not clear the cardholder salutation'
gpg_card_test_tty 'cafpr --clear 1' || fail 'gpg-card could not clear CA fingerprint 1'
gpg_card_test_tty 'cafpr --clear 2' || fail 'gpg-card could not clear CA fingerprint 2'
gpg_card_test_tty 'cafpr --clear 3' || fail 'gpg-card could not clear CA fingerprint 3'
for data_object in 1 2 3 4; do
    gpg_card_test_tty "privatedo --clear $data_object" || fail "gpg-card could not clear private DO $data_object"
done
card="$(gpg_card_test list)" || fail 'gpg-card could not list cleared card data'
for value in "$login_value" "$name_value" "$url_value" "$salutation_value" "$fingerprint_1" "$fingerprint_2" "$fingerprint_3" private-do-1-value private-do-2-value private-do-3-value private-do-4-value; do
    [[ "$card" != *"$value"* ]] || fail "gpg-card list still showed cleared value: $value"
done

printf 'Enabling KDF and verifying user/admin PIN operations...\n'
gpg_card_test kdf-setup || fail 'gpg-card could not enable PIN KDF'
card="$(gpg_card_test list)" || fail 'gpg-card could not list KDF configuration'
grep -Eiq '^[[:space:]]*KDF setting[[:space:].]*:[[:space:]]*on([^[:alpha:]]|$)' <<< "$card" || fail 'gpg-card list did not report KDF enabled'

GNUPGHOME="$GNUPGHOME" gpgconf --kill all >/dev/null 2>&1 || true
: > "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG"
gpg_card_test verify || fail 'GnuPG could not verify the user PINs with KDF enabled'
grep -q '^user$' "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG" || fail 'KDF user-PIN verification did not invoke user pinentry'
GNUPGHOME="$GNUPGHOME" gpgconf --kill all >/dev/null 2>&1 || true
: > "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG"
gpg_card_test_tty "privatedo 4 < $private_do_4" || fail 'GnuPG could not access private DO 4 with KDF enabled'
grep -q '^admin$' "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG" || fail 'KDF admin-PIN verification did not invoke admin pinentry'

printf 'Repeating all private DO writes, reads, and clears with KDF enabled...\n'
gpg_card_test_tty "privatedo 1 < $private_do_1" || fail 'gpg-card could not write private DO 1 with KDF enabled'
gpg_card_test_tty "privatedo 2 < $private_do_2" || fail 'gpg-card could not write private DO 2 with KDF enabled'
gpg_card_test_tty "privatedo 3 < $private_do_3" || fail 'gpg-card could not write private DO 3 with KDF enabled'
gpg_card_test_tty "privatedo 4 < $private_do_4" || fail 'gpg-card could not write private DO 4 with KDF enabled'
card="$(gpg_card_test list)" || fail 'gpg-card could not list private data objects with KDF enabled'
for value in private-do-1-value private-do-2-value private-do-3-value private-do-4-value; do
    [[ "$card" == *"$value"* ]] || fail "gpg-card list did not show $value with KDF enabled"
done
for data_object in 1 2 3 4; do
    gpg_card_test_tty "privatedo --clear $data_object" || fail "gpg-card could not clear private DO $data_object with KDF enabled"
done
card="$(gpg_card_test list)" || fail 'gpg-card could not list cleared private data objects with KDF enabled'
for value in private-do-1-value private-do-2-value private-do-3-value private-do-4-value; do
    [[ "$card" != *"$value"* ]] || fail "gpg-card list still showed cleared value with KDF enabled: $value"
done

printf 'PASS: GnuPG managed login data, cardholder fields, CA fingerprints, private DOs 1-4, and KDF-backed PIN verification.\n'
