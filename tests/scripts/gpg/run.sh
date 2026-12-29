#!/usr/bin/env bash
set -euo pipefail
umask 077

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/../../.." && pwd)"
emulator="$repo_root/build_in_docker/pico_openpgp"
selected_tests=()

if [[ ! -f /.dockerenv ]]; then
    printf 'Run this suite with tests/run-gpg-tests-in-docker.sh; host PC/SC access is disabled.\n' >&2
    exit 2
fi

while (($#)); do
    case "$1" in
        --emulator)
            (($# >= 2)) || { printf 'Usage: %s [--emulator PATH] [card-status|card-data|key-operations|key-algorithms|librepgp-v5|pqc ...]\n' "$0" >&2; exit 2; }
            emulator="$2"
            shift 2
            ;;
        card-status|card-data|key-operations|key-algorithms|librepgp-v5|pqc)
            selected_tests+=("$1")
            shift
            ;;
        *)
            printf 'Unknown argument: %s\nUsage: %s [--emulator PATH] [card-status|card-data|key-operations|key-algorithms|librepgp-v5|pqc ...]\n' "$1" "$0" >&2
            exit 2
            ;;
    esac
done

if ((${#selected_tests[@]} == 0)); then
    selected_tests=(card-status key-operations key-algorithms card-data)
else
    requested_tests=("${selected_tests[@]}")
    selected_tests=()
    for test_name in card-status librepgp-v5 key-operations key-algorithms card-data pqc; do
        for requested_test in "${requested_tests[@]}"; do
            if [[ "$requested_test" == "$test_name" ]]; then
                selected_tests+=("$test_name")
                break
            fi
        done
    done
fi

if ((${#selected_tests[@]} > 1)); then
    for test_name in "${selected_tests[@]}"; do
        if [[ "$test_name" == 'librepgp-v5' ]]; then
            printf 'Run librepgp-v5 by itself; it generates card keys in the shared emulator.\n' >&2
            exit 2
        fi
    done
fi

for command_name in gpg gpgconf gpg-connect-agent script; do
    command -v "$command_name" >/dev/null 2>&1 || { printf 'Missing required command: %s\n' "$command_name" >&2; exit 2; }
done
gpg_version="$(gpg --version | sed -n '1p')"
printf 'Using %s\n' "$gpg_version"
if [[ "$gpg_version" != 'gpg (GnuPG) 2.5.'* ]]; then
    printf 'Expected GnuPG 2.5.x in the sandbox; use the Bookworm or Jammy test image.\n' >&2
    exit 2
fi
command -v gpg-card >/dev/null 2>&1 || { printf 'Missing required command: gpg-card (install the GnuPG 2.5 test packages).\n' >&2; exit 2; }
[[ -x "$emulator" ]] || { printf 'Emulator is not executable: %s\n' "$emulator" >&2; exit 2; }
if [[ "$emulator" != /* ]]; then
    emulator="$(cd "$(dirname "$emulator")" && pwd)/$(basename "$emulator")"
fi

sandbox="$(mktemp -d "${TMPDIR:-/tmp}/pico-openpgp-gpg.XXXXXX")"
gnupg_home="$sandbox/gnupg"
home="$sandbox/home"
mkdir -m 700 "$gnupg_home"
mkdir -m 700 "$home"
export GNUPGHOME="$gnupg_home"
export HOME="$home"
export PICO_OPENPGP_GPG_TEST_SANDBOX=1
export PICO_OPENPGP_GPG_TEST_ROOT="$sandbox"
export PICO_OPENPGP_GPG_TEST_PINENTRY_LOG="$sandbox/pinentry.log"
export PICO_OPENPGP_GPG_TEST_USER_PIN=123456
export PICO_OPENPGP_GPG_TEST_ADMIN_PIN=12345678
unset GPG_AGENT_INFO GPG_TTY PICO_NOVUS_PEER_KEY_FILE PICO_NOVUS_TPM_PIN PICO_NOVUS_TCTI PICO_NOVUS_TPM_HANDLE TPM2TOOLS_TCTI PICO_OPENPGP_VAULT_ENROLLMENT_JSON PICO_OPENPGP_VAULT_PASSPHRASE
printf 'pinentry-program %s\n' "$script_dir/pinentry-test.sh" > "$gnupg_home/gpg-agent.conf"
printf 'disable-ccid\n' > "$gnupg_home/scdaemon.conf"

emulator_pid=''
cleanup() {
    result=$?
    trap - EXIT INT TERM
    GNUPGHOME="$gnupg_home" gpgconf --kill all >/dev/null 2>&1 || true
    if [[ -d "$sandbox/peer-gnupg" ]]; then
        GNUPGHOME="$sandbox/peer-gnupg" gpgconf --kill all >/dev/null 2>&1 || true
    fi
    if [[ -n "$emulator_pid" ]]; then
        kill "$emulator_pid" 2>/dev/null || true
        wait "$emulator_pid" 2>/dev/null || true
    fi
    if ((result != 0)) && [[ -f "$sandbox/emulator.log" ]]; then
        cat "$sandbox/emulator.log" >&2
    fi
    rm -rf "$sandbox" || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

(
    cd "$sandbox"
    exec "$emulator"
) > "$sandbox/emulator.log" 2>&1 &
emulator_pid=$!
sleep 1
if ! kill -0 "$emulator_pid" 2>/dev/null; then
    printf 'OpenPGP emulator failed to start.\n' >&2
    cat "$sandbox/emulator.log" >&2
    exit 1
fi

for test_name in "${selected_tests[@]}"; do
    printf '\n== GnuPG %s ==\n' "$test_name"
    "$script_dir/test-$test_name.sh"
done
