#!/usr/bin/env bash
set -eu

rebuild=0
if [[ "${1:-}" == '--rebuild' ]]; then
    rebuild=1
    shift
fi

docker_guest="${MBEDTLS_DOCKER_GUEST:-bookworm}"
case "$docker_guest" in
    bookworm|jammy) ;;
    *) printf 'GnuPG 2.5.x test images are configured for bookworm and jammy, not %s.\n' "$docker_guest" >&2; exit 2 ;;
esac

for test_group in "$@"; do
    case "$test_group" in
        card-status|card-data|key-operations|key-algorithms|librepgp-v5|pqc) ;;
        *) printf 'Unknown GnuPG test group: %s\n' "$test_group" >&2; exit 2 ;;
    esac
    if [[ "$test_group" == 'pqc' ]]; then
        enable_pqc=1
    fi
done

enable_pqc="${enable_pqc:-0}"

export DOCKER_DEFAULT_PLATFORM=linux/amd64
source tests/docker_env.sh
build_dir="$PWD/build_gpg_test_${docker_guest}_amd64"
if [[ "$enable_pqc" == '1' ]]; then
    build_dir="$PWD/build_gpg_pqc_test_${docker_guest}_amd64"
fi
run_in_docker bash -c '
set -eu
build_dir="$1"
enable_pqc="$2"
rebuild="$3"
shift
shift
shift
if [ "$rebuild" = "1" ] || [ ! -x "$build_dir/pico_openpgp" ]; then
    if [ "$enable_pqc" = "1" ]; then
        cmake -S . -B "$build_dir" -DENABLE_EMULATION=1 -DENABLE_EDDSA=1 -DENABLE_PQC=1 -DOPENPGP_TEST_INIT_LEGACY_PIN=ON
    else
        cmake -S . -B "$build_dir" -DENABLE_EMULATION=1 -DENABLE_EDDSA=1 -DENABLE_PQC=0 -DOPENPGP_TEST_INIT_LEGACY_PIN=ON
    fi
    cmake --build "$build_dir" --parallel "$(nproc)"
else
    printf "Using cached emulator: %s/pico_openpgp\\n" "$build_dir"
fi
/usr/sbin/pcscd
sleep 1
./tests/scripts/gpg/run.sh --emulator "$build_dir/pico_openpgp" "$@"
' bash "$build_dir" "$enable_pqc" "$rebuild" "$@"
