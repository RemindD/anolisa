#!/usr/bin/env bash
# Experimental static PIE build for the V2 daemon only. All profiles stay local.
set -euo pipefail
export LC_ALL=C
umask 077
if [[ $# != 1 || ${1:-} = --help ]]; then
    echo "usage: bash build.sh NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
if [[ $(uname -sm) != "Linux x86_64" || $(getconf PAGESIZE) != 4096 || $EUID == 0 ]]; then
    echo "Run as an unprivileged user on x86-64 Linux with 4 KiB pages." >&2
    exit 1
fi
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m -- "$1")
if [[ "$out" == *[[:space:],]* ]]; then
    echo "The build path cannot contain whitespace or commas." >&2
    exit 1
fi
cd "$here/../../v2"

triple=x86_64-unknown-linux-gnu
profdata="$(rustc --print sysroot)/lib/rustlib/$triple/bin/llvm-profdata"
bin="$out/target/$triple/release/agent-sec-daemon"
flags="-Ctarget-feature=+crt-static -Clinker=cc"
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS

compile_image() {
    local map=$1
    shift
    cargo rustc --locked --release -p asc-daemon --bin agent-sec-daemon \
        --target "$triple" --target-dir "$out/target" \
        --config 'profile.release.opt-level="z"' --config 'profile.release.codegen-units=1' \
        -- -Clink-arg=-Wl,-z,pack-relative-relocs -Clink-arg="-Wl,-Map=$map" "$@"
}

if [[ ! -x "$profdata" ]]; then
    echo "Install llvm-tools-preview for the active Rust toolchain." >&2
    exit 1
fi
for tool in cc python3 readelf objdump unshare ip valgrind vgdb "${PERF:-perf}"; do
    command -v "$tool" >/dev/null || { echo "Missing build tool: $tool" >&2; exit 1; }
done

# Fail before the two full compilations on restricted builders.
unshare --user --map-root-user --mount --net --pid --fork --mount-proc true
"${PERF:-perf}" stat -e page-faults:u -- true
mkdir "$out"
mkdir "$out/raw"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$flags -Cprofile-generate=$out/raw"
compile_image "$out/instrumented.map"

bash "$here/run.sh" "$bin" plain read 3 "$out/warmup"
"$profdata" merge -o "$out/daemon.profdata" "$out/raw"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$flags -Cprofile-use=$out/daemon.profdata -Cllvm-args=-split-machine-functions -Cllvm-args=-mfs-psi-cutoff=0 -Cllvm-args=-mfs-count-threshold=1"
compile_image "$out/initial.map"
bash "$here/run.sh" "$bin" callgrind read 2 "$out/trace"

python3 -B "$here/layout.py" "$bin" "$out/initial.map" "$out/trace" "$out/initial.ld"
layout="$out/initial.ld"
# Kernel fault-around maps neighboring pages together. Vary their order during
# training to expose cold sections that would otherwise hide a real access.
rounds=18
for seed in 13 29 47 61 83 101; do
    pass="$out/pass-$seed"
    mkdir "$pass"
    compile_image "$pass/daemon.map" -Clink-arg="-Wl,-T,$layout" \
        -Clink-arg="-Wl,--shuffle-sections=.text.*=$seed" \
        -Clink-arg="-Wl,--shuffle-sections=.rodata.*=$seed"
    bash "$here/run.sh" "$bin" perf read "$rounds" "$pass/read"
    rounds=4
    bash "$here/run.sh" "$bin" perf many 32 "$pass/many"
    bash "$here/run.sh" "$bin" perf delete 2 "$pass/delete"
    bash "$here/run.sh" "$bin" perf reject 2 "$pass/reject"
    layout="$out/pass-$seed.ld"
    python3 -B "$here/layout.py" "$bin" "$pass/daemon.map" "$pass" "$layout"
done

# Use a separate linker argument for the final build so Cargo always relinks.
cp "$layout" "$out/daemon.ld"
compile_image "$out/daemon.map" -Clink-arg="-Wl,-T,$out/daemon.ld"
readelf -lW "$bin" > "$out/headers"
readelf -dW "$bin" > "$out/dynamic"
readelf -SW "$bin" > "$out/sections"
grep -q 'GNU_RELRO' "$out/headers"
grep -q 'GNU_STACK.* RW ' "$out/headers"
grep -q 'BIND_NOW' "$out/dynamic"
grep -q 'FLAGS_1.*PIE' "$out/dynamic"
grep -q '(RELR)' "$out/dynamic"
grep -q '\.text\.profile ' "$out/sections"
grep -q '\.rodata\.profile ' "$out/sections"
if grep -Eq 'RWE|INTERP' "$out/headers" || grep -Eq 'TEXTREL|NEEDED' "$out/dynamic"; then
    echo "Unexpected permissions or dynamic dependencies" >&2
    exit 1
fi
bash "$here/run.sh" "$bin" verify read 3 "$out/verify"
install -m 700 "$bin" "$out/agent-sec-daemon"
sha256sum "$out/agent-sec-daemon"
