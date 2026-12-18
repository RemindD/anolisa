#!/usr/bin/env bash
# Train only against a private process tree, mock AgentSight and ephemeral SQLite files.
set -euo pipefail
if [[ $# != 5 || $EUID == 0 ]]; then
    echo "Run as an unprivileged user: bash run.sh BINARY MODE CASE ROUNDS NEW_DIRECTORY" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
binary=$(realpath -e -- "$1")
out=$(realpath -m -- "$5")
if [[ "$2" == perf ]]; then
    PERF=$(command -v "${PERF:-perf}")
    export PERF
fi
cd "$here/../../v2"
umask 077
mkdir "$out"
exec unshare --user --map-root-user --mount --net --pid --fork --mount-proc bash -eu -c '
    test "$$" = 1
    mount --make-rprivate /
    mount -t tmpfs -o mode=755 tmpfs /var
    mount -t tmpfs -o mode=755 tmpfs /run
    ip link set lo up
    exec python3 -B "$0/workload.py" "$@"
' "$here" "$binary" "$2" "$3" "$4" "$out"
