#!/bin/bash
# Keep the container lifetime tied to all three foreground services.
set -uo pipefail
umask 0007
pids=()

stop_workers() {
    trap '' TERM INT HUP
    if ((${#pids[@]})); then
        kill -TERM "${pids[@]}" 2>/dev/null || true
        # Leave room for V2's reconciliation drain within the platform's 45s grace.
        deadline=$((SECONDS + 40))
        while kill -0 "${pids[@]}" 2>/dev/null; do
            if ((SECONDS >= deadline)); then
                echo "agentcore: shutdown deadline exceeded; killing remaining services" >&2
                kill -KILL "${pids[@]}" 2>/dev/null || true
                break
            fi
            sleep 1
        done
        wait "${pids[@]}" 2>/dev/null || true
    fi
}
trap stop_workers EXIT
trap 'exit 0' TERM INT
trap 'exit 1' HUP

agentsight-enforcer &
pids+=("$!")
agentsight serve --host 0.0.0.0 &
pids+=("$!")
agent-sec-daemon "$@" &
pids+=("$!")

# Poll each PID so an early startup exit cannot be missed by Bash's wait -n.
while true; do
    for pid in "${pids[@]}"; do
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid"
            status=$?
            echo "agentcore: service $pid exited (status=$status); stopping container" >&2
            # An unexpected clean exit also requires a container restart.
            ((status == 0)) && status=1
            exit "$status"
        fi
    done
    sleep 1
done
