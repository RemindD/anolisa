"""Exercise real policy admission and reconciliation in a disposable namespace."""

import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

SOCKET = "/run/daemon.sock"
FIXTURES = Path("fixtures/clients/agentsight/file-deletion")
HEALTH = json.loads((FIXTURES / "health.response.json").read_text())
HEALTH["capabilities"].update(
    static_mount_topology=True,
    file_read_protection=True,
    file_entry_delete_protection=True,
)
APPLY = json.loads((FIXTURES / "apply.response.json").read_text())
applied: dict[str, tuple[str, int, int]] = {}


class AgentSight(BaseHTTPRequestHandler):
    """Record receipts so a failed reconcile cannot silently train the success path."""

    fail_once = False

    def log_message(self, fmt: str, *args: object) -> None:
        pass

    def reply(self, response: dict[str, Any]) -> None:
        payload = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        self.reply(HEALTH)

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if AgentSight.fail_once:
            AgentSight.fail_once = False
            self.send_response(503)
            self.end_headers()
            return
        applied[body["binding_id"]] = (
            body["policy_id"],
            int(body["policy_revision"]),
            body["root_pid"],
        )
        self.reply(dict(APPLY, request=body))

    def do_DELETE(self) -> None:
        applied.pop(self.path.rsplit("/", 1)[1], None)
        self.send_response(204)
        self.end_headers()


def rpc(method: str, **params: Any) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(90)
        sock.connect(SOCKET)
        sock.sendall(json.dumps(dict(method=method, params=params)).encode() + b"\n")
        with sock.makefile("rb") as stream:
            reply = json.loads(stream.readline())
    if "error" in reply:
        raise ValueError(reply["error"])
    return reply["result"]


def template(revision: int, delete: bool) -> dict[str, Any]:
    action = "file.write" if delete else "file.read"
    text = (
        f'forbid(principal, action == SecCore::Action::"{action}", resource is SecCore::File) '
        'when { principal has agentType && principal.agentType == "cosh" } '
        f'when {{ resource.path == "/private/file-{revision:06d}" }}'
    )
    if delete:
        text += ' when { context.input.operation == SecCore::WriteOperation::"delete" }'
    return dict(
        language="cedar",
        content=dict(
            schema=dict(schemaId="seccore.system", revision=3), text=text + ";\n"
        ),
    )


def reject_invalid() -> None:
    for expected in ("unsupported Cedar schema", "invalid Cedar syntax"):
        bad = template(1, False)
        if expected == "unsupported Cedar schema":
            bad["content"]["schema"]["revision"] = 42
        else:
            bad["content"]["text"] = "forbid(;"
        try:
            rpc("policy.templates.create", policyName="invalid", template=bad)
        except ValueError as error:
            detail = error.args[0]
            if detail["code"] == "invalid_argument" and expected in detail["message"]:
                continue
            raise
        raise RuntimeError("Invalid policy was accepted")


def wait_ready(
    db: sqlite3.Connection, policies: dict[str, int], pids: list[int]
) -> None:
    expected = {(key, rev, pid) for key, rev in policies.items() for pid in pids}
    until = time.monotonic() + 90
    while time.monotonic() < until:
        rows = db.execute(
            "SELECT policy_id, json_extract(spec_json,'$.policy.revision'), pid, phase FROM bindings"
        ).fetchall()
        active = db.execute(
            "SELECT phase, json_array_length(assignment_json,'$.policySnapshots') FROM scopes"
        ).fetchall()
        receipts = applied.copy()
        if (
            len(rows) == len(expected) == len(receipts)
            and {row[:3] for row in rows if row[3] == "READY"} == expected
            and set(receipts.values()) == expected
            and active == ([("ACTIVE", len(policies))] if policies else [])
        ):
            return
        time.sleep(0.04)
    raise RuntimeError(
        f"Reconcile timeout, {len(rows)} bindings for {len(expected)} targets"
    )


def report_rss(pid: int, stage: str) -> None:
    """Report resident pages. Anonymous glibc arena reservations are a heap estimate."""
    smaps = Path(f"/proc/{pid}/smaps").read_text()
    entries = re.split(r"(?m)^(?=[0-9a-f]+-[0-9a-f]+ )", smaps)[1:]
    rss = heap = 0
    arena = 64 * 1024 * 1024
    for i, entry in enumerate(entries):
        header = entry.splitlines()[0].split()
        start, end = (int(v, 16) for v in header[0].split("-"))
        size = int(re.search(r"(?m)^Rss:\s+(\d+)", entry)[1])
        rss += size
        # A secondary arena has a writable prefix and a reserved PROT_NONE tail.
        if header[-1] == "[heap]" or (
            len(header) == 5
            and header[1] == "rw-p"
            and start % arena == 0
            and i + 1 < len(entries)
            and entries[i + 1].startswith(f"{end:x}-{start+arena:x} ---p ")
        ):
            heap += size
    print(
        f"{stage}: RSS {rss} KiB, heap mappings {heap} KiB, estimated non-heap {rss-heap} KiB"
    )


def exercise(
    db: sqlite3.Connection, case: str, rounds: int, measure_pid: int | None
) -> None:
    if case == "reject":
        reject_invalid()
    count = 1 if case == "many" else 4
    targets = [subprocess.Popen(["/run/cosh", "3600"]) for _ in range(count)]
    pids = [child.pid for child in targets]
    try:
        policies: dict[str, int] = {}
        for n in range(1, rounds + 1):
            source = template(n, case == "delete")
            if case == "many" or n == 1:
                name = f"memory-{n}" if case == "many" else "memory"
                saved = rpc("policy.templates.create", policyName=name, template=source)
            else:
                saved = rpc(
                    "policy.templates.update",
                    policyName="memory",
                    policyId=next(iter(policies)),
                    template=source,
                )
            expected = 1 if case == "many" else n
            if saved["revision"] != expected:
                raise RuntimeError(
                    f"Expected policy revision {expected}, got {saved['revision']}"
                )
            policies[saved["policyId"]] = saved["revision"]
            if case != "many" or n in (1, 4, 16, rounds):
                wait_ready(db, policies, pids)
                if measure_pid is not None and n in (1, rounds):
                    report_rss(measure_pid, f"Reconciled {n}")
        for key, revision in policies.items():
            rpc("policy.templates.delete", id=key, revision=revision)
        wait_ready(db, {}, pids)
        for method in ("policy.bindings.list", "policy.scopes.list"):
            if rpc(method)["total"] != 0:
                raise RuntimeError(f"{method} returned entries after withdrawal")
    finally:
        for child in targets:
            child.terminate()
            child.wait()


def main(binary: Path, mode: str, case: str, rounds: int, out: Path) -> None:
    if (
        mode not in {"plain", "perf", "callgrind", "verify"}
        or case not in {"read", "many", "delete", "reject"}
        or rounds < 1
    ):
        raise ValueError("Invalid workload arguments")
    if os.getpid() != 1 or os.geteuid() != 0:
        raise RuntimeError("Use the build script's private namespaces")
    shutil.copy("/bin/sleep", "/run/cosh")
    token = Path("/var/log/sysak/.agentsight/.dashboard_token")
    token.parent.mkdir(parents=True)
    token.write_text("isolated-mock")
    Path("/run/skills").mkdir()
    Path("/run/skillsec.json").write_text(
        json.dumps(
            dict(
                stateDir="/run/keys",
                managedSkillDirs=["/run/skills/*"],
                enableDefaultSkillDirs=False,
            )
        )
    )
    Path("/run/data").mkdir(mode=0o700)
    # Exercise retry handling on the first file deletion policy.
    AgentSight.fail_once = case == "delete"
    server = HTTPServer(("127.0.0.1", 7396), AgentSight)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    argv = [
        str(binary),
        "serve",
        "--socket",
        SOCKET,
        "--skillsec-config",
        "/run/skillsec.json",
    ]
    env = dict(
        PATH="/usr/bin:/bin",
        HOME="/run",
        AGENT_SEC_DATA_DIR="/run/data",
        RUST_LOG="info",
    )
    if mode == "callgrind":
        argv = [
            "valgrind",
            "--tool=callgrind",
            "--compress-strings=no",
            "--compress-pos=no",
            "--dump-instr=yes",
            "--dump-line=no",
            "--vgdb-prefix=/run/asc-trace",
            f"--callgrind-out-file={out}/instructions",
            *argv,
        ]
        env["PATH"] = os.environ["PATH"]
        if "VALGRIND_LIB" in os.environ:
            env["VALGRIND_LIB"] = os.environ["VALGRIND_LIB"]
    if mode == "perf":
        argv = [
            os.environ.get("PERF", "perf"),
            "record",
            "--quiet",
            "--no-buildid",
            "--no-buildid-cache",
            "-e",
            "page-faults:u",
            "-c",
            "1",
            "-d",
            "-o",
            str(out / "faults"),
            "--",
            *argv,
        ]
    with (out / "daemon.log").open("w") as log:
        child = subprocess.Popen(argv, env=env, stdout=log, stderr=log)
        pid = child.pid
        try:
            deadline = time.monotonic() + 90
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    if rpc("daemon.health")["status"] == "ok":
                        break
                except (FileNotFoundError, ConnectionRefusedError):
                    pass
                time.sleep(0.02)
            else:
                raise RuntimeError(f"Daemon not ready, see {log.name}")
            if mode == "perf":
                # The profiler is the parent, use the PIE load address of its child.
                [pid] = [
                    int(p.name)
                    for p in Path("/proc").iterdir()
                    if p.name.isdigit() and (p / "exe").resolve() == binary
                ]
                (out / "maps").write_text(Path(f"/proc/{pid}/maps").read_text())
            db = sqlite3.connect("file:/run/data/policy-state.db?mode=ro", uri=True)
            try:
                if mode == "verify":
                    report_rss(pid, "Startup")
                exercise(db, case, rounds, pid if mode == "verify" else None)
                if rpc("daemon.health")["status"] != "ok":
                    raise RuntimeError("Unhealthy daemon after policy removal")
                if mode == "callgrind":
                    # Use only the first dump. Exit handlers run after the working set is measured.
                    subprocess.run(
                        [
                            "vgdb",
                            "--vgdb-prefix=/run/asc-trace",
                            f"--pid={pid}",
                            "dump",
                            "workload",
                        ],
                        env=env,
                        check=True,
                        timeout=60,
                    )
            finally:
                db.close()
        finally:
            if child.poll() is None:
                os.kill(pid, signal.SIGTERM)
            if child.wait(timeout=90):
                raise RuntimeError(f"Daemon failed, see {log.name}")


if __name__ == "__main__":
    main(
        Path(sys.argv[1]).resolve(),
        sys.argv[2],
        sys.argv[3],
        int(sys.argv[4]),
        Path(sys.argv[5]),
    )
