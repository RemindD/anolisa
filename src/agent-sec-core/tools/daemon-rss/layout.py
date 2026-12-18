"""Group executed code and referenced constants by input section in Rust LLD."""

import bisect
import json
import os
import re
import struct
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

Section = tuple[str, str]


def referenced_data(binary: Path, active: set[int], data: dict[int, int]) -> set[int]:
    """Follow x86-64 RIP-relative references through relocated pointers in data objects."""
    seen: set[int] = set()
    with subprocess.Popen(
        ["objdump", "-dw", "--no-show-raw-insn", binary], stdout=subprocess.PIPE
    ) as dump:
        for line in dump.stdout:
            if b"(%rip)" in line and b"# " in line:
                source, _, rest = line.partition(b":")
                if int(source, 16) in active:
                    seen.add(int(rest.split(b"# ")[1].split()[0], 16))
        if dump.wait():
            raise RuntimeError("Cannot disassemble daemon")

    # RELR entries contain the address of the pointer, not its target.
    segments = []
    for line in subprocess.check_output(
        ["readelf", "-lW", binary], text=True
    ).splitlines():
        if line.lstrip().startswith("LOAD "):
            fields = line.split()
            offset, start, size = (int(fields[i], 16) for i in (1, 2, 4))
            segments.append((start, start + size, offset - start))
    image = binary.read_bytes()
    pointers = {}
    for line in subprocess.check_output(
        ["readelf", "-rW", binary], text=True
    ).splitlines():
        if re.fullmatch("[0-9a-fA-F]{16}", line):
            address = int(line, 16)
            delta = next(d for lo, hi, d in segments if lo <= address < hi)
            pointers[address] = struct.unpack_from("<Q", image, address + delta)[0]

    starts = sorted(data)
    pending = seen.copy()
    while pending:
        addr = pending.pop()
        index = bisect.bisect_right(starts, addr) - 1
        slots = [addr]
        if index >= 0 and addr < starts[index] + data[starts[index]]:
            start = starts[index]
            slots = range(start, start + data[start], 8)
        for slot in slots:
            target = pointers.pop(slot, None)
            if target is not None and target not in seen:
                seen.add(target)
                pending.add(target)
    return seen


def fault_addresses(path: Path) -> set[int]:
    """Normalize both the instruction pointer and the fault address to PIE offsets."""
    line = next(
        s
        for s in (path / "maps").read_text().splitlines()
        if s.endswith("/agent-sec-daemon")
    )
    base = int(line.split("-")[0], 16)
    events = subprocess.check_output(
        [
            os.environ.get("PERF", "perf"),
            "script",
            "-i",
            path / "faults",
            "-F",
            "pid,ip,addr",
        ],
        text=True,
    )
    return {int(v, 16) - base for row in events.splitlines() for v in row.split()[1:]}


def emit(dest: Path, groups: dict[Section, int]) -> None:
    # Link each protection class separately. Cold sections keep their normal location.
    with dest.open("w") as script:
        for prefix, before in ((".rodata", ".gcc_except_table"), (".text", ".text")):
            script.write("SECTIONS { " + prefix + ".profile : {\n")
            if prefix == ".rodata":
                script.write("  *(.rodata*.str1.* .rodata*.cst*)\n")
            ordered = defaultdict(list)
            for (owner, name), tier in groups.items():
                if name.startswith(prefix):
                    ordered[tier, owner].append(name)
            for (_, owner), names in sorted(ordered.items()):
                script.write("  *" + owner + "(\n")
                for name in sorted(names):
                    script.write(f'    "{name}"\n')
                script.write("  )\n")
            script.write("} } INSERT BEFORE " + before + ";\n")


def main(binary: Path, link_map: Path, run: Path, dest: Path) -> None:
    data = {}
    sections = []
    with link_map.open() as stream:
        for line in stream:
            if ":(." not in line:
                continue
            vma, _, length, _, item = line.split(maxsplit=4)
            start, size = int(vma, 16), int(length, 16)
            obj, name = item.rstrip()[:-1].split(":(", 1)
            if name.startswith(".data") and size:
                data[start] = size
            elif name.startswith((".rodata", ".text")) and size:
                sections.append((start, start + size, obj, name))
    state = dest.parent / "sections.json"
    groups: dict[Section, int] = {}
    if (run / "instructions.1").exists():
        active = set()
        daemon = False
        with (run / "instructions.1").open() as stream:
            for line in stream:
                if line.startswith("ob="):
                    daemon = line.rstrip().endswith("/agent-sec-daemon")
                elif daemon and line.startswith("0x"):
                    active.add(int(line.split()[0], 16))
        if not active:
            raise RuntimeError("Missing daemon instruction trace")
        # A vtable can reference many functions that the workload never runs.
        code = [sorted(active)]
        constants = [sorted(referenced_data(binary, active, data))]
    else:
        groups = {
            (obj, name): tier for obj, name, tier in json.loads(state.read_text())
        }
        # Keep the read/reconcile path together. Load diagnostics only on demand.
        code = constants = [
            sorted(fault_addresses(run / "read") | fault_addresses(run / "many")),
            sorted(fault_addresses(run / "delete")),
            sorted(fault_addresses(run / "reject")),
        ]
    hits = [0] * len(code)
    for start, end, obj, name in sections:
        addresses = code if name.startswith(".text") else constants
        for tier, values in enumerate(addresses):
            i = bisect.bisect_left(values, start)
            if i == len(values) or values[i] >= end:
                continue
            hits[tier] += 1
            # An unqualified .text selector would pull in all glibc archive members.
            owner = ""
            if name in (
                ".text",
                ".rodata",
                ".text.unlikely",
                ".text.hot",
                ".text.startup",
            ):
                owner = obj.rsplit("(", 1)[-1].rstrip(")").rsplit("/", 1)[-1]
                if not re.fullmatch(r"[A-Za-z0-9._+-]+", owner):
                    raise ValueError(f"Unexpected object name {owner!r}")
            if not re.fullmatch(r"[A-Za-z0-9_.$+-]+", name):
                raise ValueError(f"Unexpected section name {name!r}")
            key = (owner, name)
            groups[key] = min(groups.get(key, tier), tier)
            break
    if not hits[0] or any(not values for values in code + constants):
        raise RuntimeError("No profile data matched the daemon link map")
    state.write_text(json.dumps([[*key, tier] for key, tier in groups.items()]))
    emit(dest, groups)
    print(f"{len(groups)} input sections selected for {dest.name}")


if __name__ == "__main__":
    main(*(Path(arg) for arg in sys.argv[1:]))
