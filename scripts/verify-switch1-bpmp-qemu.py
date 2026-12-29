#!/usr/bin/env python3
"""Observe native Switch 1 BPMP -> kernel entry in a Tegra QEMU model.

The SD image is a regular file and is always attached with QEMU snapshot=on.
The marker is the exact ELF entry PC, observed in QEMU's instruction stream.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import tempfile
import time


BPMP_MIN_BYTES = 68
BPMP_MAX_BYTES = 126 * 1024
BPMP_ENTRY = 0x40010000
IRAM_END = 0x40040000
TRACE_LIMIT = 32 * 1024 * 1024
UART_LIMIT = 1024 * 1024
TIER0_MARKER = b"[boot/pki] Verified Tier-0 kernel signature"
UNLOCKED_DEV_MARKER = (
    b"[boot/pki] UnlockedDev mode: unsigned kernel -> status=UnlockedDev (UNVERIFIED)"
)
EXCEPTION_LINE = re.compile(rb"Taking exception \d+ \[([^]]+)\] on CPU \d+")
NORMAL_EXCEPTION_TYPES = {
    b"irq", b"fiq", b"virtual irq", b"virtual fiq", b"svc",
    b"secure monitor call", b"hypervisor call",
}
FATAL_MARKERS = (
    b"[DINOBOOT-BPMP] FATAL",
    b"[DINOBOOT-BPMP] PANIC",
    b"[DINOBOOT-STAGE1] FATAL",
    b"[DINOBOOT-STAGE1] PANIC",
    b"[kernel] FATAL",
    b"[kernel] PANIC",
    b"[mm] FATAL",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_payload(path: Path) -> None:
    size = path.stat().st_size
    if not BPMP_MIN_BYTES <= size <= BPMP_MAX_BYTES:
        raise ValueError(f"BPMP payload size {size} is outside the IRAM gate")
    with path.open("rb") as stream:
        header = stream.read(64)
    if struct.unpack_from("<I", header)[0] != 0xEA00000E or header[4:12] != b"DFSW1PL\0":
        raise ValueError("BPMP payload has no executable branch/header")
    entry, stack_top = struct.unpack_from("<II", header, 20)
    declared_size = struct.unpack_from("<I", header, 56)[0]
    if entry != BPMP_ENTRY or declared_size != size:
        raise ValueError("BPMP payload entry or declared length differs from the file")
    if stack_top > IRAM_END or stack_top < 4096 or entry + size > stack_top - 4096:
        raise ValueError("BPMP payload overlaps IRAM end or reserved stack")


def kernel_entry(path: Path) -> int:
    with path.open("rb") as stream:
        header = stream.read(64)
    if len(header) < 64 or header[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", header, 18)[0] != 183:
        raise ValueError("kernel must be a little-endian AArch64 ELF64")
    entry = struct.unpack_from("<Q", header, 24)[0]
    if entry == 0:
        raise ValueError("kernel ELF entry is zero")
    return entry


def validate_sd(path: Path) -> None:
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("SD image must be a regular file; block devices are refused")
    if "," in str(path):
        raise ValueError("SD image path cannot contain a comma in QEMU -drive syntax")


def validate_qemu(path: Path) -> None:
    result = subprocess.run([str(path), "-machine", "help"], capture_output=True, text=True,
                            timeout=5, check=False)
    if result.returncode != 0 or "tegrax1" not in result.stdout.lower():
        raise ValueError("QEMU binary does not offer the tegrax1 machine")


async def qmp_exec(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                   request: dict[str, object]) -> object:
    writer.write(json.dumps(request).encode() + b"\n")
    await writer.drain()
    while True:
        response = await asyncio.wait_for(reader.readline(), 2)
        if not response:
            raise EOFError("QMP closed before command response")
        message = json.loads(response)
        if "error" in message:
            raise RuntimeError(f"QMP command failed: {message['error']}")
        if "return" in message:
            return message["return"]


async def qmp_stop_snapshot_quit(socket_path: Path) -> tuple[bool, dict[str, object]]:
    snapshot: dict[str, object] = {}
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(socket_path), 2)
        await asyncio.wait_for(reader.readline(), 2)  # greeting
        await qmp_exec(reader, writer, {"execute": "qmp_capabilities"})
        await qmp_exec(reader, writer, {"execute": "stop"})
        for name, hmp in (("cpus", "info cpus"), ("registers", "info registers")):
            try:
                snapshot[name] = await qmp_exec(reader, writer, {"execute": "human-monitor-command",
                    "arguments": {"command-line": hmp}})
            except (OSError, asyncio.TimeoutError, EOFError, RuntimeError) as exc:
                snapshot[name] = str(exc)
        writer.write(b'{"execute":"quit"}\n')
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        return True, snapshot
    except (OSError, asyncio.TimeoutError, EOFError, RuntimeError, json.JSONDecodeError):
        return False, snapshot


async def stop_process(proc: asyncio.subprocess.Process, socket_path: Path) -> tuple[bool, int, dict[str, object]]:
    qmp_sent = False
    snapshot: dict[str, object] = {}
    if proc.returncode is None:
        qmp_sent, snapshot = await qmp_stop_snapshot_quit(socket_path)
    if proc.returncode is None:
        try:
            await asyncio.wait_for(proc.wait(), 2)
        except asyncio.TimeoutError:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                await asyncio.wait_for(proc.wait(), 2)
            except asyncio.TimeoutError:
                os.killpg(proc.pid, signal.SIGKILL)
                await proc.wait()
    return qmp_sent, int(proc.returncode), snapshot


async def observe(command: list[str], socket_path: Path, out_dir: Path, entry: int,
                  timeout: float, serial_marker: bytes | None,
                  allow_unlocked_dev: bool, require_irq: bool) -> dict[str, object]:
    start = time.monotonic()
    proc = await asyncio.create_subprocess_exec(
        *command, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    assert proc.stdout is not None and proc.stderr is not None
    serial_task = asyncio.create_task(proc.stdout.read(4096))
    trace_task = asyncio.create_task(proc.stderr.read(16384))
    exit_task = asyncio.create_task(proc.wait())
    tasks = {serial_task: "serial", trace_task: "trace"}
    markers = {"stage1_loaded": False, "stage1_online": False, "tier0_verified": False,
               "unlocked_dev_unverified": False, "kernel_entry": False,
               "serial_milestone": False, "exception": False,
               "fatal_exception": False}
    tails = {"serial": b"", "trace": b""}
    trace_line_tail = b""
    exception_count = 0
    exception_types: list[str] = []
    exception_counts_by_type: dict[str, int] = {}
    byte_counts = {"serial": 0, "trace": 0}
    entry_marker = f"0x{entry:016x}:".encode()
    reason = "watchdog"
    qmp_sent = False
    returncode = -1
    snapshot: dict[str, object] = {}
    try:
        with (out_dir / "serial.log").open("wb") as serial_log, (out_dir / "trace.log").open("wb") as trace_log:
            while tasks:
                remaining = timeout - (time.monotonic() - start)
                if remaining <= 0:
                    break
                done, _ = await asyncio.wait(set(tasks) | {exit_task}, timeout=remaining,
                                             return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    break
                for task in done:
                    if task is exit_task:
                        reason = "qemu_exited_before_marker"
                        continue
                    stream = tasks.pop(task)
                    data = task.result()
                    if not data:
                        continue
                    byte_counts[stream] += len(data)
                    (serial_log if stream == "serial" else trace_log).write(data)
                    combined = (tails[stream] + data).lower()
                    tails[stream] = combined[-256:]
                    if stream == "serial":
                        markers["stage1_loaded"] |= b"stage1.bin loaded" in combined
                        markers["stage1_online"] |= b"aarch64 el1 online" in combined
                        markers["tier0_verified"] |= TIER0_MARKER.lower() in combined
                        markers["unlocked_dev_unverified"] |= UNLOCKED_DEV_MARKER.lower() in combined
                        if serial_marker is not None:
                            markers["serial_milestone"] |= serial_marker.lower() in combined
                        if any(marker.lower() in combined for marker in FATAL_MARKERS):
                            reason = "serial_fatal_marker"
                        elif (allow_unlocked_dev and markers["tier0_verified"] or
                              not allow_unlocked_dev and markers["unlocked_dev_unverified"]):
                            reason = "unexpected_boot_policy"
                    else:
                        markers["kernel_entry"] |= entry_marker in combined
                        complete_lines = (trace_line_tail + data).split(b"\n")
                        trace_line_tail = complete_lines.pop()[-256:]
                        for line in complete_lines:
                            match = EXCEPTION_LINE.search(line)
                            if match is None:
                                continue
                            exception_count += 1
                            exception_type = match.group(1).decode("ascii", errors="replace")
                            if exception_type not in exception_types:
                                exception_types.append(exception_type)
                            exception_counts_by_type[exception_type] = (
                                exception_counts_by_type.get(exception_type, 0) + 1
                            )
                            markers["exception"] = True
                            if match.group(1).lower() not in NORMAL_EXCEPTION_TYPES:
                                markers["fatal_exception"] = True
                                reason = "qemu_exception"
                    if byte_counts[stream] > (UART_LIMIT if stream == "serial" else TRACE_LIMIT):
                        reason = f"{stream}_size_limit"
                    tasks[asyncio.create_task((proc.stdout if stream == "serial" else proc.stderr).read(16384))] = stream
                boot_status_seen = (markers["unlocked_dev_unverified"] if allow_unlocked_dev
                                    else markers["tier0_verified"])
                irq_seen = exception_counts_by_type.get("IRQ", 0) > 0
                if (reason == "watchdog" and markers["kernel_entry"] and boot_status_seen
                        and not markers["fatal_exception"] and (not require_irq or irq_seen)):
                    if serial_marker is None:
                        reason = "unverified_kernel_entry" if allow_unlocked_dev else "signed_kernel_entry"
                    elif markers["serial_milestone"]:
                        reason = ("unverified_kernel_serial_milestone" if allow_unlocked_dev
                                  else "kernel_serial_milestone")
                if reason != "watchdog":
                    break
    finally:
        qmp_sent, returncode, snapshot = await stop_process(proc, socket_path)
        for task in tasks:
            task.cancel()
        exit_task.cancel()
    elapsed = round(time.monotonic() - start, 3)
    success_reasons = ("signed_kernel_entry", "kernel_serial_milestone",
                       "unverified_kernel_entry", "unverified_kernel_serial_milestone")
    observed_boot_status = ("Verified" if markers["tier0_verified"] else
                            "UnlockedDev (UNVERIFIED)" if markers["unlocked_dev_unverified"] else None)
    if reason == "watchdog" and require_irq and markers["serial_milestone"]:
        reason = "watchdog_missing_irq"
    serial_bytes = (out_dir / "serial.log").read_bytes()
    scheduler_line = re.search(
        rb"\[sched\][^\r\n]*timer_ticks=(\d+)[^\r\n]*hook_ticks=(\d+)", serial_bytes
    )
    kernel_line = re.search(rb"\[kernel\][^\r\n]*bring-up complete \(ticks=(\d+)\)", serial_bytes)
    return {"result": "pass" if reason in success_reasons and returncode == 0 else "fail",
            "stop_reason": reason, "seconds": elapsed, "markers": markers,
            "observed_boot_status": observed_boot_status,
            "exception_count": exception_count, "exception_types": exception_types,
            "exception_counts_by_type": exception_counts_by_type,
            "scheduler_timer_ticks": int(scheduler_line.group(1)) if scheduler_line else None,
            "scheduler_hook_ticks": int(scheduler_line.group(2)) if scheduler_line else None,
            "kernel_completion_ticks": int(kernel_line.group(1)) if kernel_line else None,
            "bytes": byte_counts, "qmp_quit_sent": qmp_sent, "qemu_snapshot": snapshot,
            "qemu_exit": returncode}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu", "payload", "sd-image", "kernel-elf", "out-dir"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=12.0, help="hung-VM watchdog in seconds")
    parser.add_argument("--serial-marker", help="optional unique kernel UART marker required after ELF entry")
    parser.add_argument("--allow-unlocked-dev", action="store_true",
                        help="require the exact UnlockedDev UART status for an unsigned local kernel")
    parser.add_argument("--require-irq", action="store_true",
                        help="also require a QEMU-observed CPU IRQ before passing the boot milestone")
    parser.add_argument("--qemu-global", action="append", default=[], metavar="DRIVER_PROPERTY",
                        help="optional QEMU -global driver=...,property=...,value=... (repeatable)")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    qemu, payload, sd_image, kernel, out_dir = (
        args.qemu.resolve(), args.payload.resolve(), args.sd_image.resolve(),
        args.kernel_elf.resolve(), args.out_dir.resolve(),
    )
    try:
        validate_payload(payload)
        validate_sd(sd_image)
        entry = kernel_entry(kernel)
        validate_qemu(qemu)
        out_dir.mkdir(parents=True, exist_ok=False)
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
    command = [str(qemu), "-machine", "tegrax1", "-m", "4G", "-bootloader", str(payload),
               "-display", "none", "-monitor", "none", "-serial", "stdio",
               "-d", "in_asm,int", "-D", "/dev/stderr",
               "-qmp", "", "-drive", f"if=sd,index=0,format=raw,file={sd_image},snapshot=on"]
    for option in args.qemu_global:
        if not option.startswith("driver=") or ",property=" not in option or ",value=" not in option:
            parser.error("--qemu-global must be driver=...,property=...,value=...")
        command.extend(["-global", option])
    with tempfile.TemporaryDirectory(prefix="dfqmp-") as temp_dir:
        socket_path = Path(temp_dir) / "qmp.sock"
        command[command.index("-qmp") + 1] = f"unix:{socket_path},server,nowait"
        marker = args.serial_marker.encode() if args.serial_marker else None
        result = asyncio.run(observe(command, socket_path, out_dir, entry, args.timeout,
                                     marker, args.allow_unlocked_dev, args.require_irq))
    receipt = {"scope": ("native_switch1_bpmp_to_unverified_dev_kernel_entry_in_tegra_qemu"
                         if args.allow_unlocked_dev else
                         "native_switch1_bpmp_to_signed_kernel_entry_in_tegra_qemu"),
               "qemu_machine": "tegrax1", "sd_snapshot": True,
               "requested_boot_policy": ("UnlockedDev (UNVERIFIED)" if args.allow_unlocked_dev
                                         else "Verified Tier-0"),
               "kernel_entry": f"0x{entry:016x}",
               "serial_marker_required": args.serial_marker,
               "irq_required": args.require_irq,
               "sha256": {"qemu": sha256_file(qemu), "payload": sha256_file(payload),
                          "sd_image": sha256_file(sd_image), "kernel_elf": sha256_file(kernel)},
               "command": command, **result,
               "limits": ["QEMU Tegra model only", "no physical Switch or userland proof"]}
    (out_dir / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({key: receipt[key] for key in ("result", "stop_reason", "seconds",
          "kernel_entry", "markers", "qemu_exit")}, indent=2))
    return 0 if receipt["result"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
