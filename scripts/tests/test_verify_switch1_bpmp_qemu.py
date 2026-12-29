"""Process-level tests for the event-driven Tegra BPMP boot gate."""

from pathlib import Path
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest


GATE = Path(__file__).resolve().parents[1] / "verify-switch1-bpmp-qemu.py"
ENTRY = 0xFFFFFFFF800B8A38

FAKE_QEMU = r'''#!/usr/bin/env python3
import json
import os
import socket
import sys
import time

if sys.argv[1:] == ["-machine", "help"]:
    print("tegrax1  NVIDIA Tegra X1")
    raise SystemExit(0)

spec = sys.argv[sys.argv.index("-qmp") + 1]
path = spec.removeprefix("unix:").split(",", 1)[0]
server = socket.socket(socket.AF_UNIX)
server.bind(path)
server.listen(1)
sys.stdout.write("[DINOBOOT-BPMP] STAGE1.BIN loaded @0x80080000\n")
sys.stdout.write("[DINOBOOT-STAGE1] AArch64 EL1 online\n")
if os.environ.get("FAKE_UNLOCKED") == "1":
    sys.stdout.write("[boot/pki] UnlockedDev mode: unsigned kernel -> status=UnlockedDev (UNVERIFIED)\n")
else:
    sys.stdout.write("[boot/pki] Verified Tier-0 kernel signature\n")
sys.stdout.write("[sched] switches=8 timer_ticks=3 hook_ticks=2\n")
if os.environ.get("FAKE_FATAL") == "1":
    sys.stdout.write("[DINOBOOT-STAGE1] FATAL: synthetic failure\n")
else:
    if os.environ.get("FAKE_UNDEF") == "1":
        sys.stderr.write("Taking exception 1 [Undefined Instruction] on CPU 0\n")
        sys.stderr.flush()
        time.sleep(0.03)
    if os.environ.get("FAKE_IRQ") == "1":
        sys.stderr.write("Taking exception 5 [IRQ] on CPU 0\n")
        sys.stderr.flush()
        time.sleep(0.03)
    if os.environ.get("FAKE_SVC") == "1":
        sys.stderr.write("Taking exception 2 [SVC] on CPU 0\n")
        sys.stderr.flush()
        time.sleep(0.03)
    sys.stderr.write("0xffffffff800b8a38: mov x0, x0\n")
    sys.stdout.write("[kernel] online\n")
sys.stdout.flush()
sys.stderr.flush()
conn, _ = server.accept()
conn.sendall(b'{"QMP":{"version":{"qemu":{"major":9,"minor":0,"micro":0},"package":""},"capabilities":[]}}\n')
with conn.makefile("rb") as stream:
    for raw in stream:
        command = json.loads(raw)["execute"]
        conn.sendall(b'{"return":{}}\n')
        if command == "quit":
            break
conn.close()
server.close()
'''


class TegraGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="df-bpmp-gate-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.qemu = self.root / "qemu-system-aarch64"
        self.qemu.write_text(FAKE_QEMU)
        self.qemu.chmod(0o755)
        self.payload = self.root / "payload.bin"
        image = bytearray(68)
        struct.pack_into("<I", image, 0, 0xEA00000E)
        image[4:12] = b"DFSW1PL\0"
        struct.pack_into("<II", image, 20, 0x40010000, 0x4003FC00)
        struct.pack_into("<I", image, 56, len(image))
        self.payload.write_bytes(image)
        self.sd = self.root / "sd.img"
        self.sd.write_bytes(b"\0" * 1024)
        self.kernel = self.root / "KERNEL.ELF"
        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", elf, 18, 183)
        struct.pack_into("<Q", elf, 24, ENTRY)
        self.kernel.write_bytes(elf)

    def run_gate(self, *, fatal=False, marker=None, qemu_globals=(), unlocked=False,
                 allow_unlocked_dev=False, irq=False, svc=False, undef=False,
                 require_irq=False, timeout="3"):
        out = self.root / "out"
        command = [sys.executable, str(GATE), "--qemu", str(self.qemu),
                   "--payload", str(self.payload), "--sd-image", str(self.sd),
                   "--kernel-elf", str(self.kernel), "--out-dir", str(out),
                   "--timeout", timeout]
        if marker:
            command.extend(["--serial-marker", marker])
        if allow_unlocked_dev:
            command.append("--allow-unlocked-dev")
        if require_irq:
            command.append("--require-irq")
        for option in qemu_globals:
            command.extend(["--qemu-global", option])
        env = dict(os.environ, FAKE_FATAL="1" if fatal else "0",
                   FAKE_UNLOCKED="1" if unlocked else "0",
                   FAKE_IRQ="1" if irq else "0",
                   FAKE_SVC="1" if svc else "0",
                   FAKE_UNDEF="1" if undef else "0")
        proc = subprocess.run(command, capture_output=True, text=True, env=env, timeout=8,
                              check=False)
        return proc, json.loads((out / "receipt.json").read_text())

    def test_kernel_entry_and_optional_serial_marker_quit_qemu(self):
        proc, receipt = self.run_gate(marker="[kernel] online")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(receipt["stop_reason"], "kernel_serial_milestone")
        self.assertTrue(receipt["markers"]["kernel_entry"])
        self.assertTrue(receipt["markers"]["serial_milestone"])
        self.assertTrue(receipt["qmp_quit_sent"])
        self.assertEqual(receipt["qemu_exit"], 0)
        self.assertEqual(receipt["scheduler_timer_ticks"], 3)
        self.assertEqual(receipt["scheduler_hook_ticks"], 2)
        self.assertIn("snapshot=on", " ".join(receipt["command"]))
        self.assertNotIn("-global", receipt["command"])
        self.assertEqual(receipt["observed_boot_status"], "Verified")

    def test_unlocked_dev_requires_opt_in_and_exact_uart_claim(self):
        proc, receipt = self.run_gate(unlocked=True, allow_unlocked_dev=True,
                                      marker="[kernel] online")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(receipt["stop_reason"], "unverified_kernel_serial_milestone")
        self.assertEqual(receipt["observed_boot_status"], "UnlockedDev (UNVERIFIED)")
        self.assertFalse(receipt["markers"]["tier0_verified"])
        self.assertTrue(receipt["markers"]["unlocked_dev_unverified"])

    def test_unlocked_claim_rejected_by_signed_default(self):
        proc, receipt = self.run_gate(unlocked=True)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(receipt["stop_reason"], "unexpected_boot_policy")

    def test_signed_claim_rejected_by_unlocked_mode(self):
        proc, receipt = self.run_gate(allow_unlocked_dev=True)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(receipt["stop_reason"], "unexpected_boot_policy")

    def test_irq_and_svc_are_recorded_without_stopping_kernel_milestone(self):
        proc, receipt = self.run_gate(irq=True, svc=True, require_irq=True,
                                      marker="[kernel] online")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(receipt["stop_reason"], "kernel_serial_milestone")
        self.assertEqual(receipt["exception_count"], 2)
        self.assertEqual(receipt["exception_types"], ["IRQ", "SVC"])
        self.assertEqual(receipt["exception_counts_by_type"], {"IRQ": 1, "SVC": 1})
        self.assertFalse(receipt["markers"]["fatal_exception"])

    def test_required_irq_cannot_be_inferred_from_serial_milestone(self):
        proc, receipt = self.run_gate(require_irq=True, marker="[kernel] online",
                                      timeout="0.3")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(receipt["stop_reason"], "watchdog_missing_irq")
        self.assertTrue(receipt["markers"]["serial_milestone"])
        self.assertEqual(receipt["exception_counts_by_type"], {})

    def test_undefined_instruction_stops_before_kernel_milestone(self):
        proc, receipt = self.run_gate(undef=True, marker="[kernel] online")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(receipt["stop_reason"], "qemu_exception")
        self.assertEqual(receipt["exception_types"], ["Undefined Instruction"])
        self.assertTrue(receipt["markers"]["fatal_exception"])

    def test_optional_qemu_global_is_explicit(self):
        option = "driver=tegra.gpio,property=reset-value-bank5-port3,value=0xc0"
        proc, receipt = self.run_gate(qemu_globals=(option,))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(option, receipt["command"])

    def test_fatal_marker_fails_and_quits_qemu(self):
        proc, receipt = self.run_gate(fatal=True)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(receipt["stop_reason"], "serial_fatal_marker")
        self.assertTrue(receipt["qmp_quit_sent"])
        self.assertEqual(receipt["qemu_exit"], 0)

    def test_rejects_device_instead_of_sd_image(self):
        if not Path("/dev/null").exists():
            self.skipTest("/dev/null unavailable")
        out = self.root / "out"
        proc = subprocess.run([sys.executable, str(GATE), "--qemu", str(self.qemu),
                               "--payload", str(self.payload), "--sd-image", "/dev/null",
                               "--kernel-elf", str(self.kernel), "--out-dir", str(out)],
                              capture_output=True, text=True, timeout=5, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("block devices are refused", proc.stderr)
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
