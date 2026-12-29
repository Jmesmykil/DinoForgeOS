use anyhow::{Context, Result, bail};
use boot_board_tegra210_switch1::{
    ARMV4T_BRANCH_OVER_HEADER, SWITCH1_HEADER_TOTAL_SIZE, SWITCH1_PAYLOAD_MAGIC,
    Switch1PayloadHeader, parse_switch1_payload,
};
use forge_manifest::{ArchKind, MachineManifest};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Tegra X1 BPMP IRAM usable span (`0x4001_0000..0x4004_0000` = 192 KiB).
pub const TEGRA_X1_IRAM_SPAN_BYTES: usize = 196_608;
/// Hard safe IRAM ceiling for `payload.bin` (126 KiB), leaving stack/heap headroom below `0x4004_0000`.
pub const SWITCH1_PAYLOAD_MAX_BYTES: usize = 126 * 1024;
/// Minimum acceptable size for the real compiled AArch64 Stage-1 (`STAGE1.BIN`) binary.
pub const SWITCH1_STAGE1_MIN_BYTES: usize = 4096;
/// AArch64 `b +0x40` instruction at offset `0x00` of an `ARMd` flat image.
pub const SWITCH1_STAGE1_BRANCH_OVER_HEADER: u32 = 0x1400_0010;
/// Linux ARM64 `Image` magic (`"ARM\x64"`) at offset `0x38`.
pub const SWITCH1_STAGE1_ARMD_MAGIC: [u8; 4] = *b"ARM\x64";

const _: () = assert!(SWITCH1_PAYLOAD_MAX_BYTES < TEGRA_X1_IRAM_SPAN_BYTES);

/// Tegra210 BPMP IRAM entry point for `payload.bin` (`0x4001_0000`).
pub const SWITCH1_BPMP_IRAM_ENTRY: u32 = 0x4001_0000;
/// Tegra210 BPMP IRAM stack top (`0x4003_F000`).
pub const SWITCH1_BPMP_IRAM_STACK_TOP: u32 = 0x4003_F000;
/// Tegra210 CCPLEX AArch64 Stage-1 load/entry physical address (`0x8008_0000`).
pub const SWITCH1_CCPLEX_STAGE1_PHYS: u64 = 0x8008_0000;
/// Tegra210 Secure Boot (`SB`) base (`0x6000_C200`).
pub const SWITCH1_SB_BASE: u32 = 0x6000_C200;
/// Tegra210 Flow Controller base (`0x6000_7000`).
pub const SWITCH1_FLOW_BASE: u32 = 0x6000_7000;

fn crc32c_sw(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc: u32 = !0;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (POLY & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// Returns `true` when `manifest` should emit standalone `dinoforge-nintendo-switch-1-payload.bin`,
/// `EFI/DINOFORGE/STAGE1.BIN`, and `switch1-sdcard/`.
pub fn should_pack_switch1_payload(manifest: &MachineManifest) -> bool {
    manifest.machine.arch == ArchKind::Aarch64 && manifest.machine.id == "nintendo-switch-1"
}

/// Locates `llvm-objcopy` from `rustc --print sysroot` (`<sysroot>/lib/rustlib/<host>/bin/llvm-objcopy`),
/// falling back to `llvm-objcopy` in `PATH`.
pub fn find_llvm_objcopy() -> Result<PathBuf> {
    let sysroot_out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .context("failed to run `rustc --print sysroot`")?;
    if !sysroot_out.status.success() {
        return Ok(PathBuf::from("llvm-objcopy"));
    }
    let rustlib = PathBuf::from(String::from_utf8_lossy(&sysroot_out.stdout).trim()).join("lib/rustlib");
    let mut dirs = Vec::new();
    if let Ok(ver) = Command::new("rustc").arg("-vV").output()
        && ver.status.success()
        && let Some(host) = String::from_utf8_lossy(&ver.stdout)
            .lines()
            .find_map(|l| l.strip_prefix("host:").map(str::trim))
            .filter(|s| !s.is_empty())
    {
        dirs.push(rustlib.join(host).join("bin"));
    }
    for entry in fs::read_dir(&rustlib).into_iter().flatten().flatten() {
        dirs.push(entry.path().join("bin"));
    }
    for dir in dirs {
        for exe in ["llvm-objcopy", "llvm-objcopy.exe"] {
            let p = dir.join(exe);
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    Ok(PathBuf::from("llvm-objcopy"))
}

/// Resolves `<kernel_root>/boot/boards/tegra210_switch1` across split-submodule and flat layouts.
pub fn locate_switch1_board_dir(out_dir: &Path) -> Result<PathBuf> {
    let mut roots: Vec<PathBuf> = out_dir.ancestors().map(Path::to_path_buf).collect();
    if let Ok(cwd) = std::env::current_dir() {
        roots.extend(cwd.ancestors().map(Path::to_path_buf));
    }
    roots.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
    for root in roots {
        let board = crate::pipeline::resolve_kernel_root(&root).join("boot/boards/tegra210_switch1");
        if board.is_dir() {
            return Ok(board);
        }
    }
    bail!("unable to locate boot/boards/tegra210_switch1 relative to {}", out_dir.display());
}

/// Patches `total_size` and `payload_crc32` (CRC32C over `[64..]`) inside the 64-byte `DFSW1PL\0`
/// header of a compiled flat BPMP Stage-0 binary.
pub fn patch_switch1_payload_header(payload_bytes: &mut [u8]) -> Result<Switch1PayloadHeader> {
    if payload_bytes.len() < SWITCH1_HEADER_TOTAL_SIZE + 4 {
        bail!("Switch 1 BPMP payload too short ({} bytes < 68)", payload_bytes.len());
    }
    if payload_bytes[0..4] != ARMV4T_BRANCH_OVER_HEADER.to_le_bytes() {
        bail!("Switch 1 BPMP payload missing ARMv4T 0xEA00_000E entry branch");
    }
    if payload_bytes[4..12] != SWITCH1_PAYLOAD_MAGIC {
        bail!("Switch 1 BPMP payload missing DFSW1PL\\0 header magic");
    }
    let total_size = u32::try_from(payload_bytes.len())
        .map_err(|_| anyhow::anyhow!("Switch 1 BPMP payload size overflows u32"))?;
    let crc = crc32c_sw(&payload_bytes[SWITCH1_HEADER_TOTAL_SIZE..]);
    payload_bytes[52..56].copy_from_slice(&crc.to_le_bytes());
    payload_bytes[56..60].copy_from_slice(&total_size.to_le_bytes());
    Switch1PayloadHeader::from_le_bytes(&payload_bytes[4..64])
        .map_err(|e| anyhow::anyhow!("Switch 1 BPMP payload header invalid after patch: {e}"))
}

/// Enforces the hard Tegra X1 IRAM-size (`<= 126 KiB`, strictly `< 196,608` bytes), header,
/// CRC32C, and non-ELF validation gate on `payload.bin`.
pub fn validate_switch1_bpmp_payload(payload_bytes: &[u8]) -> Result<Switch1PayloadHeader> {
    let len = payload_bytes.len();
    if len < SWITCH1_HEADER_TOTAL_SIZE + 4 {
        bail!("Switch 1 BPMP payload too short ({len} bytes < 68)");
    }
    if &payload_bytes[0..4] == b"\x7fELF" || &payload_bytes[0..2] == b"MZ" {
        bail!("Switch 1 BPMP payload must be a flat ARMv4T binary, not ELF/MZ");
    }
    if len >= TEGRA_X1_IRAM_SPAN_BYTES {
        bail!(
            "Switch 1 BPMP payload ({len} B) exceeds Tegra X1 IRAM ({TEGRA_X1_IRAM_SPAN_BYTES} B); \
             KERNEL.ELF/BINFS.PACK must NEVER be embedded in payload.bin"
        );
    }
    if len > SWITCH1_PAYLOAD_MAX_BYTES {
        bail!("Switch 1 BPMP payload ({len} B) exceeds safe IRAM limit ({SWITCH1_PAYLOAD_MAX_BYTES} B / 126 KiB)");
    }
    if payload_bytes[0..4] != ARMV4T_BRANCH_OVER_HEADER.to_le_bytes() {
        bail!("Switch 1 BPMP payload missing ARMv4T 0xEA00_000E entry branch");
    }
    if payload_bytes[4..12] != SWITCH1_PAYLOAD_MAGIC {
        bail!("Switch 1 BPMP payload missing DFSW1PL\\0 magic");
    }
    if &payload_bytes[64..68] == b"\x7fELF" || payload_bytes[64..68] == [0, 0, 0, 0] {
        bail!("Switch 1 BPMP payload has invalid ARMv4T entry word at offset 0x40");
    }
    if payload_bytes.windows(8).any(|w| w == b"DFSTUB01") {
        bail!("Switch 1 BPMP payload must not embed legacy DFSTUB01 Android stub payload");
    }
    let hdr = Switch1PayloadHeader::from_le_bytes(&payload_bytes[4..64])
        .map_err(|e| anyhow::anyhow!("Switch 1 BPMP payload header parse failed: {e}"))?;
    if hdr.iram_entry != SWITCH1_BPMP_IRAM_ENTRY {
        bail!("Switch 1 BPMP iram_entry 0x{:08X} != 0x{:08X}", hdr.iram_entry, SWITCH1_BPMP_IRAM_ENTRY);
    }
    let image_end = hdr.iram_entry.checked_add(len as u32)
        .context("Switch 1 BPMP image end overflows u32")?;
    let stack_floor = hdr.iram_stack_top.checked_sub(4096)
        .context("Switch 1 BPMP stack has no 4 KiB reserve")?;
    let iram_end = SWITCH1_BPMP_IRAM_ENTRY + TEGRA_X1_IRAM_SPAN_BYTES as u32;
    if image_end > iram_end || hdr.iram_stack_top > iram_end || image_end > stack_floor {
        bail!("Switch 1 BPMP image overlaps IRAM end or reserved stack");
    }
    if hdr.total_size as usize != len {
        bail!("Switch 1 BPMP total_size ({}) != actual length ({len})", hdr.total_size);
    }
    let actual_crc = crc32c_sw(&payload_bytes[SWITCH1_HEADER_TOTAL_SIZE..]);
    if actual_crc != hdr.payload_crc32 {
        bail!("Switch 1 BPMP CRC32C mismatch (header 0x{:08X}, computed 0x{:08X})", hdr.payload_crc32, actual_crc);
    }
    if hdr.stage1_offset as usize >= SWITCH1_HEADER_TOTAL_SIZE {
        parse_switch1_payload(payload_bytes)
            .map_err(|e| anyhow::anyhow!("Switch 1 payload cross-check failed: {e}"))?;
    }
    Ok(hdr)
}

/// Returns `true` when `stage1_bytes` contains the forbidden legacy `wfe` NOP-sled placeholder stub
/// (`7 x 0xD503_201F` NOPs at `0x5C..0x78` followed by `0xD503_205F` `wfe` at `0x78..0x7C`).
pub fn contains_wfe_nop_sled_stub(stage1_bytes: &[u8]) -> bool {
    if stage1_bytes.len() < 0x7C {
        return false;
    }
    let nop = 0xD503_201Fu32.to_le_bytes();
    let wfe = 0xD503_205Fu32.to_le_bytes();
    stage1_bytes[0x5C..0x78].chunks_exact(4).all(|w| w == nop) && stage1_bytes[0x78..0x7C] == wfe
}

/// Enforces the hard Stage-1 non-stub validation gate on `EFI/DINOFORGE/STAGE1.BIN`.
pub fn validate_switch1_stage1(stage1_bytes: &[u8]) -> Result<()> {
    if stage1_bytes.len() < SWITCH1_STAGE1_MIN_BYTES {
        bail!(
            "Switch 1 STAGE1.BIN too small ({} B < {SWITCH1_STAGE1_MIN_BYTES} B); \
             must be real compiled Rust+AArch64 Stage-1, not a placeholder stub",
            stage1_bytes.len()
        );
    }
    if &stage1_bytes[0..4] == b"\x7fELF" || &stage1_bytes[0..2] == b"MZ" {
        bail!("Switch 1 STAGE1.BIN must be a flat AArch64 image, not ELF/MZ");
    }
    if stage1_bytes[0..4] != SWITCH1_STAGE1_BRANCH_OVER_HEADER.to_le_bytes() {
        bail!("Switch 1 STAGE1.BIN missing AArch64 `b +0x40` (0x1400_0010) header branch");
    }
    if stage1_bytes[0x38..0x3C] != SWITCH1_STAGE1_ARMD_MAGIC {
        bail!("Switch 1 STAGE1.BIN missing `ARM\\x64` magic at offset 0x38");
    }
    if &stage1_bytes[0x40..0x44] == b"\x7fELF"
        || &stage1_bytes[0x40..0x42] == b"MZ"
        || stage1_bytes[0x40..0x44] == [0, 0, 0, 0]
    {
        bail!("Switch 1 STAGE1.BIN has invalid AArch64 entry instruction at offset 0x40");
    }
    if contains_wfe_nop_sled_stub(stage1_bytes) {
        bail!("Switch 1 STAGE1.BIN contains the forbidden `wfe` NOP-sled placeholder stub at 0x5C..0x7C");
    }
    Ok(())
}

fn parse_cargo_bin_name(manifest_path: &Path) -> Option<String> {
    let text = fs::read_to_string(manifest_path).ok()?;
    let (mut section, mut pkg, mut bin) = ("", None, None);
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            section = line;
        } else if let Some(val) = line.strip_prefix("name").and_then(|r| r.trim_start().strip_prefix('=')) {
            let val = val.trim().trim_matches(['"', '\'']);
            if !val.is_empty() {
                if section == "[[bin]]" && bin.is_none() {
                    bin = Some(val.to_string());
                } else if section == "[package]" && pkg.is_none() {
                    pkg = Some(val.to_string());
                }
            }
        }
    }
    bin.or(pkg)
}

fn resolve_built_elf(manifest_path: &Path, release_dir: &Path) -> Result<PathBuf> {
    if let Some(name) = parse_cargo_bin_name(manifest_path) {
        let candidate = release_dir.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    for entry in fs::read_dir(release_dir).into_iter().flatten().flatten() {
        let path = entry.path();
        let skip = matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("d" | "rlib" | "rmeta" | "a" | "so" | "o" | "bin")
        );
        if path.is_file() && !skip && fs::read(&path).is_ok_and(|h| h.starts_with(b"\x7fELF")) {
            return Ok(path);
        }
    }
    bail!("failed to locate compiled ELF for {} under {}", manifest_path.display(), release_dir.display());
}

fn build_and_objcopy_stage(
    stage_dir: &Path,
    target: &str,
    build_std_core: bool,
    target_dir: &Path,
    objcopy: &Path,
    out_bin: &Path,
) -> Result<Vec<u8>> {
    let manifest = stage_dir.join("Cargo.toml");
    if !manifest.is_file() {
        bail!("missing Switch 1 boot stage manifest at {}", manifest.display());
    }
    let m_str = manifest.to_str().context("non-UTF8 stage manifest path")?;
    let td_str = target_dir.to_str().context("non-UTF8 stage target-dir path")?;
    let mut args = vec!["build", "--manifest-path", m_str];
    if build_std_core {
        args.extend(["-Z", "build-std=core"]);
    }
    args.extend(["--target", target, "--release", "--target-dir", td_str]);
    let status = Command::new("cargo")
        .current_dir(stage_dir)
        .args(&args)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .status()
        .with_context(|| format!("failed to invoke cargo {:?}", args))?;
    if !status.success() {
        bail!("cargo build failed with status {status}: {:?}", args);
    }
    let elf = resolve_built_elf(&manifest, &target_dir.join(target).join("release"))?;
    let oc = Command::new(objcopy)
        .args(["-O", "binary"])
        .arg(&elf)
        .arg(out_bin)
        .status()
        .with_context(|| format!("failed to invoke {}", objcopy.display()))?;
    if !oc.success() {
        bail!("{} -O binary {} {} failed with status {oc}", objcopy.display(), elf.display(), out_bin.display());
    }
    fs::read(out_bin).with_context(|| format!("failed to read extracted binary at {}", out_bin.display()))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let (src_p, dst_p) = (entry.path(), dst.join(entry.file_name()));
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&src_p, &dst_p)?;
        } else if entry.file_type()?.is_file() {
            fs::copy(&src_p, &dst_p)?;
        }
    }
    Ok(())
}

/// Compiles the real Tegra X1 two-stage Switch 1 bootloader (`bpmp-stage0` ARMv4T `<= 126 KiB`
/// `payload.bin` + bare-metal `stage1-aarch64` `EFI/DINOFORGE/STAGE1.BIN`), enforces hard IRAM
/// and non-stub gates, and stages `switch1-sdcard/`.
pub fn pack_switch1_payload_if_needed(
    manifest: &MachineManifest,
    _built_kernel: &Path,
    _binfs_pack: &[u8],
    out_dir: &Path,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let payload_path = out_dir.join(format!("dinoforge-{}-payload.bin", manifest.machine.id));
    if !should_pack_switch1_payload(manifest) {
        let _ = fs::remove_file(&payload_path);
        return Ok(None);
    }

    let board_dir = locate_switch1_board_dir(out_dir)?;
    let objcopy = find_llvm_objcopy()?;

    println!("[forge] Building Switch 1 ARMv4T BPMP Stage-0 (armv4t-none-eabi)...");
    let mut payload_bytes = build_and_objcopy_stage(
        &board_dir.join("bpmp-stage0"), "armv4t-none-eabi", true,
        &out_dir.join("switch1-bpmp-target"), &objcopy, &payload_path,
    )?;
    let hdr = patch_switch1_payload_header(&mut payload_bytes)
        .and_then(|_| validate_switch1_bpmp_payload(&payload_bytes))
        .inspect_err(|_| { let _ = fs::remove_file(&payload_path); })?;
    fs::write(&payload_path, &payload_bytes)
        .with_context(|| format!("failed to write Switch 1 payload to {}", payload_path.display()))?;

    println!("[forge] Building Switch 1 AArch64 Stage-1 (aarch64-unknown-none)...");
    let efi_df_dir = out_dir.join("esp/EFI/DINOFORGE");
    fs::create_dir_all(&efi_df_dir)?;
    let stage1_path = efi_df_dir.join("STAGE1.BIN");
    let stage1_bytes = build_and_objcopy_stage(
        &board_dir.join("stage1-aarch64"), "aarch64-unknown-none", false,
        &out_dir.join("switch1-stage1-target"), &objcopy, &stage1_path,
    )?;
    validate_switch1_stage1(&stage1_bytes)
        .inspect_err(|_| { let _ = fs::remove_file(&stage1_path); })?;

    let sd_dir = out_dir.join("switch1-sdcard");
    let _ = fs::remove_dir_all(&sd_dir);
    fs::create_dir_all(&sd_dir)?;
    copy_dir_recursive(&out_dir.join("esp"), &sd_dir)?;
    fs::copy(&payload_path, sd_dir.join("payload.bin"))?;
    fs::write(sd_dir.join("README-SWITCH1.txt"), SWITCH1_README)?;
    println!(
        "[forge] Emitted Switch 1 BPMP Stage-0 ({} B <= {} B IRAM limit, 0x{:08X}) and STAGE1.BIN ({} B) at {}",
        payload_bytes.len(),
        SWITCH1_PAYLOAD_MAX_BYTES,
        hdr.iram_entry,
        stage1_bytes.len(),
        payload_path.display()
    );
    Ok(Some((payload_path, sd_dir)))
}

const SWITCH1_README: &str = "\
DinoForgeOS - Nintendo Switch 1 (HAC-001 T210 / Mariko T210B01) Standalone Bundle
================================================================================
- Root `payload.bin` (<= 126 KiB): Compiled ARMv4T/BPMP Stage-0 (`0x4001_0000` IRAM) for RCM,
  modchip SD root boot, or Hekate Payloads chainloading. Brings up PMIC/LPDDR4/SDMMC1 and loads
  `EFI/DINOFORGE/STAGE1.BIN` into DRAM `0x8008_0000`.
- `EFI/DINOFORGE/STAGE1.BIN`: Compiled bare-metal AArch64 Stage-1 (`ARMd`) that verifies and
  loads `EFI/DINOFORGE/KERNEL.ELF` (+ `KERNEL.SIG`, `SYSCONFIG.BIN`) with HHDM & BootInfo.
- Includes Tablet UI (`form_factor = \"tablet\"`) and Loom Maxwell sm_53 (`gm20b`) shaders.
";
