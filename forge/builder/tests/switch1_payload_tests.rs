use boot_board_android_abl::{AndroidStubConfig, StubPayloadInputs, build_android_arm64_image_stub};
use boot_board_tegra210_switch1::{
    ARMV4T_BRANCH_OVER_HEADER, SWITCH1_HEADER_TOTAL_SIZE, SWITCH1_PAYLOAD_MAGIC,
    SWITCH1_PAYLOAD_VERSION, Switch1PayloadHeader, parse_switch1_payload,
};
use forge_builder::switch1_payload::{
    SWITCH1_BPMP_IRAM_ENTRY, SWITCH1_BPMP_IRAM_STACK_TOP, SWITCH1_CCPLEX_STAGE1_PHYS,
    SWITCH1_PAYLOAD_MAX_BYTES, SWITCH1_STAGE1_ARMD_MAGIC, SWITCH1_STAGE1_BRANCH_OVER_HEADER,
    SWITCH1_STAGE1_MIN_BYTES, TEGRA_X1_IRAM_SPAN_BYTES, contains_wfe_nop_sled_stub,
    find_llvm_objcopy, patch_switch1_payload_header, validate_switch1_bpmp_payload,
    validate_switch1_stage1,
};

fn make_valid_bpmp_stage0(total_len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&ARMV4T_BRANCH_OVER_HEADER.to_le_bytes());
    let hdr = Switch1PayloadHeader {
        magic: SWITCH1_PAYLOAD_MAGIC,
        version: SWITCH1_PAYLOAD_VERSION,
        flags: 0x3,
        iram_entry: SWITCH1_BPMP_IRAM_ENTRY,
        iram_stack_top: SWITCH1_BPMP_IRAM_STACK_TOP,
        ccplex_entry_phys: SWITCH1_CCPLEX_STAGE1_PHYS,
        stage1_offset: SWITCH1_HEADER_TOTAL_SIZE as u32,
        stage1_size: 0,
        fdt_offset: 0,
        fdt_size: 0,
        payload_crc32: 0,
        total_size: 0,
        reserved: [0, 0],
    };
    buf[4..64].copy_from_slice(&hdr.to_le_bytes());
    // Real ARMv4T entry word at 0x40: `msr cpsr_c, #0xD3`
    buf[64..68].copy_from_slice(&0xE321_F0D3u32.to_le_bytes());
    for chunk in buf[68..].chunks_exact_mut(4) {
        chunk.copy_from_slice(&0xE1A0_0000u32.to_le_bytes());
    }
    patch_switch1_payload_header(&mut buf).expect("header patch must succeed");
    buf
}

fn make_valid_stage1_arm64(total_len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&SWITCH1_STAGE1_BRANCH_OVER_HEADER.to_le_bytes());
    buf[0x38..0x3C].copy_from_slice(&SWITCH1_STAGE1_ARMD_MAGIC);
    // Real AArch64 entry instructions at 0x40.. (`msr daifset, #0xf`; `mov sp, ...`; etc.)
    buf[0x40..0x44].copy_from_slice(&0xD503_4FDFu32.to_le_bytes());
    for (idx, chunk) in buf[0x44..].chunks_exact_mut(4).enumerate() {
        let word = if idx % 2 == 0 {
            0xD503_3F9Fu32 // dsb sy
        } else {
            0xD503_3FDFu32 // isb
        };
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    buf
}

#[test]
fn iram_ceiling_constants_enforce_safe_headroom() {
    assert_eq!(TEGRA_X1_IRAM_SPAN_BYTES, 196_608);
    assert_eq!(SWITCH1_PAYLOAD_MAX_BYTES, 126 * 1024);
    assert!(SWITCH1_PAYLOAD_MAX_BYTES < TEGRA_X1_IRAM_SPAN_BYTES);
    assert!(TEGRA_X1_IRAM_SPAN_BYTES - SWITCH1_PAYLOAD_MAX_BYTES >= 64 * 1024);
}

#[test]
fn validate_bpmp_payload_accepts_iram_sized_stage0_and_verifies_crc() {
    let mut payload = make_valid_bpmp_stage0(8192);
    let hdr = validate_switch1_bpmp_payload(&payload).expect("valid 8 KiB BPMP Stage-0 must pass");
    assert_eq!(hdr.iram_entry, SWITCH1_BPMP_IRAM_ENTRY);
    assert_eq!(hdr.total_size, 8192);
    assert!(parse_switch1_payload(&payload).is_ok());

    // Boundary check: exactly SWITCH1_PAYLOAD_MAX_BYTES is accepted
    let max_ok = make_valid_bpmp_stage0(SWITCH1_PAYLOAD_MAX_BYTES);
    assert!(validate_switch1_bpmp_payload(&max_ok).is_ok());

    let mut stack_overlap = make_valid_bpmp_stage0(8192);
    stack_overlap[24..28].copy_from_slice(&(SWITCH1_BPMP_IRAM_ENTRY + 8192 + 1024).to_le_bytes());
    assert!(validate_switch1_bpmp_payload(&stack_overlap).unwrap_err()
        .to_string().contains("overlaps IRAM end or reserved stack"));

    // Single-bit corruption must fail CRC32C check
    payload[100] ^= 0x01;
    assert!(validate_switch1_bpmp_payload(&payload).is_err());
}

#[test]
fn validate_bpmp_payload_rejects_oversized_iram_and_elf_or_stub_payloads() {
    // Strictly over 126 KiB safe limit
    let over_safe = make_valid_bpmp_stage0(SWITCH1_PAYLOAD_MAX_BYTES + 4);
    assert!(validate_switch1_bpmp_payload(&over_safe).is_err());

    // At or over Tegra X1's 196,608-byte IRAM span (e.g. accidental embedded KERNEL.ELF)
    let at_iram = make_valid_bpmp_stage0(TEGRA_X1_IRAM_SPAN_BYTES);
    assert!(validate_switch1_bpmp_payload(&at_iram).is_err());
    let over_iram = make_valid_bpmp_stage0(256 * 1024);
    assert!(validate_switch1_bpmp_payload(&over_iram).is_err());

    // Raw ELF and MZ binaries rejected
    let mut elf = vec![0u8; 4096];
    elf[0..4].copy_from_slice(b"\x7fELF");
    assert!(validate_switch1_bpmp_payload(&elf).is_err());

    let mut mz = vec![0u8; 4096];
    mz[0..2].copy_from_slice(b"MZ");
    assert!(validate_switch1_bpmp_payload(&mz).is_err());

    // Truncated payload rejected
    assert!(validate_switch1_bpmp_payload(&[0u8; 64]).is_err());

    // Legacy DFSTUB01 marker inside BPMP payload rejected
    let mut with_legacy_stub = make_valid_bpmp_stage0(4096);
    with_legacy_stub[256..264].copy_from_slice(b"DFSTUB01");
    patch_switch1_payload_header(&mut with_legacy_stub).unwrap();
    assert!(validate_switch1_bpmp_payload(&with_legacy_stub).is_err());
}

#[test]
fn validate_stage1_accepts_compiled_armd_and_rejects_wfe_nop_sled_and_tiny_stubs() {
    let valid = make_valid_stage1_arm64(8192);
    assert!(!contains_wfe_nop_sled_stub(&valid));
    validate_switch1_stage1(&valid).expect("valid 8 KiB AArch64 Stage-1 must pass");

    // 256-byte stub is rejected (< 4096 bytes)
    let tiny = make_valid_stage1_arm64(256);
    assert!(validate_switch1_stage1(&tiny).is_err());
    let just_under = make_valid_stage1_arm64(SWITCH1_STAGE1_MIN_BYTES - 4);
    assert!(validate_switch1_stage1(&just_under).is_err());

    // Synthesized >= 4096 B image with the exact legacy `wfe` NOP-sled stub at 0x5C..0x7C is rejected
    let mut wfe_stub = make_valid_stage1_arm64(8192);
    for off in (0x5C..0x78).step_by(4) {
        wfe_stub[off..off + 4].copy_from_slice(&0xD503_201Fu32.to_le_bytes());
    }
    wfe_stub[0x78..0x7C].copy_from_slice(&0xD503_205Fu32.to_le_bytes());
    assert!(contains_wfe_nop_sled_stub(&wfe_stub));
    assert!(validate_switch1_stage1(&wfe_stub).is_err());

    // Real output of `build_android_arm64_image_stub` is also caught and rejected!
    let mut fake_kernel = vec![0u8; 8192];
    fake_kernel[0..4].copy_from_slice(b"\x7fELF");
    fake_kernel[4] = 2; // ELFCLASS64
    fake_kernel[5] = 1; // ELFDATA2LSB
    fake_kernel[6] = 1; // EV_CURRENT
    fake_kernel[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    fake_kernel[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    fake_kernel[20..24].copy_from_slice(&1u32.to_le_bytes());
    fake_kernel[24..32].copy_from_slice(&0xffff_ffff_8000_1000u64.to_le_bytes());
    fake_kernel[32..40].copy_from_slice(&64u64.to_le_bytes());
    fake_kernel[52..54].copy_from_slice(&64u16.to_le_bytes());
    fake_kernel[54..56].copy_from_slice(&56u16.to_le_bytes());
    fake_kernel[56..58].copy_from_slice(&1u16.to_le_bytes());
    let android_stub = build_android_arm64_image_stub(
        &AndroidStubConfig::default(),
        &StubPayloadInputs {
            kernel_elf: &fake_kernel,
            kernel_sig: None,
            init_elf: None,
            binfs_pack: None,
            sysconfig: None,
            boot_policy: None,
        },
    )
    .unwrap();
    assert!(contains_wfe_nop_sled_stub(&android_stub));
    assert!(validate_switch1_stage1(&android_stub).is_err());

    // Bad branch, bad ARMd magic, and ELF at offset 0x00 / 0x40 are rejected
    let mut bad_branch = valid.clone();
    bad_branch[0..4].copy_from_slice(&0x1400_0001u32.to_le_bytes());
    assert!(validate_switch1_stage1(&bad_branch).is_err());

    let mut bad_magic = valid.clone();
    bad_magic[0x38..0x3C].copy_from_slice(b"NOPE");
    assert!(validate_switch1_stage1(&bad_magic).is_err());

    let mut elf_entry = valid.clone();
    elf_entry[0x40..0x44].copy_from_slice(b"\x7fELF");
    assert!(validate_switch1_stage1(&elf_entry).is_err());
}

#[test]
fn locates_llvm_objcopy_cleanly() {
    let path = find_llvm_objcopy().expect("find_llvm_objcopy must return a path");
    assert!(
        path.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|name| name.starts_with("llvm-objcopy"))
    );
}
