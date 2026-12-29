use boot_board_android_abl::{ARM64_BRANCH_OVER_HEADER, parse_android_arm64_image_stub};
use boot_board_tegra210_switch1::{ARMV4T_BRANCH_OVER_HEADER, SWITCH1_PAYLOAD_MAGIC};
use forge_builder::android_bootimg::{BOOT_IMAGE_PAGE_SIZE, parse_boot_img_v4};
use forge_builder::boot_images::pack_android_boot_img_if_needed;
use forge_builder::switch1_payload::{
    SWITCH1_PAYLOAD_MAX_BYTES, SWITCH1_STAGE1_ARMD_MAGIC, SWITCH1_STAGE1_BRANCH_OVER_HEADER,
    SWITCH1_STAGE1_MIN_BYTES, TEGRA_X1_IRAM_SPAN_BYTES, locate_switch1_board_dir,
    pack_switch1_payload_if_needed, should_pack_switch1_payload, validate_switch1_bpmp_payload,
    validate_switch1_stage1,
};
use forge_builder::{esp_stage, resolve_kernel_root};
use forge_manifest::MachineManifest;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn make_minimal_aarch64_elf() -> Vec<u8> {
    let mut elf = vec![0u8; 0x2000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0xffff_ffff_8000_1000u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&(1u32 | 4u32).to_le_bytes());
    elf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[ph + 16..ph + 24].copy_from_slice(&0xffff_ffff_8000_1000u64.to_le_bytes());
    elf[ph + 24..ph + 32].copy_from_slice(&0xffff_ffff_8000_1000u64.to_le_bytes());
    elf[ph + 32..ph + 40].copy_from_slice(&0x100u64.to_le_bytes());
    elf[ph + 40..ph + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[ph + 48..ph + 56].copy_from_slice(&4096u64.to_le_bytes());
    elf[0x1000..0x1004].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
    elf
}

#[test]
fn emits_switch1_bpmp_payload_and_standalone_sd_bundle_never_elf_at_entry() {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let work = std::env::temp_dir().join(format!("df_sw1_payload_test_{nanos}"));
    fs::create_dir_all(&work).unwrap();

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let profiles = resolve_kernel_root(&repo_root).join("forge/profiles");
    let sw1_path = profiles.join("nintendo-switch-1.toml");
    let sw1 = MachineManifest::load(&sw1_path).unwrap();
    assert!(should_pack_switch1_payload(&sw1));

    let s25 = MachineManifest::load(&profiles.join("samsung-s25-ultra-sm-s938w.toml")).unwrap();
    assert!(!should_pack_switch1_payload(&s25));

    let kernel_elf = make_minimal_aarch64_elf();
    let kernel_file = work.join("KERNEL.ELF");
    fs::write(&kernel_file, &kernel_elf).unwrap();
    let binfs = b"BINFS_SWITCH1_TEST";

    esp_stage::stage_esp(&sw1, &sw1_path, &work, None, &kernel_file, None, binfs).unwrap();
    assert!(work.join("esp/EFI/DINOFORGE/SYSCONFIG.BIN").is_file());

    let board_dir = locate_switch1_board_dir(&work).expect("Switch 1 board dir must resolve");
    let bpmp_manifest = board_dir.join("bpmp-stage0/Cargo.toml");
    let stage1_manifest = board_dir.join("stage1-aarch64/Cargo.toml");
    if !bpmp_manifest.is_file() || !stage1_manifest.is_file() {
        // While bpmp-stage0 / stage1-aarch64 are absent, packing must fail closed rather than
        // falling back to a stub or embedding KERNEL.ELF inside payload.bin.
        assert!(pack_switch1_payload_if_needed(&sw1, &kernel_file, binfs, &work).is_err());
        let _ = fs::remove_dir_all(&work);
        return;
    }

    let (payload_path, sd_dir) = pack_switch1_payload_if_needed(&sw1, &kernel_file, binfs, &work)
        .unwrap()
        .expect("Switch 1 must emit payload + SD dir");
    assert_eq!(
        payload_path.file_name().and_then(|s| s.to_str()),
        Some("dinoforge-nintendo-switch-1-payload.bin")
    );

    let payload = fs::read(&payload_path).unwrap();
    assert!(payload.len() >= 68 && payload.len() <= SWITCH1_PAYLOAD_MAX_BYTES);
    assert!(payload.len() < TEGRA_X1_IRAM_SPAN_BYTES);
    assert_eq!(&payload[0..4], &ARMV4T_BRANCH_OVER_HEADER.to_le_bytes());
    assert_ne!(&payload[0..4], b"\x7fELF");
    assert_eq!(&payload[4..12], &SWITCH1_PAYLOAD_MAGIC);
    let hdr = validate_switch1_bpmp_payload(&payload).unwrap();
    assert_eq!(hdr.iram_entry, 0x4001_0000);

    let stage1_esp = work.join("esp/EFI/DINOFORGE/STAGE1.BIN");
    assert!(stage1_esp.is_file(), "STAGE1.BIN must be staged into ESP");
    let stage1 = fs::read(&stage1_esp).unwrap();
    assert!(stage1.len() >= SWITCH1_STAGE1_MIN_BYTES);
    assert_eq!(&stage1[0..4], &SWITCH1_STAGE1_BRANCH_OVER_HEADER.to_le_bytes());
    assert_eq!(&stage1[0x38..0x3C], &SWITCH1_STAGE1_ARMD_MAGIC);
    validate_switch1_stage1(&stage1).unwrap();

    // Standalone SD layout checks
    assert!(sd_dir.join("payload.bin").is_file());
    assert!(sd_dir.join("README-SWITCH1.txt").is_file());
    assert!(sd_dir.join("EFI/DINOFORGE/STAGE1.BIN").is_file());
    assert!(sd_dir.join("EFI/DINOFORGE/KERNEL.ELF").is_file());
    assert!(sd_dir.join("EFI/DINOFORGE/SYSCONFIG.BIN").is_file());
    assert!(sd_dir.join("EFI/DINOFORGE/BINFS.PACK").is_file());
    assert_eq!(fs::read(sd_dir.join("payload.bin")).unwrap(), payload);
    assert_eq!(fs::read(sd_dir.join("EFI/DINOFORGE/STAGE1.BIN")).unwrap(), stage1);

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn rejects_v020_oversized_bpmp_payload_and_wait_loop_stage1() {
    // v0.2.0 originally shipped a 7,483,847-byte payload at 0x4001_0000.
    let oversized = vec![0u8; 7_483_847];
    let error = validate_switch1_bpmp_payload(&oversized).unwrap_err();
    assert!(error.to_string().contains("exceeds Tegra X1 IRAM"));

    let above_safe_limit = vec![0u8; SWITCH1_PAYLOAD_MAX_BYTES + 1];
    let error = validate_switch1_bpmp_payload(&above_safe_limit).unwrap_err();
    assert!(error.to_string().contains("exceeds safe IRAM limit"));

    let mut placeholder = vec![0u8; SWITCH1_STAGE1_MIN_BYTES];
    placeholder[0..4].copy_from_slice(&SWITCH1_STAGE1_BRANCH_OVER_HEADER.to_le_bytes());
    placeholder[0x38..0x3C].copy_from_slice(&SWITCH1_STAGE1_ARMD_MAGIC);
    placeholder[0x40..0x44].copy_from_slice(&0xD503_4FDFu32.to_le_bytes());
    for word in placeholder[0x5C..0x78].chunks_exact_mut(4) {
        word.copy_from_slice(&0xD503_201Fu32.to_le_bytes());
    }
    placeholder[0x78..0x7C].copy_from_slice(&0xD503_205Fu32.to_le_bytes());
    let error = validate_switch1_stage1(&placeholder).unwrap_err();
    assert!(error.to_string().contains("forbidden `wfe` NOP-sled"));
}

#[test]
fn android_bootimg_v4_packs_executable_armd_stub_never_raw_elf_at_entry() {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let work = std::env::temp_dir().join(format!("df_abl_bootimg_test_{nanos}"));
    fs::create_dir_all(&work).unwrap();

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let profiles = resolve_kernel_root(&repo_root).join("forge/profiles");
    let kernel_elf = make_minimal_aarch64_elf();
    let kernel_file = work.join("KERNEL.ELF");
    fs::write(&kernel_file, &kernel_elf).unwrap();
    let binfs = b"BINFS_ANDROID_TEST";

    for profile in ["samsung-s25-ultra-sm-s938w.toml", "moto-edge70-fusion.toml"] {
        let p_path = profiles.join(profile);
        let manifest = MachineManifest::load(&p_path).unwrap();
        let sub_out = work.join(&manifest.machine.id);
        fs::create_dir_all(&sub_out).unwrap();
        esp_stage::stage_esp(&manifest, &p_path, &sub_out, None, &kernel_file, None, binfs).unwrap();

        let boot_img = pack_android_boot_img_if_needed(&manifest, &kernel_file, binfs, &sub_out)
            .unwrap()
            .expect("phone profile must emit boot.img");
        let raw = fs::read(&boot_img).unwrap();
        assert_eq!(raw.len() % BOOT_IMAGE_PAGE_SIZE, 0);

        let parsed = parse_boot_img_v4(&raw).unwrap();
        assert!(parsed.has_valid_arm64_header());
        assert_eq!(&parsed.kernel[0..4], &ARM64_BRANCH_OVER_HEADER.to_le_bytes());
        assert_ne!(&parsed.kernel[0..4], b"\x7fELF");
        assert_ne!(&parsed.kernel[64..68], b"\x7fELF");
        assert_ne!(&parsed.kernel[64..66], b"MZ");
        assert_ne!(&parsed.kernel[64..68], &[0, 0, 0, 0]);

        let stub = parse_android_arm64_image_stub(parsed.kernel).unwrap();
        assert_eq!(stub.kernel_elf, kernel_elf.as_slice());
        assert_eq!(stub.binfs_pack, Some(binfs.as_slice()));
        assert!(stub.sysconfig.is_some());
        assert_eq!(parsed.ramdisk, binfs);
    }

    let _ = fs::remove_dir_all(&work);
}
