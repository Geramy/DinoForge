use dinoforge_boot::dram_opp::{
    UEFI_AMD_STRIX_HALO_OPPS_KHZ, UEFI_GENERIC_OPPS_KHZ, build_uefi_dram_opp_table,
    classify_uefi_dram_platform, parse_smbios_max_memory_mts,
};
use runtime_abi::{
    DRAM_OPP_FLAG_BOOT_ACTIVE, DRAM_OPP_FLAG_FIRMWARE_OWNED, DRAM_OPP_FLAG_TRAINED, DRAM_OPP_MAGIC,
    DramPlatformKind, read_raw_dram_opp_table, write_raw_dram_opp_table,
};

#[test]
fn uefi_platform_classification_and_default_ladders() {
    assert_eq!(
        classify_uefi_dram_platform(b"AuthenticAMD", None),
        DramPlatformKind::AmdSmuUefi
    );
    assert_eq!(
        classify_uefi_dram_platform(b"GenuineIntel", Some(b"profile = \"amd-strix-halo-395\"")),
        DramPlatformKind::AmdSmuUefi
    );
    assert_eq!(
        classify_uefi_dram_platform(b"GenuineIntel", Some(b"profile = \"qemu-x86_64\"")),
        DramPlatformKind::GenericUefi
    );

    let amd = build_uefi_dram_opp_table(DramPlatformKind::AmdSmuUefi, 65536, None);
    assert!(amd.is_valid());
    assert_eq!(amd.magic, DRAM_OPP_MAGIC);
    assert_eq!(amd.opp_count as usize, UEFI_AMD_STRIX_HALO_OPPS_KHZ.len());
    assert_eq!(amd.active_entry().unwrap().freq_khz, 4_000_000);
    for (i, &f) in UEFI_AMD_STRIX_HALO_OPPS_KHZ.iter().enumerate() {
        let e = amd.entries[i];
        assert_eq!(e.freq_khz, f);
        assert_ne!(e.flags & DRAM_OPP_FLAG_FIRMWARE_OWNED, 0);
        assert_ne!(e.flags & DRAM_OPP_FLAG_TRAINED, 0);
    }
    assert_ne!(amd.entries[4].flags & DRAM_OPP_FLAG_BOOT_ACTIVE, 0);

    let generic = build_uefi_dram_opp_table(DramPlatformKind::GenericUefi, 8192, None);
    assert!(generic.is_valid());
    assert_eq!(generic.opp_count as usize, UEFI_GENERIC_OPPS_KHZ.len());
    assert_eq!(generic.active_entry().unwrap().freq_khz, 2_400_000);

    let mut raw = vec![0u8; 4096];
    unsafe { write_raw_dram_opp_table(raw.as_mut_ptr(), &amd) };
    let decoded = unsafe { read_raw_dram_opp_table(raw.as_ptr()) }.expect("valid CRC32");
    assert_eq!(decoded, amd);
}

#[test]
fn smbios_type17_memory_speed_discovery_drives_uefi_opp_ladder() {
    // Construct a minimal SMBIOS structure stream with one Type 17 Memory Device (6400 MT/s) + Type 127 end.
    let mut t17 = vec![0u8; 0x24];
    t17[0] = 17; // Type 17 (Memory Device)
    t17[1] = 0x24; // Formatted length
    t17[0x0C..0x0E].copy_from_slice(&16384u16.to_le_bytes()); // 16 GiB populated
    t17[0x15..0x17].copy_from_slice(&6400u16.to_le_bytes()); // Speed = 6400 MT/s
    t17[0x20..0x22].copy_from_slice(&6400u16.to_le_bytes()); // Configured Speed = 6400 MT/s
    t17.extend_from_slice(b"DIMM0\0\0"); // String section + terminator
    t17.extend_from_slice(&[127, 4, 0, 0, 0, 0]); // End-of-table

    assert_eq!(parse_smbios_max_memory_mts(&t17), Some(6400));

    let table = build_uefi_dram_opp_table(DramPlatformKind::AmdSmuUefi, 32768, Some(6400));
    assert!(table.is_valid());
    assert_eq!(table.opp_count, 4);
    assert_eq!(table.entries[0].freq_khz, 800_000);
    assert_eq!(table.entries[1].freq_khz, 1_600_000);
    assert_eq!(table.entries[2].freq_khz, 2_400_000);
    assert_eq!(table.entries[3].freq_khz, 3_200_000);
    assert_eq!(table.active_opp_idx, 3);
}
