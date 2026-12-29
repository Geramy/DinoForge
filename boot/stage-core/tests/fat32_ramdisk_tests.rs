use boot_stage_core::{
    EFI_SYSTEM_PARTITION_GUID, Fat32Volume, RamdiskTarView, SliceBlockSource, find_esp_partition,
};

fn build_gpt_fat32_disk(kernel_bytes: &[u8], policy_bytes: &[u8]) -> Vec<u8> {
    let sec = 512usize;
    let part_lba = 34usize;
    let reserved = 32usize;
    let fat_sectors = 16usize;
    let num_fats = 2usize;
    let spc = 2usize; // 1024-byte clusters
    let total_part_sectors = 512usize;
    let total_disk_sectors = part_lba + total_part_sectors;

    let mut disk = vec![0u8; total_disk_sectors * sec];

    // Protective MBR at LBA 0
    disk[446 + 4] = 0xEE;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&((total_disk_sectors - 1) as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // GPT Header at LBA 1
    let gpt = &mut disk[sec..2 * sec];
    gpt[0..8].copy_from_slice(b"EFI PART");
    gpt[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    gpt[12..16].copy_from_slice(&92u32.to_le_bytes());
    gpt[72..80].copy_from_slice(&2u64.to_le_bytes()); // partition array LBA 2
    gpt[80..84].copy_from_slice(&4u32.to_le_bytes()); // 4 entries
    gpt[84..88].copy_from_slice(&128u32.to_le_bytes()); // entry size

    // GPT Partition Entry 0 at LBA 2 -> ESP
    let pe = &mut disk[2 * sec..2 * sec + 128];
    pe[0..16].copy_from_slice(&EFI_SYSTEM_PARTITION_GUID);
    pe[16..32].copy_from_slice(&[0x11; 16]);
    pe[32..40].copy_from_slice(&(part_lba as u64).to_le_bytes());
    pe[40..48].copy_from_slice(&((part_lba + total_part_sectors - 1) as u64).to_le_bytes());

    // FAT32 BPB at part_lba
    let bpb_off = part_lba * sec;
    disk[bpb_off + 11..bpb_off + 13].copy_from_slice(&(sec as u16).to_le_bytes());
    disk[bpb_off + 13] = spc as u8;
    disk[bpb_off + 14..bpb_off + 16].copy_from_slice(&(reserved as u16).to_le_bytes());
    disk[bpb_off + 16] = num_fats as u8;
    disk[bpb_off + 32..bpb_off + 36].copy_from_slice(&(total_part_sectors as u32).to_le_bytes());
    disk[bpb_off + 36..bpb_off + 40].copy_from_slice(&(fat_sectors as u32).to_le_bytes());
    disk[bpb_off + 44..bpb_off + 48].copy_from_slice(&2u32.to_le_bytes()); // root cluster = 2
    disk[bpb_off + 82..bpb_off + 90].copy_from_slice(b"FAT32   ");
    disk[bpb_off + 510] = 0x55;
    disk[bpb_off + 511] = 0xAA;

    let fat_off = (part_lba + reserved) * sec;
    let data_lba = part_lba + reserved + num_fats * fat_sectors;
    let set_fat = |d: &mut [u8], cluster: u32, val: u32| {
        let off = fat_off + (cluster as usize) * 4;
        d[off..off + 4].copy_from_slice(&val.to_le_bytes());
    };
    let cluster_off = |cluster: u32| -> usize {
        (data_lba + ((cluster as usize) - 2) * spc) * sec
    };

    // Cluster 2: root dir -> EFI (cluster 3)
    // Cluster 3: EFI dir -> DINOFORGE (cluster 4)
    // Cluster 4: DINOFORGE dir -> KERNEL.ELF (clusters 5 -> 6, spanning 2 clusters), BOOT.POLICY (LFN, cluster 7)
    set_fat(&mut disk, 0, 0x0FFF_FFF8);
    set_fat(&mut disk, 1, 0x0FFF_FFFF);
    set_fat(&mut disk, 2, 0x0FFF_FFFF);
    set_fat(&mut disk, 3, 0x0FFF_FFFF);
    set_fat(&mut disk, 4, 0x0FFF_FFFF);
    set_fat(&mut disk, 5, 6);
    set_fat(&mut disk, 6, 0x0FFF_FFFF);
    set_fat(&mut disk, 7, 0x0FFF_FFFF);

    // Root dir entry: EFI
    let c2 = cluster_off(2);
    disk[c2..c2 + 11].copy_from_slice(b"EFI        ");
    disk[c2 + 11] = 0x10;
    disk[c2 + 26..c2 + 28].copy_from_slice(&3u16.to_le_bytes());

    // EFI dir entry: DINOFORGE (9 chars -> VFAT LFN + 8.3 SFN)
    let c3 = cluster_off(3);
    let efi_lfn = &mut disk[c3..c3 + 32];
    efi_lfn[0] = 0x41;
    efi_lfn[11] = 0x0F;
    let dino_chars: Vec<u16> = "DINOFORGE\0".encode_utf16().collect();
    let lfn_offs = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (idx, off) in lfn_offs.iter().enumerate() {
        let code = dino_chars.get(idx).copied().unwrap_or(0xFFFF);
        efi_lfn[*off..*off + 2].copy_from_slice(&code.to_le_bytes());
    }
    disk[c3 + 32..c3 + 43].copy_from_slice(b"DINOFO~1   ");
    disk[c3 + 43] = 0x10;
    disk[c3 + 58..c3 + 60].copy_from_slice(&4u16.to_le_bytes());

    // DINOFORGE dir: KERNEL.ELF (short 8.3) + BOOT.POLICY (with VFAT LFN)
    let c4 = cluster_off(4);
    disk[c4..c4 + 11].copy_from_slice(b"KERNEL  ELF");
    disk[c4 + 11] = 0x20;
    disk[c4 + 26..c4 + 28].copy_from_slice(&5u16.to_le_bytes());
    disk[c4 + 28..c4 + 32].copy_from_slice(&(kernel_bytes.len() as u32).to_le_bytes());

    // VFAT LFN entry for "BOOT.POLICY"
    let lfn = &mut disk[c4 + 32..c4 + 64];
    lfn[0] = 0x41; // last & first LFN part
    lfn[11] = 0x0F;
    let lfn_chars: Vec<u16> = "BOOT.POLICY\0".encode_utf16().collect();
    let lfn_offs = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (idx, off) in lfn_offs.iter().enumerate() {
        let code = lfn_chars.get(idx).copied().unwrap_or(0xFFFF);
        lfn[*off..*off + 2].copy_from_slice(&code.to_le_bytes());
    }
    let sfn = &mut disk[c4 + 64..c4 + 96];
    sfn[0..11].copy_from_slice(b"BOOTPO~1POL");
    sfn[11] = 0x20;
    sfn[26..28].copy_from_slice(&7u16.to_le_bytes());
    sfn[28..32].copy_from_slice(&(policy_bytes.len() as u32).to_le_bytes());

    // File contents
    let csize = spc * sec;
    let first_take = kernel_bytes.len().min(csize);
    let c5 = cluster_off(5);
    disk[c5..c5 + first_take].copy_from_slice(&kernel_bytes[..first_take]);
    if kernel_bytes.len() > csize {
        let rest = &kernel_bytes[csize..];
        let c6 = cluster_off(6);
        disk[c6..c6 + rest.len()].copy_from_slice(rest);
    }

    let c7 = cluster_off(7);
    disk[c7..c7 + policy_bytes.len()].copy_from_slice(policy_bytes);

    disk
}

fn build_ustar_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in entries {
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        let size_str = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_str.as_bytes());
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        while out.len() % 512 != 0 {
            out.push(0);
        }
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

#[test]
fn gpt_and_fat32_reader_resolves_short_and_lfn_paths() {
    let mut kernel = vec![0u8; 1500];
    for (i, b) in kernel.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(3).wrapping_add(1);
    }
    let policy = b"enforcing\n";
    let disk = build_gpt_fat32_disk(&kernel, policy);

    let mut src = SliceBlockSource::new(&disk, 512);
    let esp = find_esp_partition(&mut src).expect("locate ESP");
    assert!(esp.is_efi_system);
    assert_eq!(esp.first_lba, 34);

    let mut vol = Fat32Volume::mount(src, esp.first_lba).expect("mount FAT32");
    let got_kernel = vol.read_file("\\EFI\\DINOFORGE\\KERNEL.ELF").unwrap();
    assert_eq!(got_kernel, kernel);

    let got_policy = vol.read_file("efi/dinoforge/boot.policy").unwrap();
    assert_eq!(got_policy, policy);

    assert!(vol.read_file("EFI/DINOFORGE/NO_SUCH_FILE").is_err());
}

#[test]
fn ramdisk_tar_view_finds_entries() {
    let tar = build_ustar_tar(&[
        ("EFI/DINOFORGE/BOOT.POLICY", b"unlocked_dev\n"),
        ("KERNEL.ELF", b"\x7fELF_TEST"),
    ]);
    let view = RamdiskTarView::new(&tar);
    assert_eq!(
        view.find_file("./efi/dinoforge/boot.policy"),
        Some(&b"unlocked_dev\n"[..])
    );
    assert_eq!(view.find_file("/KERNEL.ELF"), Some(&b"\x7fELF_TEST"[..]));
    assert_eq!(view.find_file("missing.bin"), None);
}
