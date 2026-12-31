use crate::mm::frame::BitmapFrameAllocator;
use crate::state::SECURITY_ENGINE;
use core::fmt::Write;
use drv_pci::rebar::VirtualMmioBridge;
use drv_sec_tpm2::{TPM2_CRB_PHYS_BASE, Tpm2Device, Tpm2Hw};
use kernel_dino_fs::{DinoFs, INODE_FILE};
use kernel_driver_kit::sec_crtp::{ProtectionClass, hash_256};
use kernel_hal::{Arch, BlockDevice, HalError, PlatformConsole, PlatformDevices, PlatformInfo};
use runtime_abi::{BootInfo, FirmwareTableKind};

pub(super) fn init_security_engine<A: Arch, P: PlatformDevices>(
    boot_info: &BootInfo,
    mmio_bridge: &mut VirtualMmioBridge,
    pt: &mut A::PageTable,
    frame_alloc: &mut BitmapFrameAllocator,
    devices: &mut P,
) -> Option<[u8; 32]> {
    let tpm_crb_virt = if matches!(
        boot_info.firmware_table_kind,
        FirmwareTableKind::AcpiRsdpV1 | FirmwareTableKind::AcpiRsdpV2
    ) && unsafe {
        drv_pci::acpi::find_acpi_table(
            boot_info.firmware_table_phys,
            boot_info.hhdm_offset,
            b"TPM2",
        )
    }
    .is_some()
    {
        mmio_bridge
            .map_aperture(TPM2_CRB_PHYS_BASE, A::PAGE_SIZE, false, pt, frame_alloc)
            .ok()
            .map(|va| va.as_u64())
    } else {
        None
    };
    let mut tpm_hw = Tpm2Hw::probe(tpm_crb_virt);
    // Derive persistent DeviceD root deterministically from machine ID + hardware fingerprint
    // so DinoFS volume keys persist across reboots on the same machine.
    let mach_hash = hash_256(P::Info::MACHINE_ID.as_bytes(), b"dinofs-device-root-v1");
    let mut boot_entropy = [0u8; 44];
    boot_entropy[0..12].copy_from_slice(&mach_hash[0..12]);
    boot_entropy[12..44].copy_from_slice(&boot_info.hw_fingerprint);
    tpm_hw.seed_entropy(&boot_entropy);
    let hw_tpm2_present = tpm_hw.is_hw_present();
    let mut sec = Tpm2Device::new(tpm_hw);
    let _ = sec.measure_pcr(0, &boot_info.hw_fingerprint);
    let _ = sec.measure_pcr(1, P::Info::MACHINE_ID.as_bytes());
    let userd_hash = hash_256(b"services/userd", b"service-measure");
    let sessiond_hash = hash_256(b"services/sessiond", b"service-measure");
    let _ = sec.unlock_service_class_s(1, &userd_hash);
    let _ = sec.unlock_service_class_s(2, &sessiond_hash);
    let pcr_root = sec.pcr_root();
    let provisioned_vol_key = sec.key_for(ProtectionClass::DeviceD, 0).map(|dev_key| {
        let mut vk_seed = [0u8; 64];
        vk_seed[..32].copy_from_slice(&dev_key);
        vk_seed[32..64].copy_from_slice(&pcr_root);
        let vol_key = hash_256(&vk_seed, b"dinofs-volume-master-key-v1");
        kernel_dino_fs::set_volume_key(vol_key);
        vol_key
    });
    let volume_key_provisioned = provisioned_vol_key.is_some();
    let caps = sec.capabilities();
    let mask = sec.unlocked_mask();
    let psp_info = drv_sec_amd_psp::probe_cpuid_8000_001f();
    let psp_ready = drv_sec_amd_psp::new_amd_psp_engine(None, 51)
        .capabilities()
        .amd_sev_snp;
    let sep_ready = drv_sec_apple_sep::new_apple_sep_engine(None)
        .capabilities()
        .apple_sep_pac;
    *SECURITY_ENGINE.lock() = Some(sec);
    let mut con = PlatformConsole(devices);
    let _ = writeln!(
        con,
        "[sec]      CRTP {} hw_crb={} rng_seeded=true vol_key={} measured_boot={} fbe_mask=0x{:x} pcr_root={:02x}{:02x}{:02x}{:02x} (psp_sevsnp={} cpuid_cbit={} apple_sep={})",
        caps.chip_name,
        hw_tpm2_present,
        volume_key_provisioned,
        caps.measured_boot,
        mask,
        pcr_root[0],
        pcr_root[1],
        pcr_root[2],
        pcr_root[3],
        psp_ready,
        psp_info.c_bit_pos,
        sep_ready
    );
    provisioned_vol_key
}

fn unpack_binfs_to_dinofs<B: BlockDevice>(
    fs: &mut DinoFs,
    blk: &mut B,
    pack: &[u8],
    skip_existing: bool,
) -> usize {
    if pack.len() < 4 {
        return 0;
    }
    let count = u32::from_le_bytes([pack[0], pack[1], pack[2], pack[3]]) as usize;
    let mut off = 4usize;
    let mut written = 0usize;
    for _ in 0..count {
        if off + 1 > pack.len() {
            break;
        }
        let nlen = pack[off] as usize;
        off += 1;
        if off + nlen + 4 > pack.len() {
            break;
        }
        let name = core::str::from_utf8(&pack[off..off + nlen]).unwrap_or("");
        off += nlen;
        let elen = u32::from_le_bytes([
            pack[off],
            pack[off + 1],
            pack[off + 2],
            pack[off + 3],
        ]) as usize;
        off += 4;
        if off + elen > pack.len() {
            break;
        }
        let elf = &pack[off..off + elen];
        off += elen;
        if !name.is_empty() {
            if skip_existing && fs.stat_file(name).is_some() {
                continue;
            }
            if fs.write_file(blk, name, elf, 0).is_ok() {
                written += 1;
            }
        }
    }
    written
}

/// Detects offline-packed (`mkfs`) plaintext files whose inode carries `protection_class > 0`
/// (e.g. `config/devices.toml`, `config/users.toml`, `config/services/*.toml`) and migrates them
/// in place to live 4-class FBE encryption on first boot. Falls back to pass-through FBE only if
/// the backing volume is read-only / unwritable.
fn migrate_offline_fbe_files<B: BlockDevice>(fs: &mut DinoFs, blk: &mut B) -> usize {
    let probe = fs.inodes.iter().find_map(|ino| {
        if ino.in_use != 0
            && ino.kind == INODE_FILE
            && ino.protection_class != 0
            && ino.size_bytes > 0
            && ino.size_bytes <= 1024 * 1024
        {
            Some((alloc::string::String::from(ino.name_str()), ino.size_bytes as usize))
        } else {
            None
        }
    });
    let Some((probe_name, probe_size)) = probe else {
        return 0;
    };
    let mut probe_buf = alloc::vec![0u8; probe_size];
    if fs.read_file(blk, &probe_name, &mut probe_buf).is_ok() {
        return 0;
    }

    kernel_dino_fs::clear_fbe_cipher();
    if fs.read_file(blk, &probe_name, &mut probe_buf).is_err() {
        kernel_dino_fs::set_fbe_cipher(crate::state::kernel_fbe_cipher);
        return 0;
    }

    let targets: alloc::vec::Vec<(alloc::string::String, usize, u32, Option<u32>)> = fs
        .inodes
        .iter()
        .filter(|ino| {
            ino.in_use != 0
                && ino.kind == INODE_FILE
                && ino.protection_class != 0
                && ino.size_bytes > 0
                && ino.size_bytes <= 4 * 1024 * 1024
        })
        .map(|ino| {
            (
                alloc::string::String::from(ino.name_str()),
                ino.size_bytes as usize,
                ino.alloc_group as u32,
                ino.explicit_posix_mode(),
            )
        })
        .collect();

    let mut plain_files: alloc::vec::Vec<(alloc::string::String, alloc::vec::Vec<u8>, u32, Option<u32>)> =
        alloc::vec::Vec::with_capacity(targets.len());
    for (name, sz, ag, mode) in targets {
        let mut buf = alloc::vec![0u8; sz];
        if let Ok(n) = fs.read_file(blk, &name, &mut buf) {
            buf.truncate(n);
            plain_files.push((name, buf, ag, mode));
        }
    }

    kernel_dino_fs::set_fbe_cipher(crate::state::kernel_fbe_cipher);
    let mut migrated = 0usize;
    for (name, data, ag, mode) in &plain_files {
        if fs.write_file_with_mode(blk, name, data, *ag, *mode).is_ok() {
            migrated += 1;
        } else {
            // Read-only / unwritable backing media: keep pass-through so offline config/* stays readable.
            kernel_dino_fs::clear_fbe_cipher();
            return 0;
        }
    }
    migrated
}

#[inline(never)]
pub(super) fn mount_and_unpack_dinofs<A: Arch, P: PlatformDevices>(
    boot_info: &BootInfo,
    devices: &mut P,
    provisioned_vol_key: Option<[u8; 32]>,
) -> Option<DinoFs> {
    let mut read_buf = [0u8; 64];
    let mut mounted_fs: Option<DinoFs> = None;
    let mut blk_sectors = 0u64;
    let mut blk_diag = 0u64;
    let mut mount_err: Option<HalError> = None;
    let mut blk_detail = [0u8; 256];
    let mut blk_detail_len = 0usize;
    let fs_res: Option<Result<(u64, u32, usize, bool), HalError>> =
        if let Some(blk) = devices.boot_block_mut() {
            blk_sectors = blk.sector_count();
            blk_diag = blk.diag_bits();
            let init_res = match DinoFs::mount(blk).or_else(|_| DinoFs::mount(blk)) {
                Ok(existing) => Ok((existing, true)),
                Err(e) => {
                    mount_err = Some(e);
                    DinoFs::format(blk, P::Info::NUM_CORES as u32).map(|fresh| (fresh, false))
                }
            };
            blk_detail_len = blk.format_diag(&mut blk_detail);
            Some(init_res.map(|(mut fs, pre_populated)| {
                if pre_populated
                    && let Some(vk) = provisioned_vol_key
                    && let Some((probe_name, probe_size)) =
                        ["motd", "machine.id", "bin/ls", "bin/cat", "etc/passwd"]
                            .into_iter()
                            .find_map(|p| {
                                fs.stat_file(p)
                                    .filter(|st| st.0 > 0 && st.0 <= 4 * 1024 * 1024)
                                    .map(|st| (p, st.0 as usize))
                            })
                {
                    let mut probe_buf = alloc::vec![0u8; probe_size];
                    if fs.read_file(blk, probe_name, &mut probe_buf).is_err() {
                        kernel_dino_fs::clear_volume_key();
                        if fs.read_file(blk, probe_name, &mut probe_buf).is_err() {
                            kernel_dino_fs::set_volume_key(vk);
                        }
                    }
                }
                if pre_populated {
                    let _ = migrate_offline_fbe_files(&mut fs, blk);
                }
                if fs.stat_file("machine.id").is_none() {
                    let _ = fs.write_file(blk, "machine.id", P::Info::MACHINE_ID.as_bytes(), 0);
                }
                if fs.stat_file("motd").is_none() {
                    let _ = fs.write_file(blk, "motd", b"DinoFS v0 CoW+CRC32C OK!", 1);
                }
                // Unpack BINFS.PACK only if non-empty and skip entries already on disk
                if boot_info.binpack_phys_base != 0 && boot_info.binpack_size > 4 {
                    let pack = unsafe {
                        core::slice::from_raw_parts(
                            (boot_info.hhdm_offset + boot_info.binpack_phys_base) as *const u8,
                            boot_info.binpack_size as usize,
                        )
                    };
                    let _ = unpack_binfs_to_dinofs(&mut fs, blk, pack, pre_populated);
                }
                let motd_n = fs.read_file(blk, "motd", &mut read_buf).unwrap_or(0);
                let info = (fs.sb.generation, fs.sb.alloc_groups, motd_n, pre_populated);
                mounted_fs = Some(fs);
                info
            }))
        } else {
            None
        };

    let mut con = PlatformConsole(devices);
    let detail_str = core::str::from_utf8(&blk_detail[..blk_detail_len]).unwrap_or("");
    if !detail_str.is_empty() {
        let _ = writeln!(con, "[blkdiag]  {}", detail_str);
    }
    match fs_res {
        Some(Ok((generation, ags, n, pre_populated))) => {
            let msg = core::str::from_utf8(&read_buf[..n]).unwrap_or("<bin>");
            let _ = writeln!(
                con,
                "[dinofs]   OK gen={} alloc_groups={} pre_populated={} sectors={} diag=0x{:x} crc32c_hw=true motd={:?}",
                generation, ags, pre_populated, blk_sectors, blk_diag, msg
            );
            super::boot_log::record_diag_dinofs(
                true,
                pre_populated,
                generation,
                blk_sectors,
                blk_diag,
                mount_err,
                None,
                detail_str,
            );
        }
        Some(Err(e)) => {
            let _ = writeln!(con, "[dinofs]   FAIL: {:?} sectors={} diag=0x{:x}", e, blk_sectors, blk_diag);
            super::boot_log::record_diag_dinofs(
                false,
                false,
                0,
                blk_sectors,
                blk_diag,
                mount_err,
                Some(e),
                detail_str,
            );
        }
        None => {}
    }
    if let Some(blk) = devices.boot_block_mut() {
        if let Some(ref mut fs) = mounted_fs {
            let report = super::boot_log::persist_boot_log_on_mount(fs, blk);
            super::boot_log::emit_persist_report(devices, report);
        } else {
            // Even when DinoFS mount/format failed, still attempt safe in-place FAT32 BOOT.LOG mirror!
            let mirrored = super::boot_log::mirror_boot_log_only(blk);
            let mut con = PlatformConsole(devices);
            let _ = writeln!(con, "[bootlog]  unmounted fat32_mirror={}", mirrored);
        }
    }
    mounted_fs
}
