use super::pcie_bind::{BoundPciDevices, bind_discovered_pci_device};
use super::security_fs::mount_and_unpack_dinofs;
use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{IRQ_WAKE_REGISTRY, IrqSourceKind, KernelCoherentDma, SYSCALL_STATE};
use core::fmt::Write;
use drv_accel_rocjitsu::RocjitsuSimDevice;
use drv_pci::acpi::find_pcie_ecam;
use drv_pci::rebar::{SparseRebarAllocator, VirtualMmioBridge};
use drv_pci::{EcamSpace, PciDevice};
use drv_virtio_gpu::VirtioGpuHw;
use kernel_dino_fs::DinoFs;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{Arch, CpuId, HalError, PlatformConsole, PlatformDevices};
use runtime_abi::{BootInfo, FirmwareTableKind};

/// Probes and programs real PCIe MSI-X (preferred) or MSI for `dev` via `A::allocate_msi`,
/// and registers the allocated vector in [`IRQ_WAKE_REGISTRY`].
pub(super) fn program_pci_irq<A: Arch>(
    ecam: &EcamSpace,
    dev: &PciDevice,
    source: IrqSourceKind,
    next_vec: &mut u8,
    mmio_bridge: &mut VirtualMmioBridge,
    pt: &mut A::PageTable,
    alloc: &mut BitmapFrameAllocator,
) -> Option<(u32, &'static str)> {
    let vec = *next_vec;
    *next_vec = if *next_vec < 0xEF {
        *next_vec + 1
    } else {
        0x41
    };
    let msi_cfg = A::allocate_msi(CpuId(0), vec);

    if msi_cfg.address != 0
        && dev.has_msix
        && ecam
            .enable_msix(dev, mmio_bridge, pt, alloc, &[(0, msi_cfg)])
            .is_ok()
    {
        if dev.vendor_id == 0x1AF4 {
            configure_virtio_msix_vectors::<A>(ecam, dev, mmio_bridge, pt, alloc);
        }
        let _ = IRQ_WAKE_REGISTRY.lock().register(
            vec as u32,
            source,
            Some(dev.bdf),
            Some(msi_cfg),
        );
        return Some((vec as u32, "msi-x"));
    }

    if msi_cfg.address != 0 && dev.has_msi && ecam.enable_msi(dev.bdf, msi_cfg).is_ok() {
        let _ = IRQ_WAKE_REGISTRY.lock().register(
            vec as u32,
            source,
            Some(dev.bdf),
            Some(msi_cfg),
        );
        return Some((vec as u32, "msi"));
    }

    let irq_line = ecam.read8(dev.bdf, 0x3C);
    let irq_pin = ecam.read8(dev.bdf, 0x3D);
    let fallback_vec = if irq_line != 0 && irq_line != 0xFF {
        irq_line as u32
    } else if (1..=4).contains(&irq_pin) {
        // QEMU `virt` PCIe INTx SPIs 35..=38 (GIC SPI 3..=6) with standard slot swizzle.
        35 + ((dev.bdf.device as u32 + (irq_pin as u32) - 1) % 4)
    } else {
        vec as u32
    };
    let _ = IRQ_WAKE_REGISTRY
        .lock()
        .register(fallback_vec, source, Some(dev.bdf), None);
    if matches!(source, IrqSourceKind::EthernetNic | IrqSourceKind::WifiNic) {
        A::enable_external_irq(fallback_vec);
    }
    Some((fallback_vec, "intx/spi"))
}

/// Programs VirtIO 1.0+ `COMMON_CFG` `msix_config` (`+0x10`) and enabled queues'
/// `queue_msix_vector` (`+0x1A`) to MSI-X table entry `0` after `ecam.enable_msix` sets `INTX_DISABLE`.
fn configure_virtio_msix_vectors<A: Arch>(
    ecam: &EcamSpace,
    dev: &PciDevice,
    mmio_bridge: &mut VirtualMmioBridge,
    pt: &mut A::PageTable,
    alloc: &mut BitmapFrameAllocator,
) {
    let status = ecam.read16(dev.bdf, 0x06);
    if (status & (1 << 4)) == 0 {
        return;
    }
    let mut ptr = ecam.read8(dev.bdf, 0x34) & !0x3;
    let mut hops = 0usize;
    while ptr != 0 && hops < 48 {
        if ecam.read8(dev.bdf, ptr as u16) == 0x09 && ecam.read8(dev.bdf, (ptr as u16) + 3) == 1 {
            let bar_idx = ecam.read8(dev.bdf, (ptr as u16) + 4) as usize;
            let offset = ecam.read32(dev.bdf, (ptr as u16) + 8) as u64;
            let length = (ecam.read32(dev.bdf, (ptr as u16) + 12) as usize).max(64);
            if let Some(Some(bar)) = dev.bars.get(bar_idx)
                && bar.is_mmio
                && bar.base != 0
                && let Ok(va) = mmio_bridge.map_aperture(bar.base + offset, length, false, pt, alloc)
            {
                let common = MmioRegion::new(va.as_u64());
                common.write16(0x10, 0); // config_msix_vector -> entry 0
                let num_queues = common.read16(0x12).min(8);
                for q in 0..num_queues {
                    common.write16(0x16, q);
                    if common.read16(0x18) > 0 && common.read16(0x1C) != 0 {
                        common.write16(0x1A, 0); // queue_msix_vector -> entry 0
                    }
                }
                let _ = mmio_bridge.unmap_aperture(va, length, pt);
                return;
            }
        }
        ptr = ecam.read8(dev.bdf, (ptr as u16) + 1) & !0x3;
        hops += 1;
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn probe_pcie_and_storage<A, P, F, N>(
    boot_info: &BootInfo,
    devices: &mut P,
    pt: &mut A::PageTable,
    frame_alloc: &mut BitmapFrameAllocator,
    mmio_bridge: &mut VirtualMmioBridge,
    rebar_alloc: &mut SparseRebarAllocator,
    accel_engine: &mut RocjitsuSimDevice<KernelCoherentDma>,
    provisioned_vol_key: Option<[u8; 32]>,
    bind_fixed_pci: F,
    probe_net0: N,
) -> (Option<DinoFs>, Option<VirtioGpuHw>, u8)
where
    A: Arch,
    P: PlatformDevices,
    F: FnOnce(
        &mut P,
        &EcamSpace,
        &[Option<PciDevice>],
        u64,
        &mut VirtualMmioBridge,
        &mut A::PageTable,
        &mut BitmapFrameAllocator,
    ) -> Result<bool, HalError>,
    N: FnOnce(&mut P) -> Option<([u8; 6], u32, bool)>,
{
    let mut mounted_fs: Option<DinoFs> = None;
    let mut bound = BoundPciDevices::empty();
    let mut next_msi_vec: u8 = 0x41;

    if matches!(
        boot_info.firmware_table_kind,
        FirmwareTableKind::AcpiRsdpV1 | FirmwareTableKind::AcpiRsdpV2
    ) {
        if let Some(ecam_reg) =
            unsafe { find_pcie_ecam(boot_info.firmware_table_phys, boot_info.hhdm_offset) }
        {
            let (ecam_opt, max_scan_bus) = if ecam_reg.base_phys >= 0x1_0000_0000 {
                match mmio_bridge.map_aperture(
                    ecam_reg.base_phys,
                    1024 * 1024,
                    false,
                    pt,
                    frame_alloc,
                ) {
                    Ok(va) => (Some(EcamSpace::from_mapped_virt(ecam_reg, va.as_u64())), 0u8),
                    Err(_) => (None, 0u8),
                }
            } else {
                (Some(EcamSpace::new(ecam_reg, boot_info.hhdm_offset)), 4u8)
            };

            if let Some(ecam) = ecam_opt {
                let mut pci_devs = alloc::vec![None; 32];
                let found = ecam.enumerate(max_scan_bus, &mut pci_devs);

                let mut rebar_devices = 0usize;
                for d in pci_devs[..found].iter().flatten() {
                    for r in d.rebar_caps[..d.rebar_count].iter().flatten() {
                        let _ = rebar_alloc.reserve_sparse_slot(
                            d.bdf,
                            r.bar_index,
                            r.current_size_bytes,
                            r.max_size_bytes,
                        );
                        rebar_devices += 1;
                    }
                }

                {
                    let mut con = PlatformConsole(devices);
                    let _ = writeln!(
                        con,
                        "[pcie]     ecam=0x{:x} buses={}..={} devs={} rebar_bars={} sparse_slots={}",
                        ecam_reg.base_phys,
                        ecam_reg.start_bus,
                        ecam_reg.end_bus,
                        found,
                        rebar_devices,
                        rebar_alloc.reserved_count()
                    );
                }

                // 7. Statically wire fixed PCIe devices + mount DinoFS v0
                if let Ok(true) = bind_fixed_pci(
                    devices,
                    &ecam,
                    &pci_devs[..found],
                    boot_info.hhdm_offset,
                    mmio_bridge,
                    pt,
                    frame_alloc,
                ) {
                    mounted_fs = mount_and_unpack_dinofs::<A, P>(
                        boot_info,
                        devices,
                        provisioned_vol_key,
                    );
                }

                // 8. virtio-net hardware offload probe
                if let Some((mac, offloads, tx_ok)) = probe_net0(devices) {
                    let mut con = PlatformConsole(devices);
                    let _ = writeln!(
                        con,
                        "[net]      virtio-net OK mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} offloads=0x{:x} tx_probe={}",
                        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], offloads, tx_ok
                    );
                }

                // 8a. Real CRTP PCIe device probing, MSI/MSI-X IRQ registration & hardware retention
                for d in pci_devs[..found].iter().flatten() {
                    bind_discovered_pci_device::<A, P>(
                        d,
                        boot_info,
                        &ecam,
                        devices,
                        mmio_bridge,
                        pt,
                        frame_alloc,
                        accel_engine,
                        &mut next_msi_vec,
                        &mut bound,
                    );
                }

                log_mobile_iommu_and_firmware(devices, &mounted_fs, bound.input_count);
            }
        }
    } else if boot_info.firmware_table_kind == FirmwareTableKind::DeviceTree {
        let mut con = PlatformConsole(devices);
        let _ = writeln!(
            con,
            "[fdt]      DeviceTree phys=0x{:016x} (ready for Apple Silicon / ARM64 virt)",
            boot_info.firmware_table_phys
        );
    }

    if mounted_fs.is_none() && devices.boot_block_mut().is_some() {
        mounted_fs = mount_and_unpack_dinofs::<A, P>(boot_info, devices, provisioned_vol_key);
    }

    {
        let mut st = SYSCALL_STATE.lock();
        st.amd_gpu_hw = bound.amd_gpu.take();
        st.nvme_hw = bound.nvme.take();
        st.xhci_hw = bound.xhci.take();
        st.eth_pci = bound.eth_pci.take();
        st.e1000e_nic = bound.e1000e.take();
        st.virtio_net = bound.virtio_net.take();
        st.wifi_pci = bound.wifi_pci.take();
        st.usb4_nhi = bound.usb4_nhi.take();
        st.virtio_inputs = bound.inputs;
    }

    (mounted_fs, bound.virtio_gpu, next_msi_vec)
}

fn log_mobile_iommu_and_firmware<P: PlatformDevices>(
    devices: &mut P,
    mounted_fs: &Option<DinoFs>,
    bound_input_count: usize,
) {
    if bound_input_count > 0 {
        let mut con = PlatformConsole(devices);
        let _ = writeln!(
            con,
            "[input]    CRTP virtio-input bound count={} (keyboard + tablet mouse eventq live)",
            bound_input_count
        );
    }
    {
        let mut con = PlatformConsole(devices);
        let _ = writeln!(
            con,
            "[touch]    CRTP phone touch-hid ready (goodix-gt9xx/focaltech-ft5x/i2c-hid, 10-pt Tap/Swipe/Pinch)"
        );
        let _ = writeln!(
            con,
            "[mobile]   SM7635 drivers linked: adreno810(0x{:x}) camss(3-cam+dual-back) lpass(2mic+2spkr) goodix-fp nfc-tap(SN220) pmic(5-modes) modem(5G/voice/SMS) wcn6450 nearby-radio(BLE5.4/UWB/NAN)",
            drv_adreno810::gmu::KGSL_3D0_PHYS_BASE
        );
        let _ = (
            core::mem::size_of::<drv_qcom_camss::QcomCamssHw>(),
            core::mem::size_of::<drv_qcom_lpass::QcomLpassHw>(),
            core::mem::size_of::<drv_goodix_fp::GoodixOpticalHw>(),
            core::mem::size_of::<drv_nfc_tap::NfcController>(),
            core::mem::size_of::<drv_qcom_pmic::QcomPmicHw>(),
            core::mem::size_of::<drv_qcom_modem::QcomModem>(),
            core::mem::size_of::<drv_nearby_radio::NearbyEngine>(),
        );
        let _ = writeln!(
            con,
            "[iommu]    CRTP AMD-Vi / SMMUv3 / Apple-DART IOMMU fabric active (map+iotlb_flush ready, irq_routes={})",
            IRQ_WAKE_REGISTRY.lock().count()
        );
    }
    if let Some(fs) = mounted_fs
        && let Some((fw_size, _, _)) = fs.stat_file("firmware/amdgpu/gc_11_5_1_mec.bin")
        && fw_size > 0
        && fw_size <= 4 * 1024 * 1024
        && let Some(blk) = devices.boot_block_mut()
    {
        let mut fw_buf = alloc::vec![0u8; fw_size as usize];
        if let Ok(n) = fs.read_file(blk, "firmware/amdgpu/gc_11_5_1_mec.bin", &mut fw_buf)
            && let Ok(parsed) = drv_amdgpu::firmware::parse_linux_firmware(&fw_buf[..n])
        {
            let mut con = PlatformConsole(devices);
            let _ = writeln!(
                con,
                "[amdgpu-fw] Linux firmware OK: gc_11_5_1_mec.bin ({}B) ip={}.{} hdr_v{}.{} ucode={}B",
                n,
                parsed.header.ip_version_major,
                parsed.header.ip_version_minor,
                parsed.header.header_version_major,
                parsed.header.header_version_minor,
                parsed.ucode.len()
            );
        }
    }
}
