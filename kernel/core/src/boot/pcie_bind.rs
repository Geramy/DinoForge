use super::pcie::program_pci_irq;
use super::pcie_net_usb::{
    bind_e1000e, bind_eth_pci, bind_usb4_nhi, bind_virtio_net, bind_wifi_pci, bind_xhci,
};
use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{IrqSourceKind, KernelCoherentDma};
use core::fmt::Write;
use drv_accel_rocjitsu::RocjitsuSimDevice;
use drv_amdgpu::{AmdGpuDevice, AmdGpuHw};
use drv_eth_universal::EthPciDevice;
use drv_intel_e1000e::{IntelE1000eDevice, IntelE1000eHw};
use drv_nvme::{NvmeDevice, NvmeHw, NvmeTransferMode, NvmeZcQueueConfig};
use drv_pci::rebar::VirtualMmioBridge;
use drv_pci::{EcamSpace, PciDevice};
use drv_usb4::Usb4NhiHw;
use drv_usb_xhci::XhciController;
use drv_virtio_gpu::VirtioGpuHw;
use drv_virtio_input::VirtioInputHw;
use drv_virtio_net::{VirtioNetDevice, VirtioNetHw};
use drv_wifi_universal::WifiPciDevice;
use kernel_driver_kit::dma_crtp::{DmaPath, transfer_file_to_gpu};
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw};
use kernel_driver_kit::zc_dma_crtp::{IommuBackendKind, IovaDomainConfig, ZcTransportMode};
use kernel_hal::{Arch, BlockDevice, FrameAllocator, PlatformConsole, PlatformDevices};
use runtime_abi::BootInfo;

pub(super) struct BoundPciDevices {
    pub inputs: [Option<VirtioInputHw>; 2],
    pub input_count: usize,
    pub virtio_gpu: Option<VirtioGpuHw>,
    pub nvme: Option<NvmeDevice<KernelCoherentDma>>,
    pub xhci: Option<XhciController>,
    pub amd_gpu: Option<AmdGpuDevice<KernelCoherentDma>>,
    pub eth_pci: Option<EthPciDevice>,
    pub e1000e: Option<IntelE1000eDevice<KernelCoherentDma>>,
    pub virtio_net: Option<VirtioNetDevice<KernelCoherentDma>>,
    pub wifi_pci: Option<WifiPciDevice>,
    pub usb4_nhi: Option<Usb4NhiHw>,
}

impl BoundPciDevices {
    pub fn empty() -> Self {
        Self {
            inputs: [None, None],
            input_count: 0,
            virtio_gpu: None,
            nvme: None,
            xhci: None,
            amd_gpu: None,
            eth_pci: None,
            e1000e: None,
            virtio_net: None,
            wifi_pci: None,
            usb4_nhi: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn bind_discovered_pci_device<A: Arch, P: PlatformDevices>(
    d: &PciDevice,
    boot_info: &BootInfo,
    ecam: &EcamSpace,
    devices: &mut P,
    mmio_bridge: &mut VirtualMmioBridge,
    pt: &mut A::PageTable,
    frame_alloc: &mut BitmapFrameAllocator,
    accel_engine: &mut RocjitsuSimDevice<KernelCoherentDma>,
    next_msi_vec: &mut u8,
    bound: &mut BoundPciDevices,
) {
    let mut ctx = PciBindCtx {
        ecam,
        dev: d,
        hhdm_offset: boot_info.hhdm_offset,
        mmio_bridge,
        pt,
        alloc: frame_alloc,
    };
    if NvmeHw::matches_pci(d) {
        bind_nvme::<A, P>(&mut ctx, ecam, d, boot_info, accel_engine, next_msi_vec, devices, bound);
    } else if IntelE1000eHw::matches(d) {
        bind_e1000e::<A, P>(&mut ctx, ecam, d, next_msi_vec, devices, bound);
    } else if EthPciDevice::matches_pci(d) {
        bind_eth_pci::<A, P>(&mut ctx, ecam, d, next_msi_vec, devices, bound);
    } else if WifiPciDevice::matches_pci(d) {
        bind_wifi_pci::<A, P>(&mut ctx, ecam, d, next_msi_vec, devices, bound);
    } else if AmdGpuHw::matches_pci(d) {
        if let Ok(gpu) = drv_amdgpu::bind_engine::<KernelCoherentDma, _, _>(&mut ctx) {
            let irq_info = program_pci_irq::<A>(
                ecam,
                d,
                IrqSourceKind::GpuAccel,
                next_msi_vec,
                ctx.mmio_bridge,
                ctx.pt,
                ctx.alloc,
            );
            let info = gpu.info();
            let mut con = PlatformConsole(devices);
            let _ = writeln!(
                con,
                "[amdgpu]   CRTP native {} ({}CU, rebar={}) grbm=0x{:x} irq={:?}",
                info.isa_name,
                info.compute_units,
                info.rebar_supported,
                gpu.hw.grbm_status(),
                irq_info
            );
            if bound.amd_gpu.is_none() {
                bound.amd_gpu = Some(gpu);
            }
        }
    } else if VirtioGpuHw::matches(d) && bound.virtio_gpu.is_none() {
        if let Ok(vgpu) = VirtioGpuHw::bind(&mut ctx) {
            let _ = program_pci_irq::<A>(
                ecam,
                d,
                IrqSourceKind::GpuAccel,
                next_msi_vec,
                ctx.mmio_bridge,
                ctx.pt,
                ctx.alloc,
            );
            bound.virtio_gpu = Some(vgpu);
        }
    } else if VirtioInputHw::matches(d) && bound.input_count < 2 {
        if let Ok(inp) = VirtioInputHw::bind(&mut ctx) {
            let _ = program_pci_irq::<A>(
                ecam,
                d,
                IrqSourceKind::InputTouch,
                next_msi_vec,
                ctx.mmio_bridge,
                ctx.pt,
                ctx.alloc,
            );
            bound.inputs[bound.input_count] = Some(inp);
            bound.input_count += 1;
        }
    } else if XhciController::matches_pci(d) {
        bind_xhci::<A, P>(&mut ctx, ecam, d, next_msi_vec, devices, bound);
    } else if Usb4NhiHw::matches_pci(d) {
        bind_usb4_nhi::<A, P>(&mut ctx, ecam, d, next_msi_vec, devices, bound);
    } else if VirtioNetHw::matches(d) {
        bind_virtio_net::<A, P>(&mut ctx, ecam, d, next_msi_vec, devices, bound);
    }
}

#[allow(clippy::too_many_arguments)]
fn bind_nvme<A: Arch, P: PlatformDevices>(
    ctx: &mut PciBindCtx<'_, A::PageTable, BitmapFrameAllocator>,
    ecam: &EcamSpace,
    d: &PciDevice,
    boot_info: &BootInfo,
    accel_engine: &mut RocjitsuSimDevice<KernelCoherentDma>,
    next_msi_vec: &mut u8,
    devices: &mut P,
    bound: &mut BoundPciDevices,
) {
    match drv_nvme::bind_engine::<KernelCoherentDma, _, _>(ctx) {
        Ok(mut nvme) => {
            let irq_info = program_pci_irq::<A>(
                ecam,
                d,
                IrqSourceKind::NvmeBlock,
                next_msi_vec,
                ctx.mmio_bridge,
                ctx.pt,
                ctx.alloc,
            );
            let (maj, min) = nvme.hw.version();
            let mut sec0 = [0u8; 512];
            let read_ok = nvme.read_sector(0, &mut sec0).is_ok();
            let sig = core::str::from_utf8(&sec0[..32]).unwrap_or("<bin>");
            {
                let mut con = PlatformConsole(devices);
                let _ = writeln!(
                    con,
                    "[nvme]     CRTP NVMe v{}.{} OK sectors={} ({}B/sec) read={} irq={:?} lba0={:?}",
                    maj,
                    min,
                    nvme.sector_count(),
                    nvme.sector_size(),
                    read_ok,
                    irq_info,
                    sig
                );
                if let Some(vmo_phys) = ctx.alloc.alloc_frame() {
                    if let Ok(rep) = transfer_file_to_gpu(
                        &mut nvme,
                        0,
                        1,
                        accel_engine,
                        vmo_phys,
                        boot_info.hhdm_offset,
                        None,
                    ) {
                        let kind_str = match rep.path {
                            DmaPath::ZeroCopyUnified { .. } => "ZeroCopyUnified",
                            DmaPath::PciePeerToPeer { .. } => "PciePeerToPeer",
                            DmaPath::StagedVmoDma { .. } => "StagedVmoDma",
                        };
                        let _ = writeln!(
                            con,
                            "[dma]      File->GPU OK path={} bytes={} gpu_iova=0x{:x}",
                            kind_str, rep.bytes_transferred, rep.gpu_iova
                        );
                    }
                    ctx.alloc.dealloc_frame(vmo_phys);
                }
            }
            crate::syscall::fs::register_zc_arch_ops::<A>();
            let zc_cfg = NvmeZcQueueConfig {
                mode: ZcTransportMode::LiveMmio {
                    mmio_base: nvme.hw.regs_base(),
                },
                stride: nvme.hw.doorbell_stride(),
                nsid: 1,
                sq_id: nvme.hw.io_queue().qid(),
                cq_id: nvme.hw.io_queue().qid(),
                msix_vector: 0,
                sector_size: nvme.hw.sector_size(),
                sector_count: nvme.hw.sector_count(),
                transfer_mode: NvmeTransferMode::Prp,
            };
            let zc_domain = IovaDomainConfig {
                domain_id: 1,
                owner_pid: 0,
                iova_base: 0x1000_0000,
                iova_window_bytes: 0x4_0000,
                backend: IommuBackendKind::AmdVi,
            };
            let _ = crate::syscall::fs::init_nvme_zc_channel(
                zc_cfg,
                zc_domain,
                boot_info.hhdm_offset,
                ctx.alloc,
                false,
                false,
            );
            if bound.nvme.is_none() {
                bound.nvme = Some(nvme);
            }
        }
        Err(e) => {
            let mut con = PlatformConsole(devices);
            let _ = writeln!(con, "[nvme]     bind FAIL: {:?}", e);
        }
    }
}
