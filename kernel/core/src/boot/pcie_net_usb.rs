use super::pcie::program_pci_irq;
use super::pcie_bind::BoundPciDevices;
use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{IrqSourceKind, KernelCoherentDma};
use core::fmt::Write;
use drv_eth_universal::EthPciDevice;
use drv_intel_e1000e::IntelE1000eHw;
use drv_pci::{EcamSpace, PciDevice};
use drv_usb4::Usb4NhiHw;
use drv_usb_xhci::XhciController;
use drv_virtio_net::{
    VIRTIO_NET_ZC_RING_LEN, VirtioNetHw, VirtioNetZeroCopyChannel,
    virtio_net_zc_required_iova_bytes,
};
use kernel_driver_kit::net_crtp::NetHw;
use kernel_driver_kit::zc_dma_crtp::{IommuBackendKind, IovaDomainConfig};
use drv_wifi_universal::WifiPciDevice;
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw};
use kernel_hal::{Arch, PlatformConsole, PlatformDevices};
use kernel_net::eth_arp::{ETH_BROADCAST, ETH_TYPE_ARP, EthHeader};
use kernel_net::nic::NetDevice;

pub(super) fn bind_eth_pci<A: Arch, P: PlatformDevices>(
    ctx: &mut PciBindCtx<'_, A::PageTable, BitmapFrameAllocator>,
    ecam: &EcamSpace,
    d: &PciDevice,
    next_msi_vec: &mut u8,
    devices: &mut P,
    bound: &mut BoundPciDevices,
) {
    match EthPciDevice::bind(ctx) {
        Ok(nic) => {
            let irq_info = program_pci_irq::<A>(
                ecam,
                d,
                IrqSourceKind::EthernetNic,
                next_msi_vec,
                ctx.mmio_bridge,
                ctx.pt,
                ctx.alloc,
            );
            let off = nic.offloads();
            let mut con = PlatformConsole(devices);
            let _ = writeln!(
                con,
                "[eth-univ] CRTP {} ({}Mbps, hw_route={}, rdma={}, gpu_p2p={}, irq={:?})",
                nic.desc.chip_name,
                nic.desc.max_speed_mbps,
                off.supports_hw_routing(),
                off.supports_rdma(),
                off.contains(kernel_net::nic::NicOffloads::GPUDIRECT_P2P),
                irq_info
            );
            if bound.eth_pci.is_none() {
                bound.eth_pci = Some(nic);
            }
        }
        Err(e) => {
            let mut con = PlatformConsole(devices);
            let _ = writeln!(con, "[eth-univ] bind FAIL: {:?}", e);
        }
    }
}

pub(super) fn bind_wifi_pci<A: Arch, P: PlatformDevices>(
    ctx: &mut PciBindCtx<'_, A::PageTable, BitmapFrameAllocator>,
    ecam: &EcamSpace,
    d: &PciDevice,
    next_msi_vec: &mut u8,
    devices: &mut P,
    bound: &mut BoundPciDevices,
) {
    match WifiPciDevice::bind(ctx) {
        Ok(wifi_dev) => {
            let irq_info = program_pci_irq::<A>(
                ecam,
                d,
                IrqSourceKind::WifiNic,
                next_msi_vec,
                ctx.mmio_bridge,
                ctx.pt,
                ctx.alloc,
            );
            let mut con = PlatformConsole(devices);
            let _ = writeln!(
                con,
                "[wifi-univ] CRTP {} ({}, mlo_links={}, fw={}, irq={:?})",
                wifi_dev.desc.chip_name,
                wifi_dev.desc.max_gen.label(),
                wifi_dev.desc.mlo_links,
                wifi_dev.desc.firmware_path,
                irq_info
            );
            if bound.wifi_pci.is_none() {
                bound.wifi_pci = Some(wifi_dev);
            }
        }
        Err(e) => {
            let mut con = PlatformConsole(devices);
            let _ = writeln!(con, "[wifi-univ] bind FAIL: {:?}", e);
        }
    }
}

pub(super) fn bind_e1000e<A: Arch, P: PlatformDevices>(
    ctx: &mut PciBindCtx<'_, A::PageTable, BitmapFrameAllocator>,
    ecam: &EcamSpace,
    d: &PciDevice,
    next_msi_vec: &mut u8,
    devices: &mut P,
    bound: &mut BoundPciDevices,
) {
    if !IntelE1000eHw::matches(d) {
        return;
    }
    match drv_intel_e1000e::bind_engine::<KernelCoherentDma, _, _>(ctx) {
        Ok(mut nic) => {
            let irq_info = program_pci_irq::<A>(
                ecam,
                d,
                IrqSourceKind::EthernetNic,
                next_msi_vec,
                ctx.mmio_bridge,
                ctx.pt,
                ctx.alloc,
            );
            let mac = nic.mac_addr();
            let link = nic.link_state();
            let mut frame = [0u8; 60];
            let _ = EthHeader::write(ETH_BROADCAST, mac, ETH_TYPE_ARP, &mut frame);
            let tx_ok = nic.tx_frame(&frame).is_ok();
            {
                let mut con = PlatformConsole(devices);
                let _ = writeln!(
                    con,
                    "[eth-ring] CRTP intel-e1000e OK mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={}({}Mbps) tx={} irq={:?}",
                    mac[0],
                    mac[1],
                    mac[2],
                    mac[3],
                    mac[4],
                    mac[5],
                    link.up,
                    link.speed_mbps,
                    tx_ok,
                    irq_info
                );
            }
            if bound.e1000e.is_none() {
                bound.e1000e = Some(nic);
            }
        }
        Err(e) => {
            let mut con = PlatformConsole(devices);
            let _ = writeln!(con, "[eth-ring] intel-e1000e FAIL: {:?}", e);
        }
    }
}

pub(super) fn bind_xhci<A: Arch, P: PlatformDevices>(
    ctx: &mut PciBindCtx<'_, A::PageTable, BitmapFrameAllocator>,
    ecam: &EcamSpace,
    d: &PciDevice,
    next_msi_vec: &mut u8,
    devices: &mut P,
    bound: &mut BoundPciDevices,
) {
    if !XhciController::matches_pci(d) {
        return;
    }
    match XhciController::bind(ctx) {
        Ok(xhci) => {
            let irq_info = program_pci_irq::<A>(
                ecam,
                d,
                IrqSourceKind::InputTouch,
                next_msi_vec,
                ctx.mmio_bridge,
                ctx.pt,
                ctx.alloc,
            );
            let info = xhci.info();
            let mut con = PlatformConsole(devices);
            let _ = writeln!(
                con,
                "[xhci]     CRTP xHCI v{:x}.{:02x} OK running={} slots={} ports={} connected={} irq={:?}",
                info.hci_version >> 8,
                info.hci_version & 0xFF,
                xhci.is_running(),
                info.max_slots,
                info.max_ports,
                info.connected_ports,
                irq_info
            );
            if bound.xhci.is_none() {
                bound.xhci = Some(xhci);
            }
        }
        Err(e) => {
            let mut con = PlatformConsole(devices);
            let _ = writeln!(con, "[xhci]     bind FAIL: {:?}", e);
        }
    }
}

pub(super) fn bind_usb4_nhi<A: Arch, P: PlatformDevices>(
    ctx: &mut PciBindCtx<'_, A::PageTable, BitmapFrameAllocator>,
    ecam: &EcamSpace,
    d: &PciDevice,
    next_msi_vec: &mut u8,
    devices: &mut P,
    bound: &mut BoundPciDevices,
) {
    if !Usb4NhiHw::matches_pci(d) {
        return;
    }
    match Usb4NhiHw::bind(ctx) {
        Ok(nhi) => {
            let irq_info = program_pci_irq::<A>(
                ecam,
                d,
                IrqSourceKind::Usb4Nhi,
                next_msi_vec,
                ctx.mmio_bridge,
                ctx.pt,
                ctx.alloc,
            );
            let mut con = PlatformConsole(devices);
            let _ = writeln!(
                con,
                "[usb4-nhi] CRTP PCIe 0C.03.40 USB4/TB5 NHI bound hw={} irq={:?}",
                nhi.is_hw_bound(),
                irq_info
            );
            if bound.usb4_nhi.is_none() {
                bound.usb4_nhi = Some(nhi);
            }
        }
        Err(e) => {
            let mut con = PlatformConsole(devices);
            let _ = writeln!(con, "[usb4-nhi] bind FAIL: {:?}", e);
        }
    }
}

pub(super) fn bind_virtio_net<A: Arch, P: PlatformDevices>(
    ctx: &mut PciBindCtx<'_, A::PageTable, BitmapFrameAllocator>,
    ecam: &EcamSpace,
    d: &PciDevice,
    next_msi_vec: &mut u8,
    devices: &mut P,
    bound: &mut BoundPciDevices,
) {
    if !VirtioNetHw::matches(d) {
        return;
    }
    if !devices.net_is_bound() && bound.virtio_net.is_none() {
        if let Ok(mut nic) = drv_virtio_net::bind_engine::<KernelCoherentDma, _, _>(ctx) {
            nic.enable_interrupts();
            let mut iommu = crate::net_runtime::KernelZcIommu::new(IommuBackendKind::AmdVi);
            let domain = IovaDomainConfig {
                domain_id: 1,
                owner_pid: 0,
                iova_base: 0x0010_0000,
                iova_window_bytes: virtio_net_zc_required_iova_bytes(VIRTIO_NET_ZC_RING_LEN),
                backend: IommuBackendKind::AmdVi,
            };
            if let Ok(mut zc_ch) = VirtioNetZeroCopyChannel::init(
                nic.hw.hw_mac_addr(),
                nic.hw.hw_offloads(),
                domain,
                ctx.hhdm_offset,
                ctx.alloc,
                &mut iommu,
                4,
            ) {
                // `VirtioNetHw` negotiates a single `(rx_q=0, tx_q=1)` pair and pre-posts `rx_bufs`.
                // Keep `VirtioNetZeroCopyChannel` decoupled here rather than aliasing the same
                // physical VirtQueues with two independent `used.idx`/`avail.idx` cursors.
                zc_ch.enable_interrupts();
                crate::net_runtime::install_zc_virtio_net(zc_ch, iommu);
            }
            bound.virtio_net = Some(nic);
        }
    } else {
        devices.net_enable_interrupts();
    }
    let _ = program_pci_irq::<A>(
        ecam,
        d,
        IrqSourceKind::EthernetNic,
        next_msi_vec,
        ctx.mmio_bridge,
        ctx.pt,
        ctx.alloc,
    );
}
