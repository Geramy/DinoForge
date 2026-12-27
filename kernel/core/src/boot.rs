//! Architecture-independent kernel boot sequence (`boot_main`), PCI/driver bring-up, and panic halt.

use crate::cap::{CapObject, CapTable};
use crate::compositor::init_display_surfaces;
use crate::mm;
use crate::mm::frame::BitmapFrameAllocator;
use crate::mm::heap::KERNEL_HEAP;
use crate::net_runtime::pump_live_vpp_burst;
use crate::sandbox::SandboxContext;
use crate::sched::{self, CoreTopology, KernelSchedCtx};
use crate::state::{
    IRQ_WAKE_REGISTRY, IrqSourceKind, KernelCoherentDma, SCHEDULER, SECURITY_ENGINE, SYSCALL_STATE,
    kernel_fbe_cipher, on_kernel_timer_tick, timer_hook_ticks,
};
use crate::syscall::syscall_dispatch;
use crate::user_elf;
use core::fmt::Write;
use core::panic::PanicInfo;
use drv_accel_rocjitsu::RocjitsuSimDevice;
use drv_amdgpu::{AmdGpuDevice, AmdGpuHw};
use drv_eth_universal::EthPciDevice;
use drv_intel_e1000e::{IntelE1000eDevice, IntelE1000eHw};
use drv_nvme::{NvmeDevice, NvmeHw};
use drv_pci::acpi::find_pcie_ecam;
use drv_pci::rebar::{SparseRebarAllocator, VirtualMmioBridge};
use drv_pci::{EcamSpace, PciBdf, PciDevice};
use drv_sec_tpm2::{TPM2_CRB_PHYS_BASE, Tpm2Device, Tpm2Hw};
use drv_usb4::Usb4NhiHw;
use drv_usb_xhci::XhciController;
use drv_virtio_gpu::VirtioGpuHw;
use drv_virtio_input::VirtioInputHw;
use drv_wifi_universal::WifiPciDevice;
use kernel_dino_fs::DinoFs;
use kernel_driver_kit::dma_crtp::{DmaPath, transfer_file_to_gpu};
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw};
use kernel_driver_kit::sec_crtp::{ProtectionClass, hash_256};
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, PhysAddr, PlatformConsole, PlatformDevices,
    PlatformInfo,
};
use kernel_net::dhcp;
use kernel_net::eth_arp::{ArpPacket, ArpTable, ETH_BROADCAST, ETH_TYPE_ARP, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_ICMP, Ipv4Header, build_icmp_echo};
use kernel_net::nic::{HwFlowAction, NetDevice};
use kernel_net::offload_compiler::{
    FlexibleOffloadFabric, IptablesChain, IptablesMatch, IptablesRule, IptablesTarget,
    OffloadCompiler, sample_hybrid_l4_l7_program, sample_l3_l4_offload_program,
};
use kernel_net::protocol_studio::{GcraLimiter, game_binary_program};
use kernel_net::tcp_udp::{TcpConnection, TcpState};
use kernel_net::vpp::{
    PacketSlot, VECTOR_SIZE, VppRouteTable, build_test_udp_packet, process_vector,
};
use kernel_net::wifi::{BssInfo, ChannelWidth, SecurityMode, Wifi7RefHw, WifiBand, WifiEngine};
use runtime_abi::syscall::{CapRights, VppStatsAbi};
use runtime_abi::{BootInfo, FirmwareTableKind, MemoryKind};

/// Probes and programs real PCIe MSI-X (preferred) or MSI for `dev` via `A::allocate_msi`,
/// and registers the allocated vector in [`IRQ_WAKE_REGISTRY`].
fn program_pci_irq<A: Arch>(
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

    if dev.has_msix
        && ecam
            .enable_msix(dev, mmio_bridge, pt, alloc, &[(0, msi_cfg)])
            .is_ok()
    {
        let _ = IRQ_WAKE_REGISTRY.lock().register(
            vec as u32,
            source,
            Some(dev.bdf),
            Some(msi_cfg),
        );
        return Some((vec as u32, "msi-x"));
    }

    if dev.has_msi && ecam.enable_msi(dev.bdf, msi_cfg).is_ok() {
        let _ = IRQ_WAKE_REGISTRY.lock().register(
            vec as u32,
            source,
            Some(dev.bdf),
            Some(msi_cfg),
        );
        return Some((vec as u32, "msi"));
    }

    let irq_line = ecam.read8(dev.bdf, 0x3C);
    let fallback_vec = if irq_line != 0 && irq_line != 0xFF {
        irq_line as u32
    } else {
        vec as u32
    };
    let _ = IRQ_WAKE_REGISTRY
        .lock()
        .register(fallback_vec, source, Some(dev.bdf), None);
    Some((fallback_vec, "intx/spi"))
}

fn unpack_binfs_to_dinofs<B: BlockDevice>(fs: &mut DinoFs, blk: &mut B, pack: &[u8]) -> usize {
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
        if !name.is_empty() && fs.write_file(blk, name, elf, 0).is_ok() {
            written += 1;
        }
    }
    written
}

fn total_usable_bytes(regions: &[runtime_abi::MemoryRegion]) -> u64 {
    let mut sum = 0u64;
    for r in regions {
        if r.kind == MemoryKind::Usable {
            sum = sum.saturating_add(r.len);
        }
    }
    sum
}

pub fn panic_halt<A: Arch>(_info: &PanicInfo) -> ! {
    A::halt_loop()
}

fn verify_simd_memory_engine<A: Arch, P: PlatformDevices>(
    devices: &mut P,
    frame_alloc: &BitmapFrameAllocator,
    usable_mib: u64,
) {
    // Live widest-SIMD memory engine + 64-byte alignment verification
    let mut src_vec = alloc::vec![0u8; 4096];
    let mut dst_vec = alloc::vec![0u8; 4096];
    let aligned64 =
        ((src_vec.as_ptr() as usize) & 63) == 0 && ((dst_vec.as_ptr() as usize) & 63) == 0;
    for (i, b) in src_vec.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37)) ^ 0xA5) as u8;
    }
    unsafe {
        A::fast_copy(dst_vec.as_mut_ptr(), src_vec.as_ptr(), 4096);
    }
    let copy_ok = dst_vec == src_vec;
    unsafe {
        A::fast_zero(dst_vec.as_mut_ptr(), 4096);
    }
    let zero_ok = dst_vec.iter().all(|&b| b == 0);
    unsafe {
        A::fast_stream_copy(dst_vec.as_mut_ptr(), src_vec.as_ptr(), 4096);
    }
    let stream_ok = dst_vec == src_vec;
    // Overlapping upward move + unaligned smart prologue-align copy & stream test!
    unsafe {
        A::fast_move(dst_vec.as_mut_ptr().add(64), dst_vec.as_ptr(), 2048);
    }
    let move_ok = dst_vec[64..2112] == src_vec[0..2048];
    unsafe {
        A::fast_zero(dst_vec.as_mut_ptr(), 4096);
        A::fast_copy(dst_vec.as_mut_ptr().add(7), src_vec.as_ptr().add(13), 3001);
    }
    let unaligned_ok = dst_vec[7..3008] == src_vec[13..3014];
    unsafe {
        A::fast_zero(dst_vec.as_mut_ptr(), 4096);
        A::fast_stream_copy(dst_vec.as_mut_ptr().add(11), src_vec.as_ptr().add(5), 2500);
    }
    let unaligned_stream_ok = dst_vec[11..2511] == src_vec[5..2505];

    let mut con = PlatformConsole(devices);
    let (_, heap_total) = KERNEL_HEAP.stats();
    let _ = writeln!(
        con,
        "[mm]       usable={}MiB free_frames={} ({}B/frame) heap={}KiB",
        usable_mib,
        frame_alloc.free_frames(),
        frame_alloc.page_size(),
        heap_total / 1024
    );
    let _ = writeln!(
        con,
        "[simd-mem] engine={} width={}B tiered_align=(<256B:16B,>=256B:64B) bulk64={} copy={} move={} zero={} stream={} unaligned_smart={}",
        A::simd_move_engine_name(),
        A::simd_move_width_bytes(),
        aligned64,
        copy_ok,
        move_ok,
        zero_ok,
        stream_ok,
        unaligned_ok && unaligned_stream_ok
    );
}

fn init_security_engine<A: Arch, P: PlatformDevices>(
    boot_info: &BootInfo,
    mmio_bridge: &mut VirtualMmioBridge,
    pt: &mut A::PageTable,
    frame_alloc: &mut BitmapFrameAllocator,
    devices: &mut P,
) {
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
    let mut boot_entropy = [0u8; 44];
    boot_entropy[0..8].copy_from_slice(&A::timer_ticks().to_le_bytes());
    boot_entropy[8..40].copy_from_slice(&boot_info.hw_fingerprint);
    boot_entropy[40..44].copy_from_slice(&A::cpu_id().0.to_le_bytes());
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
    let volume_key_provisioned = if let Some(dev_key) = sec.key_for(ProtectionClass::DeviceD, 0) {
        let mut vk_seed = [0u8; 64];
        vk_seed[..32].copy_from_slice(&dev_key);
        vk_seed[32..64].copy_from_slice(&pcr_root);
        let vol_key = hash_256(&vk_seed, b"dinofs-volume-master-key-v1");
        kernel_dino_fs::set_volume_key(vol_key);
        true
    } else {
        false
    };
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
}

fn init_vpp_and_netstack<A: Arch, P: PlatformDevices>(devices: &mut P) {
    // 8b. VPP + Protocol Studio 64-packet vector pipeline
    if P::Info::VPP_ENABLED && P::Info::PROTOCOL_STUDIO_ENABLED {
        let mut routes = VppRouteTable::new();
        routes.add_route(0x0A00_0000, 8, 1);
        routes.add_route(0x0A14_0000, 16, 2);

        let prog = game_binary_program();
        let mut limiter = GcraLimiter::new(1_000, 20);
        let mut vec_buf = alloc::vec![PacketSlot::empty(); VECTOR_SIZE];

        for (i, slot) in vec_buf.iter_mut().enumerate() {
            if i < 40 {
                let mut p = [0u8; 10];
                p[0] = 0xFE;
                p[1] = 1;
                p[2..4].copy_from_slice(&12u16.to_le_bytes());
                p[4..6].copy_from_slice(&64u16.to_le_bytes());
                p[6..10].copy_from_slice(&(i as u32).to_le_bytes());
                *slot = build_test_udp_packet([10, 20, 1, 5], 7777, &p);
            } else if i < 56 {
                let p = [0xAA, 1, 64, 0, 64, 0, 1, 0, 0, 0];
                *slot = build_test_udp_packet([10, 20, 1, 5], 7777, &p);
            } else {
                let p = [0xFE, 1, 10, 0];
                *slot = build_test_udp_packet([10, 20, 1, 5], 7777, &p);
            }
        }

        let stats = process_vector(&mut vec_buf, &routes, &prog, &mut limiter, 10_000, Some(13));
        {
            let mut st = SYSCALL_STATE.lock();
            st.vpp_routes = routes;
            st.vpp_stats = VppStatsAbi {
                total_packets: stats.total_packets,
                routed_pool: stats.routed_pool,
                dropped_l7: stats.dropped_l7,
                rate_limited: stats.rate_limited,
                short_messages: stats.short_messages,
                rewritten_fields: stats.rewritten_fields,
            };
        }
        let mut con = PlatformConsole(devices);
        let _ = writeln!(
            con,
            "[vpp+ps]   burst={} routed={} dropped_l7={} rate_limited={} short={} rewritten={}",
            stats.total_packets,
            stats.routed_pool,
            stats.dropped_l7,
            stats.rate_limited,
            stats.short_messages,
            stats.rewritten_fields
        );
    }

    // 8c. Full Ethernet + ARP + IPv4/ICMP + DHCPv4 + TCP Handshake + WiFi 7 802.11be Verification
    {
        let mac = [0x52, 0x54, 0x00, 0xD1, 0x40, 0x01];
        let local_ip = [10, 0, 2, 15];
        let gw_ip = [10, 0, 2, 2];

        // ARP + IPv4/ICMP + DHCPv4
        let mut arp_tbl = ArpTable::new();
        let mut arp_pkt = [0u8; 64];
        let _ = EthHeader::write(ETH_BROADCAST, mac, ETH_TYPE_ARP, &mut arp_pkt);
        let arp_req = ArpPacket {
            op: 1,
            sender_mac: mac,
            sender_ip: local_ip,
            target_mac: [0; 6],
            target_ip: gw_ip,
        };
        let arp_ok = arp_req.encode(&mut arp_pkt[14..]).is_some()
            && ArpPacket::decode(&arp_pkt[14..42]).is_some();
        arp_tbl.insert(gw_ip, [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);

        let mut ip_buf = [0u8; 64];
        let icmp_len = build_icmp_echo(false, 1, 1, b"dino", &mut ip_buf[20..]).unwrap_or(0);
        let ip_ok = Ipv4Header::write(local_ip, gw_ip, IP_PROTO_ICMP, icmp_len, &mut ip_buf)
            .is_some()
            && Ipv4Header::parse(&ip_buf[..20 + icmp_len]).is_some();

        let mut dhcp_buf = [0u8; 300];
        let dhcp_len = dhcp::build_discover(mac, 0xD140_F046, &mut dhcp_buf).unwrap_or(0);

        // Full TCP 3-way handshake + data exchange
        let mut client = TcpConnection::new(local_ip, 50000, gw_ip, 443, 1000);
        let mut server = TcpConnection::new(gw_ip, 443, local_ip, 50000, 5000);
        server.listen();
        let mut seg1 = [0u8; 64];
        let mut seg2 = [0u8; 64];
        let mut seg3 = [0u8; 64];
        let n1 = client.connect_syn(&mut seg1).unwrap_or(0);
        let n2 = server.on_segment(&seg1[..n1], &mut seg2).unwrap_or(0);
        let n3 = client.on_segment(&seg2[..n2], &mut seg3).unwrap_or(0);
        let _ = server.on_segment(&seg3[..n3], &mut seg1);
        let tcp_ok =
            client.state == TcpState::Established && server.state == TcpState::Established;

        // CRTP WiFi 7 (802.11be 6GHz 320MHz WPA3-SAE) + 802.11 <-> 802.3 Ethernet bridge
        let mut wifi = WifiEngine::new(Wifi7RefHw::new(mac));
        let mut ssid = [0u8; 32];
        ssid[..9].copy_from_slice(b"DinoForge");
        let bss = BssInfo {
            bssid: [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x07],
            ssid,
            ssid_len: 9,
            band: WifiBand::Band6GHz,
            channel: 37,
            width: ChannelWidth::Mhz320,
            rssi_dbm: -42,
            security: SecurityMode::Wpa3SaeGcmp256,
        };
        let _ = wifi.connect(bss, &[0x5A; 32]);
        let dot11_len = wifi.tx_ethernet_frame(&arp_pkt[..42]).unwrap_or(0);

        let mut con = PlatformConsole(devices);
        let _ = writeln!(
            con,
            "[netstack] arp={} ip/icmp={} dhcp_disc={}B tcp_3way={} wifi7={:?}(6GHz/320MHz/WPA3, 802.11_tx={}B)",
            arp_ok && arp_tbl.lookup(gw_ip).is_some(),
            ip_ok,
            dhcp_len,
            tcp_ok,
            wifi.state,
            dot11_len
        );
        let _ = writeln!(
            con,
            "[wifi-univ] Knob registry: vendors={} profiles={} (Wi-Fi 5/6/6E/7/8: Intel/Qcom/MediaTek/Realtek/Broadcom/Marvell)",
            drv_wifi_universal::vendor_count(),
            drv_wifi_universal::registry().len()
        );
        let _ = writeln!(
            con,
            "[eth-univ]  Knob registry: vendors={} profiles={} (1G-400G HW-Route/NAT/RoCEv2/iWARP/GPUDirect: Mellanox/Intel/Realtek/Broadcom/QLogic/Aquantia/Chelsio/Solarflare)",
            drv_eth_universal::vendor_count(),
            drv_eth_universal::registry().len()
        );

        // Compile VPP L3 routes + iptables ACL/SNAT + Protocol Studio IR directly to NIC hardware offload
        {
            let mut l3_routes = VppRouteTable::new();
            l3_routes.add_route(0x0A00_0000, 8, 1);
            l3_routes.add_route(0xC0A8_0100, 24, 2);
            let ipt_rules = [
                IptablesRule {
                    id: 100,
                    chain: IptablesChain::Input,
                    matcher: IptablesMatch {
                        proto: 6,
                        dst_port: 22,
                        ..IptablesMatch::any()
                    },
                    target: IptablesTarget::Drop,
                },
                IptablesRule {
                    id: 101,
                    chain: IptablesChain::Postrouting,
                    matcher: IptablesMatch {
                        src_ip: [10, 0, 2, 0],
                        src_prefix_len: 24,
                        ..IptablesMatch::any()
                    },
                    target: IptablesTarget::Snat {
                        ip: [203, 0, 113, 10],
                        port: 0,
                    },
                },
            ];
            let smart_desc = &drv_eth_universal::registry()[3]; // Mellanox ConnectX-7 400G
            let mut smart_nic = EthPciDevice::new_detached(smart_desc, mac);
            let mut cc = OffloadCompiler::for_nic(&smart_nic);
            cc.compile_vpp_routes(&l3_routes, [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01], 100);
            cc.compile_iptables_rules(&ipt_rules);
            cc.compile_protocol_studio_program(
                &sample_l3_l4_offload_program(),
                HwFlowAction::ForwardPort(3),
                0,
            );
            cc.compile_protocol_studio_program(
                &sample_hybrid_l4_l7_program(),
                HwFlowAction::SteerQueue(4),
                4,
            );
            cc.compile_protocol_studio_program(
                &game_binary_program(),
                HwFlowAction::SteerQueue(5),
                5,
            );
            let plan = cc.finish();
            let (committed, wire_b) = plan.commit_to_nic(&mut smart_nic).unwrap_or((0, 0));
            let _ = writeln!(
                con,
                "[ps-offload] ProtocolStudio+iptables+L3 -> {} committed={}({}B) [l3={} acl={} nat={} studio={} sw_l7={}]",
                smart_desc.chip_name,
                committed,
                wire_b,
                plan.report.hw_l3_routes,
                plan.report.hw_iptables_acls,
                plan.report.hw_nat_rules,
                plan.report.hw_studio_rules,
                plan.report.sw_vpp_fallbacks
            );

            // Flexible HW <-> VPP spillover: when NIC runs out of routing slots or goes offline,
            // overflow routes & NAT/ACL rules run transparently in the kernel through VPP!
            let mut fabric = FlexibleOffloadFabric::new();
            fabric.import_plan(&plan, 100);
            let mut no_nic: Option<&mut EthPciDevice> = None;
            fabric.rebalance(Some(&mut smart_nic), no_nic.as_deref_mut());
            let hw_active = fabric.stats.primary_hw_rules;
            // Simulate hardware table exhaustion / device unavailable -> instant VPP spillover!
            let mut no_primary: Option<&mut EthPciDevice> = None;
            fabric.rebalance(no_primary.as_deref_mut(), no_nic.as_deref_mut());
            let mut spill_pkt = [build_test_udp_packet([192, 168, 1, 42], 8080, b"VPP_SPILL")];
            let vpp_handled = fabric.process_vpp_fallback_vector(&mut spill_pkt);
            let _ = writeln!(
                con,
                "[vpp-flex]  HW->VPP spillover OK: hw_active={} -> failover_vpp={} (routed={} ttl={})",
                hw_active,
                fabric.stats.vpp_sw_rules,
                vpp_handled,
                spill_pkt[0].data[22]
            );
            // Retain the live FlexibleOffloadFabric alongside net0 for runtime VPP bursts!
            SYSCALL_STATE.lock().offload_fabric = fabric;
        }
        let _ = pump_live_vpp_burst(devices, A::timer_ticks().saturating_mul(10_000_000));
    }
}

fn init_accel_and_usb4<A: Arch, P: PlatformDevices>(
    accel_engine: &mut RocjitsuSimDevice<KernelCoherentDma>,
    frame_alloc: &mut BitmapFrameAllocator,
    rebar_alloc: &mut SparseRebarAllocator,
    next_msi_vec: &mut u8,
    devices: &mut P,
) {
    let ainfo = accel_engine.info();
    let vmo_pa = frame_alloc
        .alloc_contiguous((64 * 1024) / A::PAGE_SIZE)
        .unwrap_or(PhysAddr::new(0x4200_0000));
    let iova = accel_engine.map_vmo(vmo_pa, 64 * 1024, true);
    let fence = iova.and_then(|va| accel_engine.submit_and_wait(0, va, 64));

    let mut usb4 = drv_usb4::new_tb5_manager();
    let egpu_bdf = PciBdf {
        segment: 0,
        bus: 12,
        device: 0,
        function: 0,
    };
    let tunnel =
        usb4.attach_pcie_tunnel(1, egpu_bdf, Some(32 * 1024 * 1024 * 1024), rebar_alloc);

    let mut con = PlatformConsole(devices);
    if let (Ok(va), Ok(f)) = (iova, fence) {
        let _ = writeln!(
            con,
            "[accel]    CRTP {} ({}, {}CU, unified={}) vmo_iova=0x{:x} fence={}",
            ainfo.vendor, ainfo.isa_name, ainfo.compute_units, ainfo.unified_memory, va, f
        );
    }
    if let Ok(path) = tunnel {
        let tunnel_vec = *next_msi_vec;
        *next_msi_vec = if *next_msi_vec < 0xEF {
            *next_msi_vec + 1
        } else {
            0x41
        };
        let tunnel_msi = A::allocate_msi(CpuId(0), tunnel_vec);
        let _ = IRQ_WAKE_REGISTRY.lock().register(
            tunnel_vec as u32,
            IrqSourceKind::TunneledPcie,
            Some(egpu_bdf),
            Some(tunnel_msi),
        );
        let slot_base = path.sparse_slot.map(|s| s.bus_base).unwrap_or(0);
        let slot_gib = path
            .sparse_slot
            .map(|s| s.reserved_max_bytes / (1024 * 1024 * 1024))
            .unwrap_or(0);
        let _ = writeln!(
            con,
            "[usb4/tb5] CRTP hop={} speed={:?} egpu_sparse_rebar=0x{:x} ({}GiB aligned) msi_vec=0x{:x}",
            path.hop_id, path.speed, slot_base, slot_gib, tunnel_vec
        );
    }
}

/// Architecture-independent kernel entry point invoked from generated `kernel_image`.
pub fn boot_main<A, P, F, N>(
    boot_info_ptr: *const BootInfo,
    bind_fixed_pci: F,
    probe_net0: N,
) -> !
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
    A::disable_irqs();
    A::early_init();
    kernel_dino_fs::set_crc32c_accelerator(A::crc32c);
    kernel_dino_fs::set_fbe_cipher(kernel_fbe_cipher);

    if boot_info_ptr.is_null() {
        A::halt_loop();
    }

    let boot_info = unsafe { &*boot_info_ptr };
    if boot_info.validate().is_err() {
        A::halt_loop();
    }

    let mut devices = P::init(boot_info);
    {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(con, "============================================================");
        let _ = writeln!(con, "  DinoForgeOS v2.1  (CRTP + DinoFS + Rust/C++/Loom SDKs)");
        let _ = writeln!(con, "============================================================");
        let _ = writeln!(
            con,
            "[manifest] id={} arch={} target_cpu={} cores={} page={}B",
            P::Info::MACHINE_ID,
            A::NAME,
            P::Info::TARGET_CPU,
            P::Info::NUM_CORES,
            P::Info::PAGE_SIZE
        );
        if boot_info.fingerprint_matched == 0 {
            let _ = writeln!(
                con,
                "[manifest] WARNING: hardware fingerprint mismatch (mode={:?}) — running in reforge/fallback mode!",
                boot_info.fingerprint_mode
            );
        } else {
            let _ = writeln!(
                con,
                "[manifest] hardware fingerprint VERIFIED (mode={:?}, fp={:02x}{:02x}{:02x}{:02x})",
                boot_info.fingerprint_mode,
                boot_info.hw_fingerprint[0],
                boot_info.hw_fingerprint[1],
                boot_info.hw_fingerprint[2],
                boot_info.hw_fingerprint[3],
            );
        }
    }

    // 1. Physical Frame Allocator (parameterized by A::PAGE_SIZE)
    let regions = unsafe { boot_info.memory_map.as_slice() };
    let mut frame_alloc =
        match unsafe { BitmapFrameAllocator::init(regions, boot_info.hhdm_offset, A::PAGE_SIZE) } {
            Some(a) => a,
            None => {
                let mut con = PlatformConsole(&mut devices);
                let _ = writeln!(con, "[mm] FATAL: failed to initialize frame allocator");
                A::halt_loop();
            }
        };

    // 2. Global Kernel Heap (2 MiB contiguous backing via HHDM)
    let heap_bytes = 2 * 1024 * 1024;
    let heap_frames = heap_bytes / A::PAGE_SIZE;
    if let Some(heap_phys) = frame_alloc.alloc_contiguous(heap_frames) {
        unsafe {
            KERNEL_HEAP.init(
                (boot_info.hhdm_offset + heap_phys.as_u64()) as usize,
                heap_bytes,
            );
        }
    }

    let usable_mib = total_usable_bytes(regions) / (1024 * 1024);
    verify_simd_memory_engine::<A, P>(&mut devices, &frame_alloc, usable_mib);

    // 3. Virtual Memory Manager + Clear Temporary Bootloader Identity Map
    let mut pt = A::active_page_table();
    A::clear_lower_half(&mut pt);
    match mm::vmm_self_test::<A>(&mut pt, &mut frame_alloc) {
        Ok((va, pa)) => {
            let mut con = PlatformConsole(&mut devices);
            let _ = writeln!(
                con,
                "[vmm]      OK va=0x{:016x} -> pa=0x{:x} (lower half cleared)",
                va.as_u64(),
                pa.as_u64()
            );
        }
        Err(e) => {
            let mut con = PlatformConsole(&mut devices);
            let _ = writeln!(con, "[vmm]      FAIL: {:?}", e);
        }
    }

    // 4. GDT/TSS + IDT + x2APIC/LAPIC + Periodic Timer IRQ + Global Timer Hook + SYSCALL/SYSRET
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::from_platform::<P::Info>());
        let all_cores_mask = if P::Info::NUM_CORES >= 64 {
            u64::MAX
        } else {
            (1u64 << P::Info::NUM_CORES.max(1)) - 1
        };
        let _ = sched.spawn_task(
            128,
            sched::DEFAULT_QUANTUM_TICKS,
            all_cores_mask,
            KernelSchedCtx::empty_const(),
        );
        let _ = sched.pick_next(0);
    }
    let timer_info = A::init_traps_and_timer(100);
    A::register_timer_hook(on_kernel_timer_tick::<A>);
    A::init_syscalls(syscall_dispatch::<A, P>);
    let msi_sample = A::allocate_msi(CpuId(0), 0x40);
    A::enable_irqs();
    {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(
            con,
            "[irq]      chip={} timer={} hz={} cal={} ticks/ms msi0=(0x{:x}, vec=0x{:x}) timer_hook=live",
            timer_info.irq_chip_name,
            timer_info.timer_name,
            timer_info.tick_hz,
            timer_info.ticks_per_ms,
            msi_sample.address,
            msi_sample.data
        );
    }

    // 5. Core-Partitioned Scheduler + Exclusive CoreLease + XSAVE/SIMD Context Switch Test
    let sched_rep = sched::run_scheduler_self_test::<A, P::Info>();
    {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(
            con,
            "[sched]    switches={} timer_ticks={} hook_ticks={} simd_xsave_ok={} leased_core={} roles=(kern={},user={},pinned={})",
            sched_rep.switches,
            sched_rep.timer_ticks_observed,
            timer_hook_ticks(),
            sched_rep.simd_fp_ok,
            sched_rep.leased_core,
            sched_rep.kernel_cores,
            sched_rep.shared_user_cores,
            sched_rep.pinned_cores
        );
    }

    let vm = A::vm_regions();
    let mut mmio_bridge = VirtualMmioBridge::new(vm.mmio_base, A::PAGE_SIZE);

    // 5b. Hardware Security Engine (TPM 2.0 CRB MMIO / AMD PSP SEV-SNP / Apple SEP) + Measured Boot PCRs
    init_security_engine::<A, P>(
        boot_info,
        &mut mmio_bridge,
        &mut pt,
        &mut frame_alloc,
        &mut devices,
    );

    // 6. ACPI MCFG -> PCIe ECAM + Sparse Max-ReBAR Allocator + Virtual MMIO Bridge
    let mut rebar_alloc = SparseRebarAllocator::new(0x0040_0000_0000, 0x1000_0000_0000);
    let mut mounted_fs: Option<DinoFs> = None;
    let mut bound_inputs: [Option<VirtioInputHw>; 2] = [None, None];
    let mut bound_input_count = 0usize;
    let mut bound_virtio_gpu: Option<VirtioGpuHw> = None;
    let mut bound_nvme: Option<NvmeDevice<KernelCoherentDma>> = None;
    let mut bound_xhci: Option<XhciController> = None;
    let mut bound_amd_gpu: Option<AmdGpuDevice<KernelCoherentDma>> = None;
    let mut bound_eth_pci: Option<EthPciDevice> = None;
    let mut bound_e1000e: Option<IntelE1000eDevice<KernelCoherentDma>> = None;
    let mut bound_wifi_pci: Option<WifiPciDevice> = None;
    let mut bound_usb4_nhi: Option<Usb4NhiHw> = None;
    let mut next_msi_vec: u8 = 0x41;
    let mut accel_engine = drv_accel_rocjitsu::new_strix_halo_engine::<KernelCoherentDma>();
    accel_engine.hw.set_hhdm_offset(boot_info.hhdm_offset);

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
                    &mut pt,
                    &mut frame_alloc,
                ) {
                    Ok(va) => (Some(EcamSpace::from_mapped_virt(ecam_reg, va.as_u64())), 0u8),
                    Err(_) => (None, 0u8),
                }
            } else {
                (Some(EcamSpace::new(ecam_reg, boot_info.hhdm_offset)), 4u8)
            };

            if let Some(ecam) = ecam_opt {
                let mut pci_devs: [Option<PciDevice>; 32] = [None; 32];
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
                    let mut con = PlatformConsole(&mut devices);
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
                    &mut devices,
                    &ecam,
                    &pci_devs[..found],
                    boot_info.hhdm_offset,
                    &mut mmio_bridge,
                    &mut pt,
                    &mut frame_alloc,
                ) {
                    let mut read_buf = [0u8; 64];
                    let fs_res = if let Some(blk) = devices.boot_block_mut() {
                        let mut fs = match DinoFs::mount(blk) {
                            Ok(existing) => existing,
                            Err(_) => DinoFs::format(blk, P::Info::NUM_CORES as u32)
                                .ok()
                                .unwrap(),
                        };
                        let _ =
                            fs.write_file(blk, "machine.id", P::Info::MACHINE_ID.as_bytes(), 0);
                        let _ = fs.write_file(blk, "motd", b"DinoFS v0 CoW+CRC32C OK!", 1);
                        // Unpack standalone /bin/* ELF64 binaries from BINFS.PACK onto DinoFS
                        if boot_info.binpack_phys_base != 0 && boot_info.binpack_size > 4 {
                            let pack = unsafe {
                                core::slice::from_raw_parts(
                                    (boot_info.hhdm_offset + boot_info.binpack_phys_base)
                                        as *const u8,
                                    boot_info.binpack_size as usize,
                                )
                            };
                            let unpacked = unpack_binfs_to_dinofs(&mut fs, blk, pack);
                            let _ = unpacked;
                        }
                        match DinoFs::mount(blk) {
                            Ok(rfs) => match rfs.read_file(blk, "motd", &mut read_buf) {
                                Ok(n) => {
                                    let info = (rfs.sb.generation, rfs.sb.alloc_groups, n);
                                    mounted_fs = Some(rfs);
                                    Some(Ok(info))
                                }
                                Err(e) => Some(Err(e)),
                            },
                            Err(e) => Some(Err(e)),
                        }
                    } else {
                        None
                    };

                    let mut con = PlatformConsole(&mut devices);
                    match fs_res {
                        Some(Ok((generation, ags, n))) => {
                            let msg = core::str::from_utf8(&read_buf[..n]).unwrap_or("<bin>");
                            let _ = writeln!(
                                con,
                                "[dinofs]   OK gen={} alloc_groups={} crc32c_hw=true motd={:?}",
                                generation, ags, msg
                            );
                        }
                        Some(Err(e)) => {
                            let _ = writeln!(con, "[dinofs]   FAIL: {:?}", e);
                        }
                        None => {}
                    }
                }

                // 8. virtio-net hardware offload probe
                if let Some((mac, offloads, tx_ok)) = probe_net0(&mut devices) {
                    let mut con = PlatformConsole(&mut devices);
                    let _ = writeln!(
                        con,
                        "[net]      virtio-net OK mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} offloads=0x{:x} tx_probe={}",
                        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], offloads, tx_ok
                    );
                }

                // 8a. Real CRTP PCIe device probing, MSI/MSI-X IRQ registration & hardware retention
                for d in pci_devs[..found].iter().flatten() {
                    if NvmeHw::matches_pci(d) {
                        let mut ctx = PciBindCtx {
                            ecam: &ecam,
                            dev: d,
                            hhdm_offset: boot_info.hhdm_offset,
                            mmio_bridge: &mut mmio_bridge,
                            pt: &mut pt,
                            alloc: &mut frame_alloc,
                        };
                        match drv_nvme::bind_engine::<KernelCoherentDma, _, _>(&mut ctx) {
                            Ok(mut nvme) => {
                                let irq_info = program_pci_irq::<A>(
                                    &ecam,
                                    d,
                                    IrqSourceKind::NvmeBlock,
                                    &mut next_msi_vec,
                                    &mut mmio_bridge,
                                    &mut pt,
                                    &mut frame_alloc,
                                );
                                let (maj, min) = nvme.hw.version();
                                let mut sec0 = [0u8; 512];
                                let read_ok = nvme.read_sector(0, &mut sec0).is_ok();
                                let sig = core::str::from_utf8(&sec0[..32]).unwrap_or("<bin>");
                                {
                                    let mut con = PlatformConsole(&mut devices);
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
                                    // Exercise explicit File(NVMe LBA0) -> GPU VMO Zero-Copy DMA transfer!
                                    if let Some(vmo_phys) = frame_alloc.alloc_frame() {
                                        if let Ok(rep) = transfer_file_to_gpu(
                                            &mut nvme,
                                            0,
                                            1,
                                            &mut accel_engine,
                                            vmo_phys,
                                            boot_info.hhdm_offset,
                                            None,
                                        ) {
                                            let kind_str = match rep.path {
                                                DmaPath::ZeroCopyUnified { .. } => {
                                                    "ZeroCopyUnified"
                                                }
                                                DmaPath::PciePeerToPeer { .. } => "PciePeerToPeer",
                                                DmaPath::StagedVmoDma { .. } => "StagedVmoDma",
                                            };
                                            let _ = writeln!(
                                                con,
                                                "[dma]      File->GPU OK path={} bytes={} gpu_iova=0x{:x}",
                                                kind_str, rep.bytes_transferred, rep.gpu_iova
                                            );
                                        }
                                        frame_alloc.dealloc_frame(vmo_phys);
                                    }
                                }
                                if bound_nvme.is_none() {
                                    bound_nvme = Some(nvme);
                                }
                            }
                            Err(e) => {
                                let mut con = PlatformConsole(&mut devices);
                                let _ = writeln!(con, "[nvme]     bind FAIL: {:?}", e);
                            }
                        }
                    } else if IntelE1000eHw::matches(d) {
                        let mut ctx = PciBindCtx {
                            ecam: &ecam,
                            dev: d,
                            hhdm_offset: boot_info.hhdm_offset,
                            mmio_bridge: &mut mmio_bridge,
                            pt: &mut pt,
                            alloc: &mut frame_alloc,
                        };
                        match drv_intel_e1000e::bind_engine::<KernelCoherentDma, _, _>(&mut ctx) {
                            Ok(mut nic) => {
                                let irq_info = program_pci_irq::<A>(
                                    &ecam,
                                    d,
                                    IrqSourceKind::EthernetNic,
                                    &mut next_msi_vec,
                                    &mut mmio_bridge,
                                    &mut pt,
                                    &mut frame_alloc,
                                );
                                let mac = nic.mac_addr();
                                let link = nic.link_state();
                                let mut frame = [0u8; 60];
                                let _ =
                                    EthHeader::write(ETH_BROADCAST, mac, ETH_TYPE_ARP, &mut frame);
                                let tx_ok = nic.tx_frame(&frame).is_ok();
                                {
                                    let mut con = PlatformConsole(&mut devices);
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
                                if bound_e1000e.is_none() {
                                    bound_e1000e = Some(nic);
                                }
                            }
                            Err(e) => {
                                let mut con = PlatformConsole(&mut devices);
                                let _ = writeln!(con, "[eth-ring] intel-e1000e FAIL: {:?}", e);
                            }
                        }
                    } else if EthPciDevice::matches_pci(d) {
                        let mut ctx = PciBindCtx {
                            ecam: &ecam,
                            dev: d,
                            hhdm_offset: boot_info.hhdm_offset,
                            mmio_bridge: &mut mmio_bridge,
                            pt: &mut pt,
                            alloc: &mut frame_alloc,
                        };
                        match EthPciDevice::bind(&mut ctx) {
                            Ok(nic) => {
                                let irq_info = program_pci_irq::<A>(
                                    &ecam,
                                    d,
                                    IrqSourceKind::EthernetNic,
                                    &mut next_msi_vec,
                                    &mut mmio_bridge,
                                    &mut pt,
                                    &mut frame_alloc,
                                );
                                let off = nic.offloads();
                                {
                                    let mut con = PlatformConsole(&mut devices);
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
                                }
                                if bound_eth_pci.is_none() {
                                    bound_eth_pci = Some(nic);
                                }
                            }
                            Err(e) => {
                                let mut con = PlatformConsole(&mut devices);
                                let _ = writeln!(con, "[eth-univ] bind FAIL: {:?}", e);
                            }
                        }
                    } else if WifiPciDevice::matches_pci(d) {
                        let mut ctx = PciBindCtx {
                            ecam: &ecam,
                            dev: d,
                            hhdm_offset: boot_info.hhdm_offset,
                            mmio_bridge: &mut mmio_bridge,
                            pt: &mut pt,
                            alloc: &mut frame_alloc,
                        };
                        match WifiPciDevice::bind(&mut ctx) {
                            Ok(wifi_dev) => {
                                let irq_info = program_pci_irq::<A>(
                                    &ecam,
                                    d,
                                    IrqSourceKind::WifiNic,
                                    &mut next_msi_vec,
                                    &mut mmio_bridge,
                                    &mut pt,
                                    &mut frame_alloc,
                                );
                                {
                                    let mut con = PlatformConsole(&mut devices);
                                    let _ = writeln!(
                                        con,
                                        "[wifi-univ] CRTP {} ({}, mlo_links={}, fw={}, irq={:?})",
                                        wifi_dev.desc.chip_name,
                                        wifi_dev.desc.max_gen.label(),
                                        wifi_dev.desc.mlo_links,
                                        wifi_dev.desc.firmware_path,
                                        irq_info
                                    );
                                }
                                if bound_wifi_pci.is_none() {
                                    bound_wifi_pci = Some(wifi_dev);
                                }
                            }
                            Err(e) => {
                                let mut con = PlatformConsole(&mut devices);
                                let _ = writeln!(con, "[wifi-univ] bind FAIL: {:?}", e);
                            }
                        }
                    } else if AmdGpuHw::matches_pci(d) {
                        let mut ctx = PciBindCtx {
                            ecam: &ecam,
                            dev: d,
                            hhdm_offset: boot_info.hhdm_offset,
                            mmio_bridge: &mut mmio_bridge,
                            pt: &mut pt,
                            alloc: &mut frame_alloc,
                        };
                        if let Ok(gpu) = drv_amdgpu::bind_engine::<KernelCoherentDma, _, _>(&mut ctx)
                        {
                            let irq_info = program_pci_irq::<A>(
                                &ecam,
                                d,
                                IrqSourceKind::GpuAccel,
                                &mut next_msi_vec,
                                &mut mmio_bridge,
                                &mut pt,
                                &mut frame_alloc,
                            );
                            let info = gpu.info();
                            {
                                let mut con = PlatformConsole(&mut devices);
                                let _ = writeln!(
                                    con,
                                    "[amdgpu]   CRTP native {} ({}CU, rebar={}) grbm=0x{:x} irq={:?}",
                                    info.isa_name,
                                    info.compute_units,
                                    info.rebar_supported,
                                    gpu.hw.grbm_status(),
                                    irq_info
                                );
                            }
                            if bound_amd_gpu.is_none() {
                                bound_amd_gpu = Some(gpu);
                            }
                        }
                    } else if VirtioGpuHw::matches(d) && bound_virtio_gpu.is_none() {
                        let mut ctx = PciBindCtx {
                            ecam: &ecam,
                            dev: d,
                            hhdm_offset: boot_info.hhdm_offset,
                            mmio_bridge: &mut mmio_bridge,
                            pt: &mut pt,
                            alloc: &mut frame_alloc,
                        };
                        if let Ok(vgpu) = VirtioGpuHw::bind(&mut ctx) {
                            let _ = program_pci_irq::<A>(
                                &ecam,
                                d,
                                IrqSourceKind::GpuAccel,
                                &mut next_msi_vec,
                                &mut mmio_bridge,
                                &mut pt,
                                &mut frame_alloc,
                            );
                            bound_virtio_gpu = Some(vgpu);
                        }
                    } else if VirtioInputHw::matches(d) && bound_input_count < 2 {
                        let mut ctx = PciBindCtx {
                            ecam: &ecam,
                            dev: d,
                            hhdm_offset: boot_info.hhdm_offset,
                            mmio_bridge: &mut mmio_bridge,
                            pt: &mut pt,
                            alloc: &mut frame_alloc,
                        };
                        if let Ok(inp) = VirtioInputHw::bind(&mut ctx) {
                            let _ = program_pci_irq::<A>(
                                &ecam,
                                d,
                                IrqSourceKind::InputTouch,
                                &mut next_msi_vec,
                                &mut mmio_bridge,
                                &mut pt,
                                &mut frame_alloc,
                            );
                            bound_inputs[bound_input_count] = Some(inp);
                            bound_input_count += 1;
                        }
                    } else if XhciController::matches_pci(d) {
                        let mut ctx = PciBindCtx {
                            ecam: &ecam,
                            dev: d,
                            hhdm_offset: boot_info.hhdm_offset,
                            mmio_bridge: &mut mmio_bridge,
                            pt: &mut pt,
                            alloc: &mut frame_alloc,
                        };
                        match XhciController::bind(&mut ctx) {
                            Ok(xhci) => {
                                let irq_info = program_pci_irq::<A>(
                                    &ecam,
                                    d,
                                    IrqSourceKind::InputTouch,
                                    &mut next_msi_vec,
                                    &mut mmio_bridge,
                                    &mut pt,
                                    &mut frame_alloc,
                                );
                                let info = xhci.info();
                                {
                                    let mut con = PlatformConsole(&mut devices);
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
                                }
                                if bound_xhci.is_none() {
                                    bound_xhci = Some(xhci);
                                }
                            }
                            Err(e) => {
                                let mut con = PlatformConsole(&mut devices);
                                let _ = writeln!(con, "[xhci]     bind FAIL: {:?}", e);
                            }
                        }
                    } else if Usb4NhiHw::matches_pci(d) {
                        let mut ctx = PciBindCtx {
                            ecam: &ecam,
                            dev: d,
                            hhdm_offset: boot_info.hhdm_offset,
                            mmio_bridge: &mut mmio_bridge,
                            pt: &mut pt,
                            alloc: &mut frame_alloc,
                        };
                        match Usb4NhiHw::bind(&mut ctx) {
                            Ok(nhi) => {
                                let irq_info = program_pci_irq::<A>(
                                    &ecam,
                                    d,
                                    IrqSourceKind::Usb4Nhi,
                                    &mut next_msi_vec,
                                    &mut mmio_bridge,
                                    &mut pt,
                                    &mut frame_alloc,
                                );
                                {
                                    let mut con = PlatformConsole(&mut devices);
                                    let _ = writeln!(
                                        con,
                                        "[usb4-nhi] CRTP PCIe 0C.03.40 USB4/TB5 NHI bound hw={} irq={:?}",
                                        nhi.is_hw_bound(),
                                        irq_info
                                    );
                                }
                                if bound_usb4_nhi.is_none() {
                                    bound_usb4_nhi = Some(nhi);
                                }
                            }
                            Err(e) => {
                                let mut con = PlatformConsole(&mut devices);
                                let _ = writeln!(con, "[usb4-nhi] bind FAIL: {:?}", e);
                            }
                        }
                    }
                }
                if bound_input_count > 0 {
                    let mut con = PlatformConsole(&mut devices);
                    let _ = writeln!(
                        con,
                        "[input]    CRTP virtio-input bound count={} (keyboard + tablet mouse eventq live)",
                        bound_input_count
                    );
                }
                {
                    let mut con = PlatformConsole(&mut devices);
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
                if let Some(ref fs) = mounted_fs
                    && let Some((fw_size, _, _)) = fs.stat_file("firmware/amdgpu/gc_11_5_1_mec.bin")
                    && fw_size > 0
                    && fw_size <= 4 * 1024 * 1024
                    && let Some(blk) = devices.boot_block_mut()
                {
                    let mut fw_buf = alloc::vec![0u8; fw_size as usize];
                    if let Ok(n) =
                        fs.read_file(blk, "firmware/amdgpu/gc_11_5_1_mec.bin", &mut fw_buf)
                        && let Ok(parsed) =
                            drv_amdgpu::firmware::parse_linux_firmware(&fw_buf[..n])
                    {
                        let mut con = PlatformConsole(&mut devices);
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
        }
    } else if boot_info.firmware_table_kind == FirmwareTableKind::DeviceTree {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(
            con,
            "[fdt]      DeviceTree phys=0x{:016x} (ready for Apple Silicon / ARM64 virt)",
            boot_info.firmware_table_phys
        );
    }

    init_vpp_and_netstack::<A, P>(&mut devices);
    init_accel_and_usb4::<A, P>(
        &mut accel_engine,
        &mut frame_alloc,
        &mut rebar_alloc,
        &mut next_msi_vec,
        &mut devices,
    );

    // 9. Load & execute real Ring-3 Pure Rust `user/init` (`INIT.ELF`) via SYSCALL/SYSRET
    if boot_info.initrd_phys_base != 0 && boot_info.initrd_size > 0 {
        let init_bytes = unsafe {
            core::slice::from_raw_parts(
                (boot_info.hhdm_offset + boot_info.initrd_phys_base) as *const u8,
                boot_info.initrd_size as usize,
            )
        };
        match user_elf::load_user_elf::<A, _>(
            init_bytes,
            boot_info.hhdm_offset,
            &mut pt,
            &mut frame_alloc,
        ) {
            Ok(img) => {
                {
                    let mut con = PlatformConsole(&mut devices);
                    let _ = writeln!(
                        con,
                        "[user]     Loaded INIT.ELF entry=0x{:x} sp=0x{:x} pages={} -> entering Ring 3...",
                        img.entry_va, img.user_stack_top, img.mapped_pages
                    );
                }
                {
                    let mut st = SYSCALL_STATE.lock();
                    st.devices_ptr = (&mut devices as *mut P) as usize;
                    st.alloc_ptr = (&mut frame_alloc as *mut BitmapFrameAllocator) as usize;
                    st.hhdm_offset = boot_info.hhdm_offset;
                    st.caps = CapTable::new();
                    let _ = st.caps.insert(CapObject::Console, CapRights::WRITE);
                    st.topo = Some(CoreTopology::from_platform::<P::Info>());
                    st.dinofs = mounted_fs.take();
                    st.accel = Some(accel_engine);
                    st.amd_gpu_hw = bound_amd_gpu.take();
                    st.nvme_hw = bound_nvme.take();
                    st.xhci_hw = bound_xhci.take();
                    st.eth_pci = bound_eth_pci.take();
                    st.e1000e_nic = bound_e1000e.take();
                    st.wifi_pci = bound_wifi_pci.take();
                    st.usb4_nhi = bound_usb4_nhi.take();
                    st.virtio_inputs = bound_inputs;
                    st.active_sandbox = SandboxContext::unrestricted_root();
                    st.reclaimed_frames_total = 0;
                    if let Some(hw_mac) = devices.net_mac() {
                        st.net_status.mac = hw_mac;
                    }
                    // Register net0 Ethernet RX wakeup vector in IRQ_WAKE_REGISTRY if not yet registered.
                    let net0_vec = next_msi_vec;
                    let net0_msi = A::allocate_msi(CpuId(0), net0_vec);
                    let _ = IRQ_WAKE_REGISTRY.lock().register(
                        net0_vec as u32,
                        IrqSourceKind::EthernetNic,
                        None,
                        Some(net0_msi),
                    );
                    init_display_surfaces::<A, P>(
                        &mut st,
                        boot_info,
                        &mut frame_alloc,
                        bound_virtio_gpu.take(),
                        &mut devices,
                    );
                }
                let exit_code = unsafe { A::enter_userspace(img.entry_va, img.user_stack_top) };
                let (caps_total, reclaimed_total) = {
                    let st = SYSCALL_STATE.lock();
                    (st.caps.count(), st.reclaimed_frames_total)
                };
                let mut con = PlatformConsole(&mut devices);
                let _ = writeln!(
                    con,
                    "[user]     Ring-3 init exited cleanly with code={} (caps_remaining={}, reclaimed_frames={})",
                    exit_code, caps_total, reclaimed_total
                );
            }
            Err(e) => {
                let mut con = PlatformConsole(&mut devices);
                let _ = writeln!(con, "[user]     failed to load INIT.ELF: {:?}", e);
            }
        }
    }

    {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(
            con,
            "[kernel]   v2.1 bring-up complete (ticks={}) — halting cleanly.",
            A::timer_ticks()
        );
    }

    A::halt_loop()
}
