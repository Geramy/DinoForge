use drv_eth_universal::{
    AdminTransport, DMA_BUF_SIZE, DMA_RING_LEN, EthDmaBacking, EthPciDevice, IntelIceAqDesc32B,
    IntelIceRxDesc16B, IntelIceTxDesc16B, Mlx5CmdSlot64B, Mlx5RxSlot32B, Mlx5Wqe64B,
    PCI_VENDOR_AMD_XILINX, PCI_VENDOR_AQUANTIA, PCI_VENDOR_BROADCOM, PCI_VENDOR_CHELSIO,
    PCI_VENDOR_INTEL, PCI_VENDOR_MELLANOX, PCI_VENDOR_QLOGIC, PCI_VENDOR_REALTEK,
    PCI_VENDOR_SOLARFLARE, RealtekDesc16B, lookup_pci, registry, vendor_count,
};
use drv_pci::{PciBdf, PciDevice};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;
use kernel_net::nic::{
    HwFlowAction, HwFlowRule, NetDevice, NicControlKnob, RdmaOp, RdmaTransport, RdmaWorkReq,
};
use kernel_net::offload_compiler::{
    IptablesChain, IptablesMatch, IptablesRule, IptablesTarget, OffloadCompiler,
    sample_hybrid_l4_l7_program, sample_l3_l4_offload_program,
};
use kernel_net::protocol_studio::game_binary_program;
use kernel_net::vpp::VppRouteTable;

fn fake_nic(vendor: u16, device: u16) -> PciDevice {
    PciDevice {
        bdf: PciBdf {
            segment: 0,
            bus: 2,
            device: 0,
            function: 0,
        },
        vendor_id: vendor,
        device_id: device,
        class_code: 0x02,
        subclass: 0x00,
        prog_if: 0,
        header_type: 0,
        bars: [None; 6],
        has_msi: true,
        has_msix: true,
        rebar_caps: [None; 6],
        rebar_count: 0,
    }
}

#[test]
fn registry_covers_all_eight_vendors_1g_to_400g() {
    assert_eq!(vendor_count(), 8);
    assert!(registry().len() >= 22);

    let probes = [
        // NVIDIA / Mellanox ConnectX-4/5/6/7
        (PCI_VENDOR_MELLANOX, 0x1015, 100_000, AdminTransport::Mlx5Cmdq, true, true),
        (PCI_VENDOR_MELLANOX, 0x1017, 100_000, AdminTransport::Mlx5Cmdq, true, true),
        (PCI_VENDOR_MELLANOX, 0x101D, 200_000, AdminTransport::Mlx5Cmdq, true, true),
        (PCI_VENDOR_MELLANOX, 0x1021, 400_000, AdminTransport::Mlx5Cmdq, true, true),
        // Intel 1G / 2.5G / 10G / 40G / 100G E810
        (PCI_VENDOR_INTEL, 0x1533, 1_000, AdminTransport::IntelAdminQ, false, false),
        (PCI_VENDOR_INTEL, 0x125C, 2_500, AdminTransport::IntelAdminQ, false, false),
        (PCI_VENDOR_INTEL, 0x1563, 10_000, AdminTransport::IntelAdminQ, true, false),
        (PCI_VENDOR_INTEL, 0x1583, 40_000, AdminTransport::IntelAdminQ, true, true),
        (PCI_VENDOR_INTEL, 0x1592, 100_000, AdminTransport::IntelAdminQ, true, true),
        // Realtek 1G / 2.5G / 5G
        (PCI_VENDOR_REALTEK, 0x8168, 1_000, AdminTransport::RealtekOcp, false, false),
        (PCI_VENDOR_REALTEK, 0x8125, 2_500, AdminTransport::RealtekOcp, false, false),
        (PCI_VENDOR_REALTEK, 0x8126, 5_000, AdminTransport::RealtekOcp, false, false),
        // Broadcom 1G / 25G / 400G Thor 2
        (PCI_VENDOR_BROADCOM, 0x165F, 1_000, AdminTransport::BroadcomHwrm, false, false),
        (PCI_VENDOR_BROADCOM, 0x16D7, 25_000, AdminTransport::BroadcomHwrm, true, true),
        (PCI_VENDOR_BROADCOM, 0x1760, 400_000, AdminTransport::BroadcomHwrm, true, true),
        // QLogic FastlinQ 25G / 100G
        (PCI_VENDOR_QLOGIC, 0x8070, 25_000, AdminTransport::QlogicSpq, true, true),
        (PCI_VENDOR_QLOGIC, 0x1654, 100_000, AdminTransport::QlogicSpq, true, true),
        // Aquantia 10G
        (PCI_VENDOR_AQUANTIA, 0x94C0, 10_000, AdminTransport::AquantiaMbox, true, false),
        // Chelsio T6 100G / T7 400G
        (PCI_VENDOR_CHELSIO, 0x6401, 100_000, AdminTransport::ChelsioFwCmd, true, true),
        (PCI_VENDOR_CHELSIO, 0x7401, 400_000, AdminTransport::ChelsioFwCmd, true, true),
        // AMD / Solarflare X2522 / EF100
        (PCI_VENDOR_SOLARFLARE, 0x0B03, 25_000, AdminTransport::SolarflareMcdi, true, false),
        (PCI_VENDOR_AMD_XILINX, 0x5084, 100_000, AdminTransport::SolarflareMcdi, true, true),
    ];

    for (vid, did, speed, transport, hw_routing, rdma) in probes {
        let dev = fake_nic(vid, did);
        let desc = lookup_pci(&dev).expect("NIC must match registry");
        assert_eq!(desc.max_speed_mbps, speed);
        assert_eq!(desc.admin_transport, transport);
        assert_eq!(desc.offloads.supports_hw_routing(), hw_routing);
        assert_eq!(desc.offloads.supports_rdma(), rdma);
    }

    // Legacy Intel e1000e (0x10D3) stays owned by drv-intel-e1000e
    assert!(lookup_pci(&fake_nic(PCI_VENDOR_INTEL, 0x10D3)).is_none());
}

#[test]
fn hw_routing_nat_inline_crypto_and_gpudirect_rdma_knobs() {
    // Test NVIDIA ConnectX-7 (400GbE): HW L3 routing, HW NAT, Inline IPsec/TLS, RoCEv2 + GPUDirect P2P
    let cx7_desc = lookup_pci(&fake_nic(PCI_VENDOR_MELLANOX, 0x1021)).unwrap();
    let mut cx7 = EthPciDevice::new_detached(cx7_desc, [0x02, 0x15, 0xB3, 0x10, 0x21, 0x00]);
    let mut wire = [0u8; 96];

    let n_route = cx7
        .apply_knob(
            NicControlKnob::InstallFlowRule(HwFlowRule {
                rule_id: 1,
                src_ip: [10, 0, 0, 0],
                dst_ip: [192, 168, 10, 0],
                dst_prefix_len: 24,
                proto: 6,
                src_port: 0,
                dst_port: 443,
                action: HwFlowAction::RouteNextHop {
                    next_hop_mac: [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x01],
                    vlan_id: 100,
                    dec_ttl: true,
                },
            }),
            &mut wire,
        )
        .unwrap();
    assert_eq!(n_route, 40);

    let n_nat = cx7
        .apply_knob(
            NicControlKnob::InstallFlowRule(HwFlowRule {
                rule_id: 2,
                src_ip: [10, 0, 2, 15],
                dst_ip: [0, 0, 0, 0],
                dst_prefix_len: 0,
                proto: 17,
                src_port: 51820,
                dst_port: 0,
                action: HwFlowAction::NatTranslate {
                    new_ip: [203, 0, 113, 42],
                    new_port: 51820,
                    is_snat: true,
                },
            }),
            &mut wire,
        )
        .unwrap();
    assert_eq!(n_nat, 40);

    cx7.apply_knob(
        NicControlKnob::EnableInlineIpsec {
            spi: 0xDEAD_BEEF,
            key: [0x5A; 32],
        },
        &mut wire,
    )
    .unwrap();
    cx7.apply_knob(
        NicControlKnob::EnableInlineTls { tx: true, rx: true },
        &mut wire,
    )
    .unwrap();
    assert_eq!(cx7.inline_crypto_state(), (true, true));

    // Create RoCEv2 QP with GPUDirect P2P enabled & post an RDMA_WRITE directly from GPU VRAM IOVA!
    cx7.apply_knob(
        NicControlKnob::CreateRdmaQp {
            qp_num: 100,
            transport: RdmaTransport::RoceV2,
            gpu_p2p: true,
        },
        &mut wire,
    )
    .unwrap();
    let n_wr = cx7
        .apply_knob(
            NicControlKnob::PostRdmaWr(RdmaWorkReq {
                qp_num: 100,
                op: RdmaOp::RdmaWrite,
                local_iova: 0x0000_8000_0000_0000, // GPU ReBAR VRAM IOVA
                remote_iova: 0x0000_9000_0000_0000,
                rkey: 0x1234_5678,
                len: 65536,
                gpu_p2p: true,
            }),
            &mut wire,
        )
        .unwrap();
    assert_eq!(n_wr, 38);
    cx7.tx_frame(&[0xAA; 64]).unwrap();
    assert_eq!(cx7.telemetry(), (2, 1, 1, 1));

    // Realtek RTL8125 (2.5G consumer chip): basic TX & RSS work, RDMA / HW routing cleanly return Unsupported!
    let r8125_desc = lookup_pci(&fake_nic(PCI_VENDOR_REALTEK, 0x8125)).unwrap();
    let mut r8125 = EthPciDevice::new_detached(r8125_desc, [0x02, 0x10, 0xEC, 0x81, 0x25, 0x00]);
    assert!(r8125.tx_frame(&[0xBB; 64]).is_ok());
    assert!(
        r8125
            .apply_knob(
                NicControlKnob::ConfigureRss {
                    queues: 4,
                    toeplitz_key: [0x11; 40],
                },
                &mut wire,
            )
            .is_ok()
    );
    assert_eq!(
        r8125.apply_knob(
            NicControlKnob::CreateRdmaQp {
                qp_num: 1,
                transport: RdmaTransport::RoceV2,
                gpu_p2p: false,
            },
            &mut wire,
        ),
        Err(HalError::Unsupported)
    );

    // QLogic FastlinQ 45000 (100G): supports BOTH RoCEv2 AND iWARP!
    let ql_desc = lookup_pci(&fake_nic(PCI_VENDOR_QLOGIC, 0x1654)).unwrap();
    let mut ql = EthPciDevice::new_detached(ql_desc, [0x02, 0x10, 0x77, 0x16, 0x54, 0x00]);
    assert!(
        ql.apply_knob(
            NicControlKnob::CreateRdmaQp {
                qp_num: 7,
                transport: RdmaTransport::IWarp,
                gpu_p2p: true,
            },
            &mut wire,
        )
        .is_ok()
    );
}

#[test]
fn nexus_and_epyc2_fiber_nics_and_protocol_studio_hw_offload_compile() {
    // Exact PCI IDs discovered on nexus@10.10.12.38 & epyc2@10.10.12.39:
    let e810 = lookup_pci(&fake_nic(PCI_VENDOR_INTEL, 0x1592)).expect("E810-C-Q2 100G QSFP");
    let cx5 = lookup_pci(&fake_nic(PCI_VENDOR_MELLANOX, 0x1017)).expect("ConnectX-5 100G QSFP");
    let x710 = lookup_pci(&fake_nic(PCI_VENDOR_INTEL, 0x15FF)).expect("X710 10GBASE-T");
    let iavf =
        lookup_pci(&fake_nic(PCI_VENDOR_INTEL, 0x154C)).expect("Intel 700-Series SR-IOV VF");
    let i350 = lookup_pci(&fake_nic(PCI_VENDOR_INTEL, 0x1521)).expect("Intel I350 1GbE");

    assert_eq!(e810.max_speed_mbps, 100_000);
    assert_eq!(cx5.max_speed_mbps, 100_000);
    assert_eq!(x710.max_speed_mbps, 40_000);
    assert_eq!(iavf.admin_transport, AdminTransport::IntelAdminQ);
    assert_eq!(i350.max_speed_mbps, 1_000);

    let mut routes = VppRouteTable::new();
    routes.add_route(0x0A0A_0C00, 24, 1); // 10.10.12.0/24

    let rules = [
        IptablesRule {
            id: 10,
            chain: IptablesChain::Input,
            matcher: IptablesMatch {
                proto: 6,
                dst_port: 22,
                ..IptablesMatch::any()
            },
            target: IptablesTarget::Drop,
        },
        IptablesRule {
            id: 11,
            chain: IptablesChain::Postrouting,
            matcher: IptablesMatch {
                src_ip: [10, 10, 12, 0],
                src_prefix_len: 24,
                ..IptablesMatch::any()
            },
            target: IptablesTarget::Snat {
                ip: [198, 51, 100, 38],
                port: 0,
            },
        },
    ];

    // Compile identical VPP L3 + iptables + Protocol Studio policy onto BOTH 100G fiber cards!
    for desc in [e810, cx5] {
        let mut nic = EthPciDevice::new_detached(desc, [0x02, 0xDF, 0x10, 0x10, 0x12, 0x38]);
        let mut cc = OffloadCompiler::for_nic(&nic);
        cc.compile_vpp_routes(&routes, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], 12);
        cc.compile_iptables_rules(&rules);
        cc.compile_protocol_studio_program(
            &sample_l3_l4_offload_program(),
            HwFlowAction::ForwardPort(2),
            0,
        );
        cc.compile_protocol_studio_program(
            &sample_hybrid_l4_l7_program(),
            HwFlowAction::SteerQueue(3),
            3,
        );
        cc.compile_protocol_studio_program(&game_binary_program(), HwFlowAction::SteerQueue(4), 4);
        let plan = cc.finish();
        let (committed, wire_bytes) = plan.commit_to_nic(&mut nic).unwrap();
        assert_eq!(committed, 5); // 1 L3 route + 1 ACL + 1 SNAT + 2 Protocol Studio HW rules
        assert_eq!(plan.report.sw_vpp_fallbacks, 1); // Pure L7 game_binary_program
        assert_eq!(wire_bytes, 200);
        assert_eq!(nic.telemetry().0, 5);
    }
}

#[repr(align(4096))]
struct TestPage([u8; 4096]);

struct HostDmaArena {
    tx_ring: TestPage,
    rx_ring: TestPage,
    adminq: TestPage,
    admin_mbox: TestPage,
    tx_bufs: [[u8; DMA_BUF_SIZE]; DMA_RING_LEN],
    rx_bufs: [[u8; DMA_BUF_SIZE]; DMA_RING_LEN],
}

impl HostDmaArena {
    const fn new() -> Self {
        Self {
            tx_ring: TestPage([0; 4096]),
            rx_ring: TestPage([0; 4096]),
            adminq: TestPage([0; 4096]),
            admin_mbox: TestPage([0; 4096]),
            tx_bufs: [[0; DMA_BUF_SIZE]; DMA_RING_LEN],
            rx_bufs: [[0; DMA_BUF_SIZE]; DMA_RING_LEN],
        }
    }

    fn backing(&mut self, mmio: Option<MmioRegion>) -> EthDmaBacking {
        let mut tx_bufs_phys = [0u64; DMA_RING_LEN];
        let mut rx_bufs_phys = [0u64; DMA_RING_LEN];
        for i in 0..DMA_RING_LEN {
            tx_bufs_phys[i] = self.tx_bufs[i].as_mut_ptr() as u64;
            rx_bufs_phys[i] = self.rx_bufs[i].as_mut_ptr() as u64;
        }
        EthDmaBacking {
            mmio_regs: mmio,
            hhdm_offset: 0,
            tx_ring_phys: self.tx_ring.0.as_mut_ptr() as u64,
            rx_ring_phys: self.rx_ring.0.as_mut_ptr() as u64,
            adminq_phys: self.adminq.0.as_mut_ptr() as u64,
            admin_mbox_phys: self.admin_mbox.0.as_mut_ptr() as u64,
            tx_bufs_phys,
            rx_bufs_phys,
        }
    }
}

#[test]
fn real_dma_tx_rx_and_adminq_for_e810_cx5_r8125_and_x710() {
    // 1. Intel E810 (0x1592) — 16B IntelIceTxDesc16B, 16B IntelIceRxDesc16B (DD), 32B IntelIceAqDesc32B
    {
        let desc = lookup_pci(&fake_nic(PCI_VENDOR_INTEL, 0x1592)).unwrap();
        let mut arena = HostDmaArena::new();
        let backing = arena.backing(None);
        let mut nic = unsafe {
            EthPciDevice::new_with_dma_backing(desc, [0x02, 0x80, 0x86, 0x15, 0x92, 0x01], backing)
        };

        let frame = [0xE8u8; 96];
        nic.tx_frame(&frame).unwrap();
        assert_eq!(&arena.tx_bufs[0][..96], &frame);
        let txd = unsafe { *(arena.tx_ring.0.as_ptr() as *const IntelIceTxDesc16B) };
        assert_eq!(txd.buf_addr, arena.tx_bufs[0].as_ptr() as u64);
        assert_eq!((txd.cmd_type_offset_bsz >> 34) & 0x3FFF, 96);
        assert_eq!(txd.cmd_type_offset_bsz & 0x70, 0x70); // EOP | ICRC | RS

        // Simulate E810 hardware RX writeback (DD=1 | EOP=1 | len=88 at bits [51:38])
        arena.rx_bufs[0][..88].copy_from_slice(&[0x5E; 88]);
        unsafe {
            let rxd = arena.rx_ring.0.as_mut_ptr() as *mut IntelIceRxDesc16B;
            (*rxd).status_error_len = 0x03 | (88u64 << 38);
        }
        let mut rx_out = [0u8; 128];
        assert_eq!(nic.rx_poll(&mut rx_out).unwrap(), Some(88));
        assert_eq!(&rx_out[..88], &[0x5E; 88]);
        // Descriptor 0 MUST have been replenished with DD=0 and valid pkt_addr!
        let rxd_after = unsafe { *(arena.rx_ring.0.as_ptr() as *const IntelIceRxDesc16B) };
        assert_eq!(rxd_after.status_error_len, 0);
        assert_eq!(rxd_after.pkt_addr, arena.rx_bufs[0].as_ptr() as u64);
        assert_eq!(nic.rx_poll(&mut rx_out).unwrap(), None);

        // AdminQ DMA ring commit (32B IntelIceAqDesc32B + mailbox bytes)
        let mut wire = [0u8; 96];
        nic.apply_knob(NicControlKnob::SetMtu(9000), &mut wire)
            .unwrap();
        let aqd = unsafe { *(arena.adminq.0.as_ptr() as *const IntelIceAqDesc32B) };
        assert_eq!(aqd.flags, 0x1400);
        assert_eq!(aqd.opcode, 0x01);
        assert_eq!(aqd.datalen, 2);
        assert_eq!(
            u16::from_le_bytes([arena.admin_mbox.0[0], arena.admin_mbox.0[1]]),
            9000
        );
    }

    // 2. Mellanox ConnectX-5 (0x1017) — 64B Big-Endian Mlx5Wqe64B, Mlx5RxSlot32B, 64B Mlx5CmdSlot64B
    {
        let desc = lookup_pci(&fake_nic(PCI_VENDOR_MELLANOX, 0x1017)).unwrap();
        let mut arena = HostDmaArena::new();
        let mut mmio_buf = [0u32; 0x1000 / 4];
        let mmio = MmioRegion::new(mmio_buf.as_mut_ptr() as u64);
        let backing = arena.backing(Some(mmio));
        let mut nic = unsafe {
            EthPciDevice::new_with_dma_backing(desc, [0x02, 0x15, 0xB3, 0x10, 0x17, 0x01], backing)
        };
        // bind/init MUST have programmed CMDQ_ADDR_H/L and committed ENABLE_HCA in CMDQ slot 0!
        assert_eq!(nic.admin_tail(), 1);
        let init_cmd = unsafe { *(arena.adminq.0.as_ptr() as *const Mlx5CmdSlot64B) };
        assert_eq!(init_cmd.cmd_type, 0x07);
        assert_eq!(init_cmd.status_own, 0x01);

        let frame = [0xC5u8; 128];
        nic.tx_frame(&frame).unwrap();
        assert_eq!(&arena.tx_bufs[0][..128], &frame);
        let wqe = unsafe { *(arena.tx_ring.0.as_ptr() as *const Mlx5Wqe64B) };
        assert_eq!(u32::from_be(wqe.opmod_idx_opcode) & 0xFF, 0x0A); // MLX5_OPCODE_SEND
        assert_eq!(u32::from_be(wqe.byte_count), 128);
        assert_eq!(
            ((u32::from_be(wqe.addr_hi) as u64) << 32) | (u32::from_be(wqe.addr_lo) as u64),
            arena.tx_bufs[0].as_ptr() as u64
        );

        // Simulate ConnectX-5 RX CQE completion (valid opcode 0x00, byte_cnt BE = 72)
        arena.rx_bufs[0][..72].copy_from_slice(&[0x77; 72]);
        unsafe {
            let rxs = arena.rx_ring.0.as_mut_ptr() as *mut Mlx5RxSlot32B;
            (*rxs).cqe_byte_cnt = 72u32.to_be();
            (*rxs).cqe_op_own = 0x00; // MLX5_CQE_RESP_SEND
        }
        let mut rx_out = [0u8; 128];
        assert_eq!(nic.rx_poll(&mut rx_out).unwrap(), Some(72));
        assert_eq!(&rx_out[..72], &[0x77; 72]);
        let rxs_after = unsafe { *(arena.rx_ring.0.as_ptr() as *const Mlx5RxSlot32B) };
        assert_eq!(rxs_after.cqe_op_own, 0xF0); // replenished back to MLX5_CQE_INVALID

        // Commit InstallFlowRule -> 64B big-endian CMDQ slot 1 + doorbell!
        let mut wire = [0u8; 96];
        nic.apply_knob(
            NicControlKnob::InstallFlowRule(HwFlowRule {
                rule_id: 42,
                src_ip: [10, 0, 0, 1],
                dst_ip: [10, 0, 0, 2],
                dst_prefix_len: 32,
                proto: 6,
                src_port: 0,
                dst_port: 443,
                action: HwFlowAction::Drop,
            }),
            &mut wire,
        )
        .unwrap();
        let cmd1 = unsafe { *((arena.adminq.0.as_ptr() as *const Mlx5CmdSlot64B).add(1)) };
        assert_eq!(cmd1.cmd_type, 0x07);
        assert_eq!(u32::from_be(cmd1.inlen), 16 + 32);
        assert_eq!(
            u16::from_be_bytes([cmd1.in_inline[0], cmd1.in_inline[1]]),
            0x10
        );
        assert_eq!(cmd1.status_own, 0x01);
        // CMD_DBELL (0x0018) was rung with bit (1 << 1) big-endian
        assert_eq!(u32::from_be(mmio.read32(0x0018)), 1 << 1);
    }

    // 3. Realtek RTL8125 (0x8125) — 16B OWN|FS|LS TX desc, !OWN RX desc, strict 8-bit 0x37/0x38 MMIO!
    {
        let desc = lookup_pci(&fake_nic(PCI_VENDOR_REALTEK, 0x8125)).unwrap();
        let mut arena = HostDmaArena::new();
        let mut mmio_bytes = [0u8; 0x100];
        // Pre-fill adjacent bytes 0x38..0x3B with sentinel 0xA5 so any buggy write32 to 0x37 would clobber them!
        mmio_bytes[0x39] = 0xA5;
        mmio_bytes[0x3A] = 0xA5;
        mmio_bytes[0x3B] = 0xA5;
        let mmio = MmioRegion::new(mmio_bytes.as_mut_ptr() as u64);
        let backing = arena.backing(Some(mmio));
        let mut nic = unsafe {
            EthPciDevice::new_with_dma_backing(desc, [0x02, 0x10, 0xEC, 0x81, 0x25, 0x01], backing)
        };
        // Verify 8-bit ChipCmd (0x37) = RE|TE (0x0C) and neighbor bytes 0x39..0x3B UNTOUCHED!
        assert_eq!(mmio.read8(0x37), 0x0C);
        assert_eq!(mmio.read8(0x39), 0xA5);
        assert_eq!(mmio.read8(0x3A), 0xA5);

        // TX frame -> RealtekDesc16B with OWN|FS|LS + 8-bit TxPoll (0x38) = 0x40
        nic.tx_frame(&[0x25u8; 64]).unwrap();
        let rtx = unsafe { *(arena.tx_ring.0.as_ptr() as *const RealtekDesc16B) };
        assert_eq!(rtx.opts1, (1u32 << 31) | (1 << 29) | (1 << 28) | 64);
        assert_eq!(rtx.addr, arena.tx_bufs[0].as_ptr() as u64);
        assert_eq!(mmio.read8(0x38), 0x40); // NPQ 8-bit doorbell
        assert_eq!(mmio.read8(0x39), 0xA5); // Neighbor STILL untouched!

        // RX completion: hardware clears OWN (bit 31) and writes length=60
        arena.rx_bufs[0][..60].copy_from_slice(&[0x81; 60]);
        unsafe {
            let rrx = arena.rx_ring.0.as_mut_ptr() as *mut RealtekDesc16B;
            (*rrx).opts1 = 60; // OWN = 0
        }
        let mut rx_out = [0u8; 128];
        assert_eq!(nic.rx_poll(&mut rx_out).unwrap(), Some(60));
        assert_eq!(&rx_out[..60], &[0x81; 60]);
        // Replenished RX descriptor MUST have OWN (bit 31) re-set!
        let rrx_after = unsafe { *(arena.rx_ring.0.as_ptr() as *const RealtekDesc16B) };
        assert_ne!(rrx_after.opts1 & (1u32 << 31), 0);
    }

    // 4. Intel X710 (0x15FF) — full TX/RX ring wraparound (20 packets > 16-slot ring) + AQ commit
    {
        let desc = lookup_pci(&fake_nic(PCI_VENDOR_INTEL, 0x15FF)).unwrap();
        let mut arena = HostDmaArena::new();
        let backing = arena.backing(None);
        let mut nic = unsafe {
            EthPciDevice::new_with_dma_backing(desc, [0x02, 0x80, 0x86, 0x15, 0xFF, 0x01], backing)
        };
        for seq in 0..20u8 {
            let mut pkt = [0u8; 64];
            pkt[0] = 0x71;
            pkt[1] = seq;
            nic.tx_frame(&pkt).unwrap();
            let slot = (seq as usize) % DMA_RING_LEN;
            assert_eq!(arena.tx_bufs[slot][1], seq);

            // Simulate RX completion on the same slot
            arena.rx_bufs[slot][..64].copy_from_slice(&pkt);
            unsafe {
                let rxd = (arena.rx_ring.0.as_mut_ptr() as *mut IntelIceRxDesc16B).add(slot);
                (*rxd).status_error_len = 0x03 | (64u64 << 38);
            }
            let mut out = [0u8; 64];
            assert_eq!(nic.rx_poll(&mut out).unwrap(), Some(64));
            assert_eq!(out[1], seq);
        }
        assert_eq!(nic.telemetry().3, 20);
        assert_eq!(nic.rx_packets(), 20);
    }
}
