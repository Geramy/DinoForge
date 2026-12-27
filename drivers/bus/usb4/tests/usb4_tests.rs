use drv_pci::rebar::SparseRebarAllocator;
use drv_pci::{PciBar, PciBdf, PciDevice};
use drv_usb4::{
    AMD_STRIX_HALO_USB4_NHI, APPLE_DART_MAX_STREAMS, APPLE_DART_PAGE_SIZE, APPLE_M5_MAX_TB5_NHI,
    AppleTb5DartBinding, NHI_REG_RX_RING_BASE, NHI_REG_TX_OPTIONS_BASE, NHI_REG_TX_RING_BASE,
    NHI_RING_OPT_RAW, NHI_RING_OPT_VALID, NHI_RING_SIZE, NhiRingDesc, USB4_PDF_READ_REQ,
    USB4_PDF_WRITE_REQ, Usb4ConfigPacket, Usb4ConfigSpace, Usb4LaneMode, Usb4NhiHw,
    decode_config_packet, encode_config_packet, new_amd_strix_halo_manager,
    new_apple_m5_tb5_manager, new_tb5_manager,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::PciDriverHw;
use kernel_driver_kit::usb4_crtp::{Usb4LinkSpeed, Usb4RouterHw};
use kernel_hal::HalError;

#[test]
fn usb4_config_packet_encode_decode_and_crc32c_tamper_detection() {
    let write_pkt = Usb4ConfigPacket::write_req(
        0x0000_0000_0000_0301,
        Usb4ConfigSpace::Path,
        4,
        16,
        &[0x8010_1008, 0x3030_0000],
        2,
    );
    let mut wire = [0u8; 64];
    let len = encode_config_packet(&write_pkt, &mut wire).expect("encode");
    assert_eq!(len, (3 + 2 + 1) * 4);

    let decoded = decode_config_packet(USB4_PDF_WRITE_REQ, &wire[..len]).expect("decode");
    assert_eq!(decoded, write_pkt);

    // Flip 1 bit -> CRC-32C MUST reject!
    wire[14] ^= 0x01;
    assert_eq!(
        decode_config_packet(USB4_PDF_WRITE_REQ, &wire[..len]),
        Err(HalError::Unsupported)
    );

    // Read request round-trip
    let read_pkt = Usb4ConfigPacket::read_req(0, Usb4ConfigSpace::Router, 0, 0, 4, 1);
    let rlen = encode_config_packet(&read_pkt, &mut wire).expect("encode read");
    assert_eq!(rlen, 16);
    assert_eq!(
        decode_config_packet(USB4_PDF_READ_REQ, &wire[..rlen]).expect("decode read"),
        read_pkt
    );
}

#[test]
fn pci_nhi_matching_and_detached_tb5_tunnel_path_hop_programming() {
    let nhi_dev = PciDevice {
        bdf: PciBdf {
            segment: 0,
            bus: 4,
            device: 0,
            function: 0,
        },
        vendor_id: 0x1022,
        device_id: 0x162E,
        class_code: 0x0C,
        subclass: 0x03,
        prog_if: 0x40,
        header_type: 0,
        bars: [
            Some(PciBar {
                index: 0,
                base: 0xFE20_0000,
                size: 0x40000,
                is_mmio: true,
                is_64bit: true,
                prefetchable: false,
            }),
            None,
            None,
            None,
            None,
            None,
        ],
        has_msi: false,
        has_msix: true,
        rebar_caps: [None; 6],
        rebar_count: 0,
    };
    assert!(Usb4NhiHw::matches_pci(&nhi_dev));
    assert!(<Usb4NhiHw as PciDriverHw>::matches(&nhi_dev));

    // Detached TB5 manager + SparseRebarAllocator integration
    let mut mgr = new_tb5_manager();
    assert!(!mgr.hw.is_hw_bound());
    let mut rebar = SparseRebarAllocator::new(0x40_0000_0000, 0x1000_0000_0000);
    let egpu_bdf = PciBdf {
        segment: 0,
        bus: 10,
        device: 0,
        function: 0,
    };
    let path = mgr
        .attach_pcie_tunnel(1, egpu_bdf, Some(16 * 1024 * 1024 * 1024), &mut rebar)
        .expect("attach_pcie_tunnel");
    assert_eq!(path.hop_id, 8);
    assert_eq!(path.speed, Usb4LinkSpeed::Tb5Asym120Gbps);
    assert_eq!(mgr.active_tunnels(), 1);
    assert_eq!(mgr.hw.tx_packets_sent(), 2); // Down + Up hop entries programmed
    let hop = mgr.hw.last_programmed_hop().unwrap();
    assert!(hop.enabled);
    assert_eq!(hop.in_hop_id, 8);
    assert_ne!(hop.dwords[0] & (1 << 31), 0);
}

#[test]
fn amd_strix_halo_usb4_40g_dual_port_descriptor_and_boost_rejection() {
    let desc = AMD_STRIX_HALO_USB4_NHI;
    assert_eq!(desc.vendor, "AMD");
    assert_eq!(desc.port_count, 2);
    assert_eq!(desc.max_speed, Usb4LinkSpeed::Gen3_40Gbps);
    assert_eq!(desc.symmetric_gbps, 40);
    assert_eq!(desc.asym_tx_gbps, 40);
    assert_eq!(desc.asym_rx_gbps, 40);
    assert!(!desc.supports_asymmetric_boost);
    assert!(!desc.requires_apple_dart);
    assert_eq!(desc.default_dart_stream_id, None);
    assert!(!desc.matches_adt_compatible("apple,acio-tb5"));

    let strix_dev = PciDevice {
        bdf: PciBdf {
            segment: 0,
            bus: 0x65,
            device: 0,
            function: 5,
        },
        vendor_id: 0x1022,
        device_id: 0x162F,
        class_code: 0x0C,
        subclass: 0x03,
        prog_if: 0x40,
        header_type: 0,
        bars: [None; 6],
        has_msi: false,
        has_msix: true,
        rebar_caps: [None; 6],
        rebar_count: 0,
    };
    assert!(desc.matches_pci(&strix_dev));

    let mut mgr = new_amd_strix_halo_manager();
    assert_eq!(mgr.hw.descriptor(), Some(AMD_STRIX_HALO_USB4_NHI));
    assert_eq!(mgr.hw.hw_max_speed(), Usb4LinkSpeed::Gen3_40Gbps);
    assert_eq!(mgr.hw.lane_mode(), Usb4LaneMode::Gen3Symmetric40Gbps);
    assert!(!mgr.hw.supports_asymmetric_boost());
    assert_eq!(
        mgr.hw
            .set_asymmetric_boost(Usb4LaneMode::Tb5Asymmetric120Tx40Rx),
        Err(HalError::Unsupported)
    );
    assert_eq!(
        mgr.hw
            .set_asymmetric_boost(Usb4LaneMode::Gen4Symmetric80Gbps),
        Err(HalError::Unsupported)
    );

    // Symmetric 40 Gb/s PCIe tunnel succeeds cleanly on AMD Strix Halo USB4
    let mut rebar = SparseRebarAllocator::new(0x80_0000_0000, 0x1000_0000_0000);
    let bdf = PciBdf {
        segment: 0,
        bus: 12,
        device: 0,
        function: 0,
    };
    let path = mgr
        .attach_pcie_tunnel(1, bdf, Some(4 * 1024 * 1024 * 1024), &mut rebar)
        .expect("AMD Strix Halo USB4 tunnel attach");
    assert_eq!(path.speed, Usb4LinkSpeed::Gen3_40Gbps);
    assert_eq!(mgr.active_tunnels(), 1);
}

#[test]
fn apple_m5_max_tb5_descriptor_dart_adt_binding_and_120gbps_asymmetric_boost() {
    let desc = APPLE_M5_MAX_TB5_NHI;
    assert_eq!(desc.vendor, "Apple");
    assert_eq!(desc.port_count, 3);
    assert_eq!(desc.max_speed, Usb4LinkSpeed::Tb5Asym120Gbps);
    assert_eq!(desc.symmetric_gbps, 80);
    assert_eq!(desc.asym_tx_gbps, 120);
    assert_eq!(desc.asym_rx_gbps, 40);
    assert!(desc.supports_asymmetric_boost);
    assert_eq!(desc.pcie_tunnel_max_gbps, 64);
    assert!(desc.requires_apple_dart);
    assert_eq!(desc.default_dart_stream_id, Some(0));
    assert!(desc.matches_adt_compatible("apple,acio-tb5"));

    // Validate AppleTb5DartBinding alignment and stream ID checks
    let bad_stream = AppleTb5DartBinding::new(
        0,
        "/arm-io/acio0",
        0x0000_0005_0000_0000,
        0x40000,
        0x0000_0005_0100_0000,
        APPLE_DART_MAX_STREAMS,
        0x0000_0001_0000_0000,
    );
    assert_eq!(bad_stream.validate(), Err(HalError::Unsupported));

    let bad_align = AppleTb5DartBinding::new(
        0,
        "/arm-io/acio0",
        0x0000_0005_0000_1000, // 4 KiB aligned, not 16 KiB Apple DART granule
        0x40000,
        0x0000_0005_0100_0000,
        2,
        0x0000_0001_0000_0000,
    );
    assert_eq!(bad_align.validate(), Err(HalError::InvalidAlignment));

    // Valid ADT MMIO + Apple DART binding over RAM-backed mock NHI MMIO window
    let binding = AppleTb5DartBinding::new(
        1,
        "/arm-io/acio1",
        0x0000_0005_0200_0000,
        0x40000,
        0x0000_0005_0300_0000,
        2,
        0x0000_0001_0000_0000,
    );
    assert_eq!(binding.validate(), Ok(()));
    let tx_desc_iova = binding.ring_dma_iova(0);
    let rx_desc_iova = binding.ring_dma_iova(1);
    let tx_buf_iova = binding.ring_dma_iova(2);
    let rx_buf_iova = binding.ring_dma_iova(3);
    assert_eq!(rx_desc_iova - tx_desc_iova, APPLE_DART_PAGE_SIZE as u64);

    let mut mmio_backing = vec![0u32; 0x30000 / 4].into_boxed_slice();
    let mmio_va = mmio_backing.as_mut_ptr() as u64;
    let mut rx_ring_backing = [NhiRingDesc::default(); NHI_RING_SIZE];
    let tb5_hw = binding
        .bind_nhi_mmio(
            mmio_va,
            tx_desc_iova,
            rx_desc_iova,
            tx_buf_iova,
            rx_buf_iova,
            rx_ring_backing.as_mut_ptr() as u64,
            0,
        )
        .expect("Apple M5 Max TB5 DART MMIO bind must succeed");
    assert!(tb5_hw.is_hw_bound());
    assert_eq!(tb5_hw.descriptor(), Some(APPLE_M5_MAX_TB5_NHI));
    assert_eq!(tb5_hw.dart_binding(), Some(binding));
    assert_eq!(tb5_hw.hw_max_speed(), Usb4LinkSpeed::Tb5Asym120Gbps);
    assert_eq!(tb5_hw.lane_mode().tx_gbps(), 120);
    assert_eq!(tb5_hw.lane_mode().rx_gbps(), 40);

    // Verify NHI MMIO TX/RX Ring 0 registers were programmed with DART-translated IOVAs
    let regs = MmioRegion::new(mmio_va);
    assert_eq!(regs.read32(NHI_REG_TX_RING_BASE), tx_desc_iova as u32);
    assert_eq!(
        regs.read32(NHI_REG_TX_RING_BASE + 4),
        (tx_desc_iova >> 32) as u32
    );
    assert_eq!(regs.read32(NHI_REG_RX_RING_BASE), rx_desc_iova as u32);
    assert_eq!(
        regs.read32(NHI_REG_TX_OPTIONS_BASE),
        NHI_RING_OPT_VALID | NHI_RING_OPT_RAW
    );
    assert_eq!(rx_ring_backing[0].phys_lo, rx_buf_iova as u32);

    // Detached Apple M5 Max TB5 manager: toggle between 80 Gb/s symmetric & 120 Gb/s boost
    let mut mgr = new_apple_m5_tb5_manager();
    assert_eq!(mgr.hw.descriptor(), Some(APPLE_M5_MAX_TB5_NHI));
    let mode_sym = mgr
        .hw
        .set_asymmetric_boost(Usb4LaneMode::Gen4Symmetric80Gbps)
        .expect("switch to 80 Gb/s symmetric");
    assert_eq!(mode_sym.tx_gbps(), 80);
    assert_eq!(mode_sym.rx_gbps(), 80);
    assert_eq!(mgr.hw.hw_max_speed(), Usb4LinkSpeed::Gen4_80Gbps);

    let mode_boost = mgr
        .hw
        .set_asymmetric_boost(Usb4LaneMode::Tb5Asymmetric120Tx40Rx)
        .expect("enable 120 Gb/s asymmetric boost");
    assert!(mode_boost.is_asymmetric());
    assert_eq!(mode_boost.tx_gbps(), 120);
    assert_eq!(mode_boost.rx_gbps(), 40);
    assert_eq!(mgr.hw.hw_max_speed(), Usb4LinkSpeed::Tb5Asym120Gbps);
    assert_eq!(mgr.hw.tx_packets_sent(), 2);

    let detached = binding.bind_detached().expect("detached DART binding");
    assert!(!detached.is_hw_bound());
    assert_eq!(detached.dart_binding().unwrap().dart_stream_id, 2);
}
