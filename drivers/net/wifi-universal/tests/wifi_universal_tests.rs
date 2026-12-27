use drv_pci::{PciBdf, PciDevice};
use drv_wifi_universal::{
    COMPANION_BT41, COMPANION_BT60, COMPANION_THREAD, CmdTransport, DESC_FLAG_DONE,
    DESC_FLAG_LAST, DESC_FLAG_VALID, ELF_MAGIC, IWL_UCODE_TLV_MAGIC, PCI_DEVICE_BRCM_BCM4356,
    PCI_DEVICE_QCOM_WCN7851, PCI_VENDOR_APPLE, PCI_VENDOR_BROADCOM, PCI_VENDOR_INTEL,
    PCI_VENDOR_MARVELL, PCI_VENDOR_MARVELL_NXP, PCI_VENDOR_MEDIATEK, PCI_VENDOR_NXP,
    PCI_VENDOR_QCA_LEGACY, PCI_VENDOR_QUALCOMM, PCI_VENDOR_REALTEK, QCOM_WCN6450_MMIO_BASE,
    TEGRA_SWITCH_WIFI_SDMMC2_BASE, WIFI_DMA_BUF_SIZE, WIFI_DMA_RING_LEN, WIFI_FW_STAGING_PAGES,
    WifiDmaBacking, WifiDmaDesc16B, WifiPciDevice, apple_n1_descriptor,
    brcm_bcm4356_switch_descriptor, lookup_pci, qcom_wcn6450_descriptor, qcom_wcn7851_descriptor,
    registry, vendor_count,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::FrameAllocator;
use kernel_net::wifi::{
    BAND_2_4GHZ, BAND_5GHZ, BAND_6GHZ, BssInfo, ChannelWidth, MlmeState, SecurityMode, WifiBand,
    WifiControlKnob, WifiEngine, WifiGen, WifiHw,
};

fn fake_pci_dev(vendor: u16, device: u16, class: u8, subclass: u8) -> PciDevice {
    PciDevice {
        bdf: PciBdf {
            segment: 0,
            bus: 1,
            device: 0,
            function: 0,
        },
        vendor_id: vendor,
        device_id: device,
        class_code: class,
        subclass,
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
fn registry_covers_all_seven_vendors_wifi5_through_wifi8() {
    assert_eq!(vendor_count(), 7);
    assert!(registry().len() >= 23);

    let probes = [
        // Intel: Wi-Fi 5, 6, 6E, 7, 8
        (PCI_VENDOR_INTEL, 0x2526, WifiGen::Wifi5Ac, CmdTransport::IntelHcmd),
        (PCI_VENDOR_INTEL, 0x2723, WifiGen::Wifi6Ax, CmdTransport::IntelHcmd),
        (PCI_VENDOR_INTEL, 0x2725, WifiGen::Wifi6eAx, CmdTransport::IntelHcmd),
        (PCI_VENDOR_INTEL, 0x272B, WifiGen::Wifi7Be, CmdTransport::IntelHcmd),
        (PCI_VENDOR_INTEL, 0x272D, WifiGen::Wifi8Bn, CmdTransport::IntelHcmd),
        // Qualcomm Atheros: Wi-Fi 5, 6E, 7, 8
        (PCI_VENDOR_QCA_LEGACY, 0x003E, WifiGen::Wifi5Ac, CmdTransport::QcomWmiHtc),
        (PCI_VENDOR_QUALCOMM, 0x1103, WifiGen::Wifi6eAx, CmdTransport::QcomWmiHtc),
        (PCI_VENDOR_QUALCOMM, 0x1107, WifiGen::Wifi7Be, CmdTransport::QcomWmiHtc),
        (PCI_VENDOR_QUALCOMM, 0x110B, WifiGen::Wifi8Bn, CmdTransport::QcomWmiHtc),
        // MediaTek: Wi-Fi 6E, 7 (Strix Halo mt7925), 8 (Filogic 8000)
        (PCI_VENDOR_MEDIATEK, 0x7922, WifiGen::Wifi6eAx, CmdTransport::MediatekWfsysMcu),
        (PCI_VENDOR_MEDIATEK, 0x7925, WifiGen::Wifi7Be, CmdTransport::MediatekWfsysMcu),
        (PCI_VENDOR_MEDIATEK, 0x7996, WifiGen::Wifi8Bn, CmdTransport::MediatekWfsysMcu),
        // Realtek: Wi-Fi 5, 6E, 7
        (PCI_VENDOR_REALTEK, 0xC822, WifiGen::Wifi5Ac, CmdTransport::RealtekH2c),
        (PCI_VENDOR_REALTEK, 0xC852, WifiGen::Wifi6eAx, CmdTransport::RealtekH2c),
        (PCI_VENDOR_REALTEK, 0x8922, WifiGen::Wifi7Be, CmdTransport::RealtekH2c),
        // Broadcom: Wi-Fi 5, 6E (Apple Silicon), 7 (M5 Max)
        (PCI_VENDOR_BROADCOM, 0x43A0, WifiGen::Wifi5Ac, CmdTransport::BroadcomDcmd),
        (PCI_VENDOR_BROADCOM, 0x4433, WifiGen::Wifi6eAx, CmdTransport::BroadcomDcmd),
        (PCI_VENDOR_BROADCOM, 0x4435, WifiGen::Wifi7Be, CmdTransport::BroadcomDcmd),
        // Marvell / NXP: Wi-Fi 5, 6E, 7
        (PCI_VENDOR_MARVELL, 0x2B42, WifiGen::Wifi5Ac, CmdTransport::MarvellHostCmd),
        (PCI_VENDOR_MARVELL_NXP, 0x2B43, WifiGen::Wifi6eAx, CmdTransport::MarvellHostCmd),
        (PCI_VENDOR_NXP, 0x6240, WifiGen::Wifi7Be, CmdTransport::MarvellHostCmd),
        // Apple Silicon N1 custom wireless (Wi-Fi 7 + BT 6 + Thread)
        (PCI_VENDOR_APPLE, 0x0045, WifiGen::Wifi7Be, CmdTransport::AppleN1MsgBuf),
        (PCI_VENDOR_APPLE, 0x0046, WifiGen::Wifi7Be, CmdTransport::AppleN1MsgBuf),
        // Qualcomm WCN7851 FastConnect 7900 (Samsung Galaxy S25 Ultra SM-S938W)
        (PCI_VENDOR_QUALCOMM, PCI_DEVICE_QCOM_WCN7851, WifiGen::Wifi7Be, CmdTransport::QcomWmiHtc),
    ];

    for (vid, did, expected_gen, expected_transport) in probes {
        let dev = fake_pci_dev(vid, did, 0x02, 0x80);
        let desc = lookup_pci(&dev).expect("chip must match registry");
        assert_eq!(desc.max_gen, expected_gen);
        assert_eq!(desc.dma_knobs.cmd_transport, expected_transport);
        assert_eq!(desc.dma_knobs.desc_align, 64);
        assert!(desc.firmware_path.starts_with("firmware/wifi/"));
    }

    // Future unknown SKU from known vendor with PCI class 0x02/0x80 still binds via fallback.
    let future_qcom = fake_pci_dev(PCI_VENDOR_QUALCOMM, 0x9999, 0x02, 0x80);
    let fb = lookup_pci(&future_qcom).expect("generic wireless fallback must match");
    assert_eq!(fb.max_gen, WifiGen::Wifi8Bn);

    // Non-wireless Ethernet NIC from Intel (class 0x02, subclass 0x00) must NOT match Wi-Fi!
    let intel_e1000e = fake_pci_dev(PCI_VENDOR_INTEL, 0x10D3, 0x02, 0x00);
    assert!(lookup_pci(&intel_e1000e).is_none());
}

#[test]
fn firmware_load_knob_encoding_and_framing_across_all_six_transports() {
    let representative_ids = [
        (PCI_VENDOR_INTEL, 0x272B),    // Intel BE200 (IntelHcmd)
        (PCI_VENDOR_QUALCOMM, 0x1107), // Qualcomm WCN7850 (QcomWmiHtc)
        (PCI_VENDOR_MEDIATEK, 0x7925), // MediaTek MT7925 (MediatekWfsysMcu)
        (PCI_VENDOR_REALTEK, 0x8922),  // Realtek RTL8922AE (RealtekH2c)
        (PCI_VENDOR_BROADCOM, 0x4435), // Broadcom BCM4389 (BroadcomDcmd)
        (PCI_VENDOR_NXP, 0x6240),      // NXP IW624 (MarvellHostCmd)
    ];

    for (vid, did) in representative_ids {
        let dev = fake_pci_dev(vid, did, 0x02, 0x80);
        let desc = lookup_pci(&dev).unwrap();
        let mut hw = WifiPciDevice::new_detached(desc, [0x02, 0xDF, 0xAA, 0xBB, 0xCC, 0xDD]);

        assert!(!hw.firmware_loaded());
        let loaded = hw.load_firmware(b"DINOFORGE-WIFI-FW-BLOB-V1").unwrap();
        assert_eq!(loaded, 25);
        assert!(hw.firmware_loaded());
        assert!(hw.hw_status_ready());

        let mut cmd_wire = [0u8; 64];
        let n = hw
            .encode_knob_cmd(WifiControlKnob::EnableMlo { links: 2 }, &mut cmd_wire)
            .unwrap();
        assert_eq!(n, 9); // 8B vendor header + 1B MLO link count
        assert_eq!(cmd_wire[8], 2);

        // TX frame prefixing + RX unframing roundtrip
        let dot11_sample = [0x88u8, 0x01, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
        let mut tx_wire = [0u8; 128];
        let tx_len = hw.frame_tx_packet(&dot11_sample, &mut tx_wire).unwrap();
        assert_eq!(
            tx_len,
            desc.dma_knobs.tx_hdr_len as usize + dot11_sample.len()
        );
        assert_eq!(
            u16::from_le_bytes([tx_wire[0], tx_wire[1]]),
            desc.dma_knobs.cmd_transport.tag()
        );

        let mut rx_wire = [0u8; 128];
        let rxh = desc.dma_knobs.rx_hdr_len as usize;
        rx_wire[rxh..rxh + dot11_sample.len()].copy_from_slice(&dot11_sample);
        let unframed = hw
            .unframe_rx_packet(&rx_wire[..rxh + dot11_sample.len()])
            .unwrap();
        assert_eq!(unframed, &dot11_sample);
    }
}

#[test]
fn end_to_end_wifi_engine_with_universal_mt7925_driver() {
    let dev = fake_pci_dev(PCI_VENDOR_MEDIATEK, 0x7925, 0x02, 0x80);
    let desc = lookup_pci(&dev).unwrap();
    let mut hw = WifiPciDevice::new_detached(desc, [0x02, 0x14, 0xC3, 0x79, 0x25, 0x01]);
    hw.load_firmware(&[0x5Au8; 512]).unwrap();

    let mut engine = WifiEngine::new(hw);
    let mut ssid = [0u8; 32];
    ssid[..9].copy_from_slice(b"DinoForge");
    let bss = BssInfo {
        bssid: [0xDE, 0xAD, 0xBE, 0xEF, 0x79, 0x25],
        ssid,
        ssid_len: 9,
        band: WifiBand::Band6GHz,
        channel: 37,
        width: ChannelWidth::Mhz320,
        rssi_dbm: -38,
        security: SecurityMode::Wpa3SaeGcmp256,
    };
    engine.connect(bss, &[0xA5; 32]).unwrap();
    assert_eq!(engine.state, MlmeState::Connected);

    let mut eth = [0u8; 60];
    eth[0..6].copy_from_slice(&[0xFF; 6]);
    eth[6..12].copy_from_slice(&engine.hw.hw_mac_addr());
    eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let dot11_len = engine.tx_ethernet_frame(&eth).unwrap();
    assert_eq!(dot11_len, 34 + 46);
    assert_eq!(
        engine.hw.last_tx_wire_len(),
        desc.dma_knobs.tx_hdr_len as usize + dot11_len
    );
    assert_eq!(engine.tx_count(), 1);
}

#[repr(align(4096))]
struct WifiTestPage([u8; 4096]);

struct WifiHostArena {
    cmd_ring: WifiTestPage,
    tx_ring: WifiTestPage,
    rx_ring: WifiTestPage,
    fw_desc: WifiTestPage,
    fw_pages: [WifiTestPage; WIFI_FW_STAGING_PAGES],
    cmd_bufs: [[u8; WIFI_DMA_BUF_SIZE]; WIFI_DMA_RING_LEN],
    tx_bufs: [[u8; WIFI_DMA_BUF_SIZE]; WIFI_DMA_RING_LEN],
    rx_bufs: [[u8; WIFI_DMA_BUF_SIZE]; WIFI_DMA_RING_LEN],
}

impl WifiHostArena {
    const fn new() -> Self {
        Self {
            cmd_ring: WifiTestPage([0; 4096]),
            tx_ring: WifiTestPage([0; 4096]),
            rx_ring: WifiTestPage([0; 4096]),
            fw_desc: WifiTestPage([0; 4096]),
            fw_pages: [const { WifiTestPage([0; 4096]) }; WIFI_FW_STAGING_PAGES],
            cmd_bufs: [[0; WIFI_DMA_BUF_SIZE]; WIFI_DMA_RING_LEN],
            tx_bufs: [[0; WIFI_DMA_BUF_SIZE]; WIFI_DMA_RING_LEN],
            rx_bufs: [[0; WIFI_DMA_BUF_SIZE]; WIFI_DMA_RING_LEN],
        }
    }

    fn backing(&mut self, mmio: Option<MmioRegion>) -> WifiDmaBacking {
        let mut fw_dma_phys = [0u64; WIFI_FW_STAGING_PAGES];
        for i in 0..WIFI_FW_STAGING_PAGES {
            fw_dma_phys[i] = self.fw_pages[i].0.as_mut_ptr() as u64;
        }
        let mut cmd_bufs_phys = [0u64; WIFI_DMA_RING_LEN];
        let mut tx_bufs_phys = [0u64; WIFI_DMA_RING_LEN];
        let mut rx_bufs_phys = [0u64; WIFI_DMA_RING_LEN];
        for i in 0..WIFI_DMA_RING_LEN {
            cmd_bufs_phys[i] = self.cmd_bufs[i].as_mut_ptr() as u64;
            tx_bufs_phys[i] = self.tx_bufs[i].as_mut_ptr() as u64;
            rx_bufs_phys[i] = self.rx_bufs[i].as_mut_ptr() as u64;
        }
        WifiDmaBacking {
            mmio_regs: mmio,
            hhdm_offset: 0,
            cmd_ring_phys: self.cmd_ring.0.as_mut_ptr() as u64,
            tx_ring_phys: self.tx_ring.0.as_mut_ptr() as u64,
            rx_ring_phys: self.rx_ring.0.as_mut_ptr() as u64,
            fw_desc_phys: self.fw_desc.0.as_mut_ptr() as u64,
            fw_dma_phys,
            cmd_bufs_phys,
            tx_bufs_phys,
            rx_bufs_phys,
        }
    }
}

#[test]
fn real_dma_firmware_tlv_chunk_staging_and_tx_rx_80211_roundtrip_across_silicon() {
    let chips = [
        (PCI_VENDOR_MEDIATEK, 0x7925, "MT7925"),
        (PCI_VENDOR_INTEL, 0x272B, "BE200"),
        (PCI_VENDOR_QUALCOMM, 0x1107, "WCN7850"),
        (PCI_VENDOR_BROADCOM, 0x4435, "BCM4389"),
    ];

    for (vid, did, _label) in chips {
        let dev = fake_pci_dev(vid, did, 0x02, 0x80);
        let desc = lookup_pci(&dev).unwrap();
        let mut arena = WifiHostArena::new();
        let backing = arena.backing(None);
        let mut hw = unsafe {
            WifiPciDevice::new_with_dma_backing(
                desc,
                [0x02, 0xDF, 0x77, 0x88, 0x99, 0x01],
                backing,
            )
        };

        // 1. Test REAL DMA firmware staging (including Intel .ucode TLV & Qcom ELF!)
        if desc.dma_knobs.cmd_transport == CmdTransport::IntelHcmd {
            // Build a real 2-section Intel .ucode TLV image
            let mut ucode = [0u8; 16 + (8 + 32) + (8 + 48)];
            ucode[0..4].copy_from_slice(&IWL_UCODE_TLV_MAGIC.to_le_bytes());
            // TLV 1: type=0x01 (INST), len=32
            ucode[16..20].copy_from_slice(&0x01u32.to_le_bytes());
            ucode[20..24].copy_from_slice(&32u32.to_le_bytes());
            ucode[24..56].copy_from_slice(&[0xA1; 32]);
            // TLV 2: type=0x02 (DATA), len=48
            ucode[56..60].copy_from_slice(&0x02u32.to_le_bytes());
            ucode[60..64].copy_from_slice(&48u32.to_le_bytes());
            ucode[64..112].copy_from_slice(&[0xB2; 48]);
            hw.load_firmware(&ucode).unwrap();
            assert_eq!(hw.firmware_dma_stats(), (2, 2));
            assert_eq!(&arena.fw_pages[0].0[..32], &[0xA1; 32]);
            assert_eq!(&arena.fw_pages[1].0[..48], &[0xB2; 48]);
            let d0 = unsafe { *(arena.fw_desc.0.as_ptr() as *const WifiDmaDesc16B) };
            let d1 = unsafe { *((arena.fw_desc.0.as_ptr() as *const WifiDmaDesc16B).add(1)) };
            assert_eq!(d0.meta, 0x01);
            assert_eq!(d0.len_flags & 0xFFFF, 32);
            assert_eq!(d1.meta, 0x02);
            assert_eq!(d1.len_flags & DESC_FLAG_LAST, DESC_FLAG_LAST);
        } else if desc.dma_knobs.cmd_transport == CmdTransport::QcomWmiHtc {
            // Build a multi-chunk Qualcomm ELF AMSS image (6000B => 2 x 4KiB BHIe scatter entries)
            let mut elf = [0xCCu8; 6000];
            elf[0..4].copy_from_slice(&ELF_MAGIC);
            hw.load_firmware(&elf).unwrap();
            assert_eq!(hw.firmware_dma_stats(), (2, 1));
            assert_eq!(&arena.fw_pages[0].0[0..4], &ELF_MAGIC);
            assert_eq!(&arena.fw_pages[1].0[0..1904], &[0xCC; 1904]);
            let d1 = unsafe { *((arena.fw_desc.0.as_ptr() as *const WifiDmaDesc16B).add(1)) };
            assert_eq!(d1.meta, 0x4248_4945); // "BHIE"
            assert_eq!(d1.len_flags & 0xFFFF, 1904);
        } else {
            // MediaTek MT7925 Connac3 FWDL / Broadcom BCM4389 multi-chunk (9000B => 3 DMA chunks)
            let mut blob = [0x5Du8; 9000];
            blob[0..8].copy_from_slice(b"CONNAC3!");
            blob[8192..8200].copy_from_slice(b"CHUNK_02");
            hw.load_firmware(&blob).unwrap();
            assert_eq!(hw.firmware_dma_stats(), (3, 1));
            assert_eq!(&arena.fw_pages[0].0[0..8], b"CONNAC3!");
            assert_eq!(&arena.fw_pages[2].0[0..8], b"CHUNK_02");
            let d2 = unsafe { *((arena.fw_desc.0.as_ptr() as *const WifiDmaDesc16B).add(2)) };
            assert_eq!(d2.len_flags & 0xFFFF, 9000 - 8192);
            assert_eq!(d2.len_flags & DESC_FLAG_LAST, DESC_FLAG_LAST);
        }

        // 2. Test REAL CMD DMA ring commit
        let mut cmd_wire = [0u8; 64];
        let cn = hw
            .encode_knob_cmd(WifiControlKnob::EnableMlo { links: 2 }, &mut cmd_wire)
            .unwrap();
        assert_eq!(hw.cmd_tail(), 1);
        assert_eq!(&arena.cmd_bufs[0][..cn], &cmd_wire[..cn]);
        let cd = unsafe { *(arena.cmd_ring.0.as_ptr() as *const WifiDmaDesc16B) };
        assert_eq!(cd.buf_phys, arena.cmd_bufs[0].as_ptr() as u64);
        assert_eq!(cd.len_flags & 0xFFFF, cn as u32);

        // 3. Test REAL TX DMA ring commit + silicon TXD header
        let dot11 = [
            0x88u8, 0x01, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44,
        ];
        hw.hw_tx_80211(&dot11).unwrap();
        assert_eq!(hw.tx_tail(), 1);
        let txh = desc.dma_knobs.tx_hdr_len as usize;
        let td = unsafe { *(arena.tx_ring.0.as_ptr() as *const WifiDmaDesc16B) };
        assert_eq!(td.buf_phys, arena.tx_bufs[0].as_ptr() as u64);
        assert_eq!(td.len_flags & 0xFFFF, (txh + dot11.len()) as u32);
        assert_eq!(&arena.tx_bufs[0][txh..txh + dot11.len()], &dot11);

        // 4. Test REAL RX DMA ring polling -> RXD strip -> descriptor replenish!
        let rxh = desc.dma_knobs.rx_hdr_len as usize;
        arena.rx_bufs[0][..rxh].fill(0xAA); // silicon RXD prefix
        arena.rx_bufs[0][rxh..rxh + dot11.len()].copy_from_slice(&dot11);
        unsafe {
            let rd = arena.rx_ring.0.as_mut_ptr() as *mut WifiDmaDesc16B;
            (*rd).len_flags = DESC_FLAG_DONE | DESC_FLAG_LAST | ((rxh + dot11.len()) as u32);
        }
        let mut rx_out = [0u8; 128];
        let got = hw
            .hw_rx_80211(&mut rx_out)
            .expect("RX 802.11 frame must be delivered");
        assert_eq!(got, dot11.len());
        assert_eq!(&rx_out[..got], &dot11);
        assert_eq!(hw.rx_head(), 1);
        assert_eq!(hw.rx_80211_count(), 1);
        // Slot 0 MUST have been replenished with DONE=0 and VALID=1!
        let rd_after = unsafe { *(arena.rx_ring.0.as_ptr() as *const WifiDmaDesc16B) };
        assert_eq!(rd_after.len_flags & DESC_FLAG_DONE, 0);
        assert_ne!(rd_after.len_flags & DESC_FLAG_VALID, 0);
        assert!(hw.hw_rx_80211(&mut rx_out).is_none());
    }
}

struct PlatformTestAlloc {
    pages: [WifiTestPage; 40],
    next: usize,
}

impl PlatformTestAlloc {
    const fn new() -> Self {
        Self {
            pages: [const { WifiTestPage([0; 4096]) }; 40],
            next: 0,
        }
    }
}

impl FrameAllocator for PlatformTestAlloc {
    fn alloc_frame(&mut self) -> Option<kernel_hal::PhysAddr> {
        if self.next >= self.pages.len() {
            return None;
        }
        let addr = self.pages[self.next].0.as_mut_ptr() as u64;
        self.next += 1;
        Some(kernel_hal::PhysAddr::new(addr))
    }

    fn alloc_contiguous(&mut self, count: usize) -> Option<kernel_hal::PhysAddr> {
        if self.next + count > self.pages.len() {
            return None;
        }
        let addr = self.pages[self.next].0.as_mut_ptr() as u64;
        self.next += count;
        Some(kernel_hal::PhysAddr::new(addr))
    }

    fn dealloc_frame(&mut self, _frame: kernel_hal::PhysAddr) {}
}

#[repr(align(4096))]
struct FakeQcomMmio([u8; 0x2000]);

#[test]
fn wcn6450_mmio_platform_bind_firmware_staging_and_80211_tx_rx_roundtrip() {
    assert_eq!(QCOM_WCN6450_MMIO_BASE, 0x1711_0040);
    let desc = qcom_wcn6450_descriptor();
    assert_eq!(desc.vendor_name, "Qualcomm Atheros");
    assert_eq!(desc.max_gen, WifiGen::Wifi6eAx);
    assert_eq!(desc.max_width, ChannelWidth::Mhz160);
    assert_eq!(desc.bands_mask, BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ);
    assert_eq!(desc.dma_knobs.cmd_transport, CmdTransport::QcomWmiHtc);
    assert_eq!(desc.firmware_path, "firmware/wifi/qcom/wcn6450-amss.bin");

    let mut mmio = FakeQcomMmio([0u8; 0x2000]);
    let mmio_virt = mmio.0.as_mut_ptr() as u64;
    let mut alloc = PlatformTestAlloc::new();

    // Bind non-PCI integrated WCN6450 SoC via MMIO platform entry point
    let mut hw = WifiPciDevice::bind_mmio_platform(desc, mmio_virt, 0, &mut alloc).unwrap();
    let regs = MmioRegion::new(mmio_virt);

    // Verify MMIO registers were programmed during bind
    let (cmd_ring, tx_ring, rx_ring) = hw.ring_phys_addrs();
    assert_eq!(regs.read32(desc.reg_map.reset_reg), desc.reg_map.reset_val);
    assert_eq!(regs.read64_lo_hi(desc.reg_map.cmd_ring_lo_reg), cmd_ring);
    assert_eq!(regs.read64_lo_hi(desc.reg_map.tx_ring_lo_reg), tx_ring);
    assert_eq!(regs.read64_lo_hi(desc.reg_map.rx_ring_lo_reg), rx_ring);
    assert_eq!(
        regs.read32(desc.reg_map.rx_doorbell_reg),
        (WIFI_DMA_RING_LEN - 1) as u32
    );

    // Stage a multi-chunk Qualcomm ELF AMSS firmware image (6000B -> 2 BHIe DMA chunks)
    let mut elf = [0xABu8; 6000];
    elf[0..4].copy_from_slice(&ELF_MAGIC);
    let loaded = hw.load_firmware(&elf).unwrap();
    assert_eq!(loaded, 6000);
    assert!(hw.firmware_loaded());
    assert_eq!(hw.firmware_dma_stats(), (2, 1));
    assert_eq!(regs.read32(desc.reg_map.fw_len_reg), 6000);
    assert_eq!(
        regs.read32(desc.reg_map.fw_boot_reg),
        desc.reg_map.fw_boot_val
    );

    // Simulate AMSS mission mode ready bit in MHI_BHI_EXECENV
    regs.write32(desc.reg_map.status_reg, desc.reg_map.ready_mask);
    assert!(hw.hw_status_ready());

    // Apply 6 GHz 160 MHz channel knob over QcomWmiHtc CMD ring
    hw.hw_set_channel(WifiBand::Band6GHz, 37, ChannelWidth::Mhz160)
        .unwrap();
    assert_eq!(hw.cmd_tail(), 1);
    assert_eq!(regs.read32(desc.reg_map.cmd_doorbell_reg), 1);

    // Perform full 802.11 TX -> RX DMA ring roundtrip!
    let dot11 = [0x88u8, 0x01, 0x00, 0x00, 0x64, 0x50, 0xDE, 0xAD, 0xBE, 0xEF];
    hw.hw_tx_80211(&dot11).unwrap();
    assert_eq!(hw.tx_tail(), 1);
    assert_eq!(regs.read32(desc.reg_map.tx_doorbell_reg), 1);

    let txh = desc.dma_knobs.tx_hdr_len as usize;
    let rxh = desc.dma_knobs.rx_hdr_len as usize;
    let td = unsafe { *(tx_ring as *const WifiDmaDesc16B) };
    assert_eq!(td.len_flags & 0xFFFF, (txh + dot11.len()) as u32);
    let mut tx_wire = [0u8; 64];
    unsafe {
        core::ptr::copy_nonoverlapping(
            td.buf_phys as *const u8,
            tx_wire.as_mut_ptr(),
            txh + dot11.len(),
        );
    }
    assert_eq!(&tx_wire[txh..txh + dot11.len()], &dot11);

    // Deliver the 802.11 frame into RX DMA slot 0 with Qcom RXD prefix and mark DONE
    unsafe {
        let rd = rx_ring as *mut WifiDmaDesc16B;
        let rx_buf = (*rd).buf_phys as *mut u8;
        core::ptr::write_bytes(rx_buf, 0x55, rxh);
        core::ptr::copy_nonoverlapping(dot11.as_ptr(), rx_buf.add(rxh), dot11.len());
        (*rd).len_flags = DESC_FLAG_DONE | DESC_FLAG_LAST | ((rxh + dot11.len()) as u32);
    }

    let mut rx_out = [0u8; 64];
    let got = hw
        .hw_rx_80211(&mut rx_out)
        .expect("WCN6450 RX 802.11 frame must be delivered");
    assert_eq!(got, dot11.len());
    assert_eq!(&rx_out[..got], &dot11);
    assert_eq!(hw.rx_80211_count(), 1);
}

#[test]
fn apple_n1_wifi7_and_qcom_wcn7851_s25_ultra_descriptors_and_framing() {
    // 1. Apple Silicon N1 custom wireless chip (Wi-Fi 7 + BT 6 + Thread)
    let n1 = apple_n1_descriptor();
    assert_eq!(n1.vendor_name, "Apple");
    assert_eq!(n1.chip_name, "apple-n1-wifi7");
    assert_eq!(n1.pci_vendor, PCI_VENDOR_APPLE);
    assert_eq!(n1.pci_devices, &[0x0045, 0x0046]);
    assert_eq!(n1.max_gen, WifiGen::Wifi7Be);
    assert_eq!(n1.max_width, ChannelWidth::Mhz320);
    assert_eq!(n1.bands_mask, BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ);
    assert_eq!(n1.mlo_links, 2);
    assert_eq!(n1.firmware_path, "firmware/wifi/apple/n1_wifi7_bt6.bin");
    assert_eq!(n1.dma_knobs.cmd_transport, CmdTransport::AppleN1MsgBuf);
    assert!(n1.supports_bt6());
    assert!(n1.supports_thread());
    assert_eq!(n1.companion_radios, COMPANION_BT60 | COMPANION_THREAD);

    let n1_dev = fake_pci_dev(PCI_VENDOR_APPLE, 0x0045, 0x02, 0x80);
    assert_eq!(lookup_pci(&n1_dev).unwrap().chip_name, "apple-n1-wifi7");

    let mut n1_hw = WifiPciDevice::new_detached(n1, [0x02, 0x10, 0x6B, 0x00, 0x45, 0x01]);
    n1_hw.load_firmware(&[0xA1u8; 2048]).unwrap();
    let mut cmd_wire = [0u8; 64];
    let cn = n1_hw
        .encode_knob_cmd(WifiControlKnob::EnableMlo { links: 2 }, &mut cmd_wire)
        .unwrap();
    assert_eq!(cn, 9);
    assert_eq!(
        u32::from_le_bytes([cmd_wire[0], cmd_wire[1], cmd_wire[2], cmd_wire[3]]),
        0x0000_A105
    );
    let dot11 = [0x88u8, 0x01, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
    let mut tx_wire = [0u8; 64];
    let tx_len = n1_hw.frame_tx_packet(&dot11, &mut tx_wire).unwrap();
    assert_eq!(tx_len, n1.dma_knobs.tx_hdr_len as usize + dot11.len());
    assert_eq!(u16::from_le_bytes([tx_wire[0], tx_wire[1]]), PCI_VENDOR_APPLE);
    assert_eq!(tx_wire[8], 0x21); // APPLE_N1_TX_POST

    // 2. Qualcomm FastConnect 7900 / WCN7851 on Samsung Galaxy S25 Ultra (SM-S938W / SM8750-AC)
    let wcn = qcom_wcn7851_descriptor();
    assert_eq!(wcn.vendor_name, "Qualcomm Atheros");
    assert_eq!(wcn.chip_name, "qcom-wcn7851-wifi7");
    assert_eq!(wcn.pci_vendor, PCI_VENDOR_QUALCOMM);
    assert_eq!(wcn.pci_devices, &[0x1107, 0x7851]);
    assert_eq!(wcn.max_gen, WifiGen::Wifi7Be);
    assert_eq!(wcn.max_width, ChannelWidth::Mhz320);
    assert_eq!(wcn.bands_mask, BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ);
    assert_eq!(wcn.mlo_links, 2);
    assert_eq!(wcn.firmware_path, "firmware/wifi/qcom/wcn7851/amss.bin");
    assert_eq!(wcn.dma_knobs.cmd_transport, CmdTransport::QcomWmiHtc);

    let wcn_dev = fake_pci_dev(PCI_VENDOR_QUALCOMM, 0x7851, 0x02, 0x80);
    assert_eq!(lookup_pci(&wcn_dev).unwrap().chip_name, "qcom-wcn7851-wifi7");

    let mut wcn_hw = WifiPciDevice::new_detached(wcn, [0x02, 0x17, 0xCB, 0x78, 0x51, 0x01]);
    let mut elf = [0xEEu8; 5000];
    elf[0..4].copy_from_slice(&ELF_MAGIC);
    wcn_hw.load_firmware(&elf).unwrap();
    assert_eq!(wcn_hw.firmware_dma_stats(), (2, 1));
    wcn_hw
        .hw_set_channel(WifiBand::Band6GHz, 37, ChannelWidth::Mhz320)
        .unwrap();
    assert_eq!(wcn_hw.cmd_tail(), 1);

    // 3. Broadcom BCM4356 Wi-Fi 5 (802.11ac 2x2 80 MHz) + BT 4.1 on Nintendo Switch 1 SDMMC2
    assert_eq!(TEGRA_SWITCH_WIFI_SDMMC2_BASE, 0x700B_0200);
    let sw_wifi = brcm_bcm4356_switch_descriptor();
    assert_eq!(sw_wifi.vendor_name, "Broadcom");
    assert_eq!(sw_wifi.chip_name, "brcmfmac-bcm4356-switch");
    assert_eq!(sw_wifi.pci_vendor, PCI_VENDOR_BROADCOM);
    assert_eq!(sw_wifi.pci_devices, &[PCI_DEVICE_BRCM_BCM4356]);
    assert_eq!(sw_wifi.max_gen, WifiGen::Wifi5Ac);
    assert_eq!(sw_wifi.max_width, ChannelWidth::Mhz80);
    assert_eq!(sw_wifi.bands_mask, BAND_2_4GHZ | BAND_5GHZ);
    assert_eq!(sw_wifi.mlo_links, 1);
    assert_eq!(
        sw_wifi.firmware_path,
        "firmware/wifi/broadcom/brcmfmac4356-sdio.bin"
    );
    assert_eq!(sw_wifi.dma_knobs.cmd_transport, CmdTransport::BroadcomDcmd);
    assert_eq!(sw_wifi.companion_radios, COMPANION_BT41);

    let sw_dev = fake_pci_dev(PCI_VENDOR_BROADCOM, 0x4356, 0x02, 0x80);
    assert_eq!(
        lookup_pci(&sw_dev).unwrap().chip_name,
        "brcmfmac-bcm4356-switch"
    );
}
