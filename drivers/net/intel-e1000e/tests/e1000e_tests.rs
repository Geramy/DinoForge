use drv_intel_e1000e::regs::{
    CTRL_RST, CTRL_SLU, EERD_START, RAH_AV, REG_CTRL, REG_EERD, REG_RAH0, REG_RAL0, REG_RDLEN,
    REG_RDT, REG_STATUS, REG_TDLEN, TX_CMD_EOP, TX_CMD_IC, TX_CMD_IFCS, TX_CMD_RS,
};
use drv_intel_e1000e::{E1000RxDesc, IntelE1000eDevice, IntelE1000eHw};
use kernel_driver_kit::eth_ring_crtp::{EthernetRingEngine, EthernetRingHw, TxOffloadReq};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{DmaCoherency, FrameAllocator, PhysAddr, VirtAddr};
use kernel_net::nic::NetDevice;

struct CoherentDma;
impl DmaCoherency for CoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_addr: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_addr: VirtAddr, _len: usize) {}
}

#[repr(align(4096))]
#[allow(dead_code)]
struct Page([u8; 4096]);

struct BumpAlloc {
    base: u64,
    idx: usize,
    cap: usize,
}

impl FrameAllocator for BumpAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if self.idx >= self.cap {
            return None;
        }
        let a = self.base + (self.idx as u64) * 4096;
        self.idx += 1;
        Some(PhysAddr::new(a))
    }
    fn dealloc_frame(&mut self, _frame: PhysAddr) {}
    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if count == 0 || self.idx + count > self.cap {
            return None;
        }
        let a = self.base + (self.idx as u64) * 4096;
        self.idx += count;
        Some(PhysAddr::new(a))
    }
}

#[test]
fn e1000e_ctrl_rst_eeprom_mac_fallback_and_32_distinct_rx_buffers() {
    // Fake 24 KiB MMIO backing (covers 0x0000..0x5FFF)
    let mut mmio_mem = [0u32; 0x6000 / 4];
    // Set STATUS link-up + 1000Mbps + full-duplex
    mmio_mem[(REG_STATUS / 4) as usize] = (1 << 0) | (1 << 1) | (2 << 6);

    let regs = MmioRegion::new(mmio_mem.as_mut_ptr() as u64);
    // Blank RAL0/RAH0 & unresponsive EEPROM => bounded CTRL.RST + bounded EERD poll + deterministic MAC
    let hw = IntelE1000eHw::init_from_mmio(regs, 0x10D3, 0x42);

    // CTRL.SLU must be set and CTRL.RST cleared
    let ctrl_after = regs.read32(REG_CTRL);
    assert_ne!(ctrl_after & CTRL_SLU, 0);
    assert_eq!(ctrl_after & CTRL_RST, 0);
    // RAL0/RAH0 must be programmed with AV bit set
    assert_ne!(regs.read32(REG_RAH0) & RAH_AV, 0);
    assert_eq!(hw.hw_mac_addr(), [0x02, 0x80, 0x86, 0x10, 0xD3, 0x42]);
    // EERD was actually poked for EEPROM fallback (word 0..2)
    assert_eq!(regs.read32(REG_EERD) & EERD_START, EERD_START);

    // Second init with pre-populated RAL0/RAH0 must read hardware MAC directly
    let mut mmio_mem2 = [0u32; 0x6000 / 4];
    mmio_mem2[(REG_RAL0 / 4) as usize] = u32::from_le_bytes([0x00, 0x1B, 0x21, 0xAA]);
    mmio_mem2[(REG_RAH0 / 4) as usize] = u32::from_le_bytes([0xBB, 0xCC, 0x00, 0x80]);
    let regs2 = MmioRegion::new(mmio_mem2.as_mut_ptr() as u64);
    let hw2 = IntelE1000eHw::init_from_mmio(regs2, 0x10D3, 0x01);
    assert_eq!(hw2.hw_mac_addr(), [0x00, 0x1B, 0x21, 0xAA, 0xBB, 0xCC]);

    let link = hw.hw_link_state();
    assert!(link.up);
    assert_eq!(link.speed_mbps, 1000);
    assert!(link.full_duplex);

    // Check TxOffloadReq encoding
    let tx_plain = IntelE1000eHw::encode_tx_desc(
        0x1000,
        64,
        TxOffloadReq {
            csum_ip: false,
            csum_l4: false,
        },
    );
    assert_eq!(tx_plain.cmd, TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS);

    let tx_l4 = IntelE1000eHw::encode_tx_desc(
        0x2000,
        100,
        TxOffloadReq {
            csum_ip: true,
            csum_l4: true,
        },
    );
    assert_eq!(tx_l4.cmd, TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS | TX_CMD_IC);
    assert_eq!(tx_l4.css, 34);
    assert_eq!(tx_l4.cso, 50);

    // Init full EthernetRingEngine and verify 32 distinct RX buffers + RX wraparound
    let mut pages = [const { Page([0; 4096]) }; 36];
    let mut alloc = BumpAlloc {
        base: pages.as_mut_ptr() as u64,
        idx: 0,
        cap: pages.len(),
    };
    let mut dev: IntelE1000eDevice<CoherentDma> =
        EthernetRingEngine::init(hw, 0, &mut alloc).expect("e1000e ring init");

    let rx_addrs = dev.rx_buf_phys_addrs();
    assert_eq!(rx_addrs.len(), 32);
    for i in 0..32 {
        for j in (i + 1)..32 {
            assert_ne!(rx_addrs[i], rx_addrs[j]);
        }
    }
    assert_eq!(regs.read32(REG_RDLEN), 32 * 16);
    assert_eq!(regs.read32(REG_TDLEN), 32 * 16);
    assert_eq!(regs.read32(REG_RDT), 31);

    // Deliver 40 RX frames across ring wraparound and verify every payload intact
    let (_tx_rv, rx_rv) = dev.ring_virts();
    for seq in 0..40u8 {
        let slot = (seq as usize) % 32;
        let mut payload = [0u8; 64];
        payload[0] = 0xE1;
        payload[1] = seq;
        unsafe {
            let dst = dev.rx_buf_virt(slot).unwrap() as *mut u8;
            core::ptr::copy_nonoverlapping(payload.as_ptr(), dst, 64);
            let ring = core::slice::from_raw_parts_mut(rx_rv as *mut E1000RxDesc, 32);
            ring[slot].length = 64;
            ring[slot].status = 0x03; // DD | EOP
            ring[slot].errors = 0;
        }
        let mut out = [0u8; 128];
        let n = dev.rx_poll(&mut out).unwrap().expect("RX frame");
        assert_eq!(n, 64);
        assert_eq!(out[0], 0xE1);
        assert_eq!(out[1], seq);
    }
    assert_eq!(dev.stats(), (0, 40));
}
