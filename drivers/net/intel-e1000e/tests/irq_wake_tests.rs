use core::sync::atomic::{AtomicUsize, Ordering};
use drv_intel_e1000e::device::{ICR_LSC, ICR_RXO, ICR_RXT0, ICR_TXDW, IMS_ENABLE_MASK, REG_ICR, REG_IMS};
use drv_intel_e1000e::regs::{REG_IMC, REG_STATUS};
use drv_intel_e1000e::{E1000RxDesc, IntelE1000eDevice, IntelE1000eHw};
use kernel_driver_kit::eth_ring_crtp::{EthernetRingEngine, IrqWakeSink};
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

struct MockWakeSink {
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
}

impl MockWakeSink {
    const fn new() -> Self {
        Self {
            rx_wakes: AtomicUsize::new(0),
            tx_wakes: AtomicUsize::new(0),
        }
    }
}

impl IrqWakeSink for MockWakeSink {
    fn wake_rx_waiters(&self, iface_idx: usize) {
        assert_eq!(iface_idx, 0);
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, iface_idx: usize) {
        assert_eq!(iface_idx, 0);
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

fn build_eth_ipv4_tcp_frame(payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 20 + 20 + payload.len()];
    f[0..6].copy_from_slice(&[0x02, 0x80, 0x86, 0x10, 0xD3, 0x42]);
    f[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    let ip_len = (20 + 20 + payload.len()) as u16;
    f[16..18].copy_from_slice(&ip_len.to_be_bytes());
    f[23] = 6; // TCP
    f[46] = 0x50;
    f[47] = 0x18;
    f[54..].copy_from_slice(payload);
    f
}

#[test]
fn e1000e_enable_interrupts_unmasks_ims_and_on_irq_wakes_rx_waiters() {
    let mut mmio_mem = [0u32; 0x6000 / 4];
    mmio_mem[(REG_STATUS / 4) as usize] = (1 << 0) | (1 << 1) | (2 << 6);
    let regs = MmioRegion::new(mmio_mem.as_mut_ptr() as u64);

    let hw = IntelE1000eHw::init_from_mmio(regs, 0x10D3, 0x42);
    assert_eq!(regs.read32(REG_IMC), 0xFFFF_FFFF);
    assert_eq!(regs.read32(REG_IMS), 0);

    let mut pages = [const { Page([0; 4096]) }; 36];
    let mut alloc = BumpAlloc {
        base: pages.as_mut_ptr() as u64,
        idx: 0,
        cap: pages.len(),
    };
    let mut dev: IntelE1000eDevice<CoherentDma> =
        EthernetRingEngine::init(hw, 0, &mut alloc).expect("e1000e init");

    dev.enable_interrupts();
    assert_eq!(regs.read32(REG_IMC), 0);
    assert_eq!(regs.read32(REG_IMS), IMS_ENABLE_MASK);
    assert_eq!(IMS_ENABLE_MASK, ICR_RXT0 | ICR_TXDW | ICR_LSC | ICR_RXO);

    let sink = MockWakeSink::new();
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 0);

    // Inject Ethernet/IPv4/TCP packet into RX slot 0 + raise ICR_RXT0.
    let tcp_pkt = build_eth_ipv4_tcp_frame(b"E1000E_TCP_IRQ");
    let (_tx_rv, rx_rv) = dev.ring_virts();
    unsafe {
        let dst = dev.rx_buf_virt(0).unwrap() as *mut u8;
        core::ptr::copy_nonoverlapping(tcp_pkt.as_ptr(), dst, tcp_pkt.len());
        let ring = core::slice::from_raw_parts_mut(rx_rv as *mut E1000RxDesc, 32);
        ring[0].length = tcp_pkt.len() as u16;
        ring[0].status = 0x03; // DD | EOP
        ring[0].errors = 0;
    }
    regs.write32(REG_ICR, ICR_RXT0);

    let st = dev.on_irq(&sink, 0);
    assert!(st.rx_ready);
    assert!(!st.tx_done);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);

    let mut out = [0u8; 256];
    let n = dev.rx_poll(&mut out).unwrap().expect("RX frame ready");
    assert_eq!(&out[..n], tcp_pkt.as_slice());

    // Verify TXDW wakes tx_waiters
    regs.write32(REG_ICR, ICR_TXDW);
    let tx_st = dev.on_irq(&sink, 0);
    assert!(tx_st.tx_done);
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);
}

#[test]
fn e1000e_detached_none_mode_supports_enable_and_irq_wake() {
    let mut hw = IntelE1000eHw::new_detached([0x02, 0x80, 0x86, 0x10, 0xD3, 0x01]);
    assert!(hw.is_detached());
    assert_eq!(hw.imc(), 0xFFFF_FFFF);
    assert_eq!(hw.ims(), 0);

    hw.enable_interrupts();
    assert_eq!(hw.imc(), 0);
    assert_eq!(hw.ims(), IMS_ENABLE_MASK);

    let sink = MockWakeSink::new();
    hw.inject_detached_irq(ICR_RXT0);
    let st = hw.on_irq(&sink, 0);
    assert!(st.rx_ready);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);

    // Second call with no new latched IRQ reports idle.
    let st2 = hw.on_irq(&sink, 0);
    assert!(!st2.rx_ready);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);
}
