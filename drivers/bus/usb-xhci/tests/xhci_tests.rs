use drv_usb_xhci::{
    CC_SUCCESS, EVENT_RING_TRBS, INTR0_ERDP, TRB_ADDRESS_DEVICE, TRB_CMD_COMPLETION_EVENT,
    TRB_DATA_STAGE, TRB_ENABLE_SLOT, TRB_SETUP_STAGE, TRB_STATUS_STAGE, TRB_TRANSFER_EVENT,
    USBLEGSUP_OS_OWNED, UsbDeviceClass, UsbSetupPacket, XHCI_EXT_CAP_LEGACY, XHCI_PAGE_SIZE,
    XhciController, XhciInfo, XhciTrb, classify_usb_class, decode_max_scratchpads,
    ep0_max_packet_for_speed,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{FrameAllocator, PhysAddr};

struct ArenaAlloc {
    mem: Vec<u8>,
    base: usize,
    next: usize,
    cap: usize,
}

impl ArenaAlloc {
    fn new(pages: usize) -> Self {
        let mut mem = vec![0u8; (pages + 1) * XHCI_PAGE_SIZE];
        let p = mem.as_mut_ptr() as usize;
        let base = (p + XHCI_PAGE_SIZE - 1) & !(XHCI_PAGE_SIZE - 1);
        Self {
            mem,
            base,
            next: 0,
            cap: pages,
        }
    }
}

impl FrameAllocator for ArenaAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        let _ = &self.mem;
        if self.next >= self.cap {
            return None;
        }
        let addr = (self.base + self.next * XHCI_PAGE_SIZE) as u64;
        self.next += 1;
        Some(PhysAddr::new(addr))
    }
    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if self.next + count > self.cap {
            return None;
        }
        let addr = (self.base + self.next * XHCI_PAGE_SIZE) as u64;
        self.next += count;
        Some(PhysAddr::new(addr))
    }
    fn dealloc_frame(&mut self, _frame: PhysAddr) {}
}

#[test]
fn scratchpad_decode_usb_class_and_bios_handoff() {
    // HCSPARAMS2: Hi (25:21) = 0b00010 (2 -> 64), Lo (31:27) = 5 => 69 scratchpads
    let hcsparams2 = (2u32 << 21) | (5u32 << 27);
    assert_eq!(decode_max_scratchpads(hcsparams2), 69);

    assert_eq!(classify_usb_class(0x09, None), UsbDeviceClass::Hub);
    assert_eq!(classify_usb_class(0x00, Some(0x03)), UsbDeviceClass::Hid);
    assert_eq!(
        classify_usb_class(0x00, Some(0x08)),
        UsbDeviceClass::MassStorage
    );
    assert_eq!(ep0_max_packet_for_speed(4), 512);

    // Simulate xHCI MMIO with USBLEGSUP extended cap at offset 0x40 (xECP = 0x10)
    let mut cap_mem = vec![0u8; 0x200];
    let cap = MmioRegion::new(cap_mem.as_mut_ptr() as u64);
    let hccparams1 = 0x0010u32 << 16; // xECP = 0x10 -> byte offset 0x40
    // Set cap_id = 1 (USBLEGSUP), BIOS owned = 0 (already cleared for single-thread test)
    cap.write32(0x40, XHCI_EXT_CAP_LEGACY as u32);
    assert!(XhciController::perform_bios_handoff(&cap, hccparams1));
    assert_ne!(cap.read32(0x40) & USBLEGSUP_OS_OWNED, 0);
}

#[test]
fn command_ring_event_ring_enable_slot_address_device_and_get_descriptor() {
    let mut mmio = vec![0u8; 0x4000];
    let mut arena = ArenaAlloc::new(16);
    let base = mmio.as_mut_ptr() as u64;
    let dcbaa_phys = arena.alloc_frame().unwrap().as_u64();
    let cmd_ring_phys = arena.alloc_frame().unwrap().as_u64();
    let event_ring_phys = arena.alloc_frame().unwrap().as_u64();
    let erst_phys = arena.alloc_frame().unwrap().as_u64();

    let cap = MmioRegion::new(base);
    let op = MmioRegion::new(base + 0x40);
    let rt = MmioRegion::new(base + 0x1000);
    let db = MmioRegion::new(base + 0x2000);

    // Pre-populate Event Ring[0..3]:
    // [0] Command Completion for ENABLE_SLOT -> slot_id = 3, CC_SUCCESS
    // [1] Command Completion for ADDRESS_DEVICE -> slot_id = 3, CC_SUCCESS
    // [2] Transfer Event for GET_DESCRIPTOR -> slot_id = 3, CC_SUCCESS
    let ev_ring = unsafe {
        core::slice::from_raw_parts_mut(event_ring_phys as *mut XhciTrb, EVENT_RING_TRBS)
    };
    ev_ring[0] = XhciTrb::new(
        cmd_ring_phys,
        (CC_SUCCESS as u32) << 24,
        TRB_CMD_COMPLETION_EVENT,
        (3u32 << 24) | 1, // cycle=1, slot=3
    );
    ev_ring[1] = XhciTrb::new(
        cmd_ring_phys + 16,
        (CC_SUCCESS as u32) << 24,
        TRB_CMD_COMPLETION_EVENT,
        (3u32 << 24) | 1,
    );
    ev_ring[2] = XhciTrb::new(
        0,
        (CC_SUCCESS as u32) << 24,
        TRB_TRANSFER_EVENT,
        (3u32 << 24) | 1,
    );

    let mut xhci = XhciController::from_raw_parts(
        cap,
        op,
        rt,
        db,
        0,
        0x1000,
        0x2000,
        dcbaa_phys,
        cmd_ring_phys,
        event_ring_phys,
        erst_phys,
        32,
        XhciInfo {
            hci_version: 0x0120,
            max_slots: 32,
            max_ports: 4,
            connected_ports: 1,
            scratchpad_count: 0,
        },
    );

    // 1. Enable Slot -> slot_id 3
    let slot_id = xhci.enable_slot().expect("enable_slot");
    assert_eq!(slot_id, 3);
    let cmd0 = unsafe { core::ptr::read_volatile(cmd_ring_phys as *const XhciTrb) };
    assert_eq!(cmd0.trb_type(), TRB_ENABLE_SLOT);
    assert!(cmd0.cycle());

    // 2. Address Device -> populates DCBAA[3] + Input Context + EP0 ring
    let mut ep0 = xhci
        .address_device(slot_id, 0, 4, &mut arena)
        .expect("address_device");
    let cmd1 = unsafe { core::ptr::read_volatile((cmd_ring_phys + 16) as *const XhciTrb) };
    assert_eq!(cmd1.trb_type(), TRB_ADDRESS_DEVICE);
    assert_eq!(cmd1.slot_id(), 3);
    let dcbaa_slot3 = unsafe { core::ptr::read_volatile((dcbaa_phys as *const u64).add(3)) };
    assert_ne!(dcbaa_slot3, 0);

    // 3. Control Transfer (GET_DESCRIPTOR 18B) -> Setup + Data + Status TRBs enqueued on EP0
    let desc_dma = arena.alloc_frame().unwrap().as_u64();
    xhci.control_transfer(
        &mut ep0,
        UsbSetupPacket::get_device_descriptor(),
        Some(desc_dma),
        18,
        true,
    )
    .expect("control_transfer");
    let ep0_trbs = unsafe { core::slice::from_raw_parts(ep0.ring_virt as *const XhciTrb, 3) };
    assert_eq!(ep0_trbs[0].trb_type(), TRB_SETUP_STAGE);
    assert_eq!(ep0_trbs[1].trb_type(), TRB_DATA_STAGE);
    assert_eq!(ep0_trbs[1].param, desc_dma);
    assert_eq!(ep0_trbs[2].trb_type(), TRB_STATUS_STAGE);
    // ERDP must have advanced by 3 events (3 * 16 = 48 bytes)
    assert_eq!(
        rt.read64_lo_hi(INTR0_ERDP),
        (event_ring_phys + 48) | (1 << 3)
    );
}
