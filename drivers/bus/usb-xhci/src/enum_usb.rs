use crate::regs::{
    CC_SHORT_PACKET, CC_SUCCESS, PORTSC_CCS, PORTSC_CHANGE_BITS, PORTSC_PED, PORTSC_PP, PORTSC_PR,
    TRB_DATA_STAGE, TRB_SETUP_STAGE, TRB_STATUS_STAGE, TRB_TRANSFER_EVENT, alloc_zero_frame,
};
use crate::rings::{XhciController, XhciEp0Ring, XhciTrb};
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{FrameAllocator, HalError};

/// Standard 8-byte USB Control Setup Packet.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbSetupPacket {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
}

const _: () = assert!(core::mem::size_of::<UsbSetupPacket>() == 8);

impl UsbSetupPacket {
    pub const fn get_device_descriptor() -> Self {
        Self {
            bm_request_type: 0x80, // Device-to-Host, Standard, Device
            b_request: 0x06,       // GET_DESCRIPTOR
            w_value: 0x0100,       // Descriptor Type 1 (Device), Index 0
            w_index: 0,
            w_length: 18,
        }
    }

    pub const fn to_u64(self) -> u64 {
        (self.bm_request_type as u64)
            | ((self.b_request as u64) << 8)
            | ((self.w_value as u64) << 16)
            | ((self.w_index as u64) << 32)
            | ((self.w_length as u64) << 48)
    }
}

/// Standard 18-byte USB Device Descriptor.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UsbDeviceDescriptor {
    pub b_length: u8,
    pub b_descriptor_type: u8,
    pub bcd_usb: u16,
    pub b_device_class: u8,
    pub b_device_sub_class: u8,
    pub b_device_protocol: u8,
    pub b_max_packet_size0: u8,
    pub id_vendor: u16,
    pub id_product: u16,
    pub bcd_device: u16,
    pub i_manufacturer: u8,
    pub i_product: u8,
    pub i_serial_number: u8,
    pub b_num_configurations: u8,
}

const _: () = assert!(core::mem::size_of::<UsbDeviceDescriptor>() == 18);

/// Classified USB device functional class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbDeviceClass {
    Hid,
    MassStorage,
    Hub,
    Audio,
    Communications,
    VendorSpecific,
    Unknown(u8),
}

/// Classifies a USB device from its Device Descriptor `bDeviceClass` (or Interface Descriptor
/// class when `bDeviceClass == 0x00` per USB specification).
pub const fn classify_usb_class(dev_class: u8, iface_class: Option<u8>) -> UsbDeviceClass {
    let code = if dev_class == 0 {
        match iface_class {
            Some(c) => c,
            None => 0,
        }
    } else {
        dev_class
    };
    match code {
        0x01 => UsbDeviceClass::Audio,
        0x02 => UsbDeviceClass::Communications,
        0x03 => UsbDeviceClass::Hid,
        0x08 => UsbDeviceClass::MassStorage,
        0x09 => UsbDeviceClass::Hub,
        0xFF => UsbDeviceClass::VendorSpecific,
        other => UsbDeviceClass::Unknown(other),
    }
}

/// Returns the default EP0 Maximum Packet Size for an xHCI Port Speed ID (`PORTSC[13:10]`).
pub const fn ep0_max_packet_for_speed(port_speed: u8) -> u16 {
    match port_speed {
        1 | 2 => 8,   // Full / Low Speed
        3 => 64,      // High Speed
        4..=7 => 512, // SuperSpeed / SuperSpeedPlus
        _ => 64,
    }
}

impl XhciController {
    /// Resets root hub port `port_index` (`0..max_ports`) and returns its negotiated port speed ID.
    pub fn port_reset(&self, port_index: u8) -> Result<u8, HalError> {
        if port_index >= self.info.max_ports {
            return Err(HalError::InvalidAlignment);
        }
        let reg = 0x400 + (port_index as u64) * 0x10;
        let portsc = self.op.read32(reg);
        if (portsc & PORTSC_CCS) == 0 {
            return Err(HalError::NotMapped);
        }
        // Preserve Port Power, avoid writing 1 to RW1C change bits, assert Port Reset (bit 4)
        let reset_val = (portsc & !PORTSC_CHANGE_BITS) | PORTSC_PP | PORTSC_PR;
        self.op.write32(reg, reset_val);

        for _ in 0..5_000_000u32 {
            let cur = self.op.read32(reg);
            if (cur & PORTSC_PR) == 0 && (cur & PORTSC_PED) != 0 {
                let speed = ((cur >> 10) & 0xF) as u8;
                return Ok(speed);
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    /// Issues `TRB_ENABLE_SLOT` on the Command Ring and returns the controller-assigned `slot_id`.
    pub fn enable_slot(&mut self) -> Result<u8, HalError> {
        self.enqueue_command(XhciTrb::enable_slot());
        let ev = self.wait_command_completion()?;
        let slot_id = ev.slot_id();
        if slot_id == 0 {
            return Err(HalError::Exhausted);
        }
        Ok(slot_id)
    }

    /// Allocates Input/Output Device Contexts + EP0 Transfer Ring, binds `DCBAA[slot_id]`, and
    /// issues `TRB_ADDRESS_DEVICE` for `slot_id` on `root_port` at `port_speed`.
    pub fn address_device<FA: FrameAllocator>(
        &mut self,
        slot_id: u8,
        root_port: u8,
        port_speed: u8,
        alloc: &mut FA,
    ) -> Result<XhciEp0Ring, HalError> {
        if slot_id == 0 || slot_id > self.info.max_slots.max(32) {
            return Err(HalError::InvalidAlignment);
        }
        let dev_ctx_phys = alloc_zero_frame(self.hhdm_offset, alloc)?;
        let input_ctx_phys = alloc_zero_frame(self.hhdm_offset, alloc)?;
        let ep0_ring_phys = alloc_zero_frame(self.hhdm_offset, alloc)?;

        // Bind Output Device Context in DCBAA[slot_id]
        let dcbaa = (self.hhdm_offset + self.dcbaa_phys) as *mut u64;
        unsafe { core::ptr::write_volatile(dcbaa.add(slot_id as usize), dev_ctx_phys) };

        // Populate Input Context:
        // Index 0: Input Control Context (Add Context Flags: Slot bit 0 + EP0 bit 1 = 0x3)
        // Index 1: Slot Context (Speed, Context Entries = 1, Root Hub Port = root_port + 1)
        // Index 2: EP0 Context (CErr = 3, EPType = 4 Control Bidir, MPS, TR Dequeue Ptr | DCS=1)
        let in_virt = self.hhdm_offset + input_ctx_phys;
        let stride = self.context_size as u64;
        let icc = in_virt as *mut u32;
        let slot_ctx = (in_virt + stride) as *mut u32;
        let ep0_ctx = (in_virt + stride * 2) as *mut u32;
        let max_pkt = ep0_max_packet_for_speed(port_speed) as u32;

        unsafe {
            // ICC DW1 = Add Context Flags (A0 | A1)
            core::ptr::write_volatile(icc.add(1), (1 << 0) | (1 << 1));
            // Slot DW0: Speed [23:20], Context Entries [31:27] = 1
            core::ptr::write_volatile(
                slot_ctx.add(0),
                (((port_speed as u32) & 0xF) << 20) | (1u32 << 27),
            );
            // Slot DW1: Root Hub Port Number [23:16] (1-based)
            core::ptr::write_volatile(slot_ctx.add(1), ((root_port as u32) + 1) << 16);
            // EP0 DW1: CErr [2:1]=3, EPType [5:3]=4 (Control), MaxPacketSize [31:16]
            core::ptr::write_volatile(ep0_ctx.add(1), (3 << 1) | (4 << 3) | (max_pkt << 16));
            // EP0 DW2..DW3: TR Dequeue Pointer | DCS = 1
            let deq = ep0_ring_phys | 1;
            core::ptr::write_volatile(ep0_ctx.add(2), deq as u32);
            core::ptr::write_volatile(ep0_ctx.add(3), (deq >> 32) as u32);
            // EP0 DW4: Average TRB Length = 8
            core::ptr::write_volatile(ep0_ctx.add(4), 8);
        }
        fence(Ordering::Release);

        self.enqueue_command(XhciTrb::address_device(input_ctx_phys, slot_id));
        let _ = self.wait_command_completion()?;

        Ok(XhciEp0Ring {
            slot_id,
            ring_phys: ep0_ring_phys,
            ring_virt: self.hhdm_offset + ep0_ring_phys,
            enqueue: 0,
            pcs: true,
        })
    }

    /// Executes a synchronous USB Control Transfer (Setup + optional Data + Status TRBs) on `ep0`.
    pub fn control_transfer(
        &mut self,
        ep0: &mut XhciEp0Ring,
        setup: UsbSetupPacket,
        data_phys: Option<u64>,
        data_len: u16,
        dir_in: bool,
    ) -> Result<(), HalError> {
        // TRT (Transfer Type, bits 17:16): 0 = No Data, 2 = OUT Data, 3 = IN Data
        let trt: u32 = if data_len == 0 {
            0
        } else if dir_in {
            3 << 16
        } else {
            2 << 16
        };
        // Setup Stage TRB: IDT (bit 6) = 1, transfer_len = 8
        let setup_trb = XhciTrb::new(setup.to_u64(), 8, TRB_SETUP_STAGE, (1 << 6) | trt);
        ep0.push_trb(setup_trb);

        if data_len > 0 {
            let dp = data_phys.ok_or(HalError::InvalidAlignment)?;
            let dir_flag = if dir_in { 1u32 << 16 } else { 0 };
            let data_trb = XhciTrb::new(dp, data_len as u32, TRB_DATA_STAGE, dir_flag);
            ep0.push_trb(data_trb);
        }

        // Status Stage TRB: DIR opposite of Data stage (or IN if no data), IOC (bit 5) = 1
        let status_dir = if data_len > 0 && dir_in { 0 } else { 1u32 << 16 };
        let status_trb = XhciTrb::new(0, 0, TRB_STATUS_STAGE, status_dir | (1 << 5));
        ep0.push_trb(status_trb);

        fence(Ordering::Release);
        // Ring Device Doorbell DB[slot_id] with target = 1 (EP0)
        self.db.write32((ep0.slot_id as u64) * 4, 1);

        for _ in 0..5_000_000u32 {
            if let Some(ev) = self.poll_event()
                && ev.trb_type() == TRB_TRANSFER_EVENT
                && ev.slot_id() == ep0.slot_id
            {
                let cc = ev.completion_code();
                if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                    return Ok(());
                }
                return Err(HalError::Unsupported);
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    /// Reads the 18-byte USB Device Descriptor from an addressed device via `GET_DESCRIPTOR`.
    pub fn get_device_descriptor<FA: FrameAllocator>(
        &mut self,
        ep0: &mut XhciEp0Ring,
        alloc: &mut FA,
    ) -> Result<UsbDeviceDescriptor, HalError> {
        let dma_phys = alloc_zero_frame(self.hhdm_offset, alloc)?;
        self.control_transfer(
            ep0,
            UsbSetupPacket::get_device_descriptor(),
            Some(dma_phys),
            18,
            true,
        )?;
        let desc = unsafe {
            core::ptr::read_unaligned((self.hhdm_offset + dma_phys) as *const UsbDeviceDescriptor)
        };
        Ok(desc)
    }
}
