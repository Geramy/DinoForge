use crate::acpi::EcamRegion;
use crate::msi::{PCI_CAP_ID_MSI, PCI_CAP_ID_MSIX};
use crate::rebar::{self, RebarEntry};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBdf {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBridgeBuses {
    pub primary: u8,
    pub secondary: u8,
    pub subordinate: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct PciBar {
    pub index: u8,
    pub base: u64,
    pub size: u64,
    pub is_mmio: bool,
    pub is_64bit: bool,
    pub prefetchable: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PciDevice {
    pub bdf: PciBdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub header_type: u8,
    pub bars: [Option<PciBar>; 6],
    pub has_msi: bool,
    pub has_msix: bool,
    pub rebar_caps: [Option<RebarEntry>; 6],
    pub rebar_count: usize,
}

/// Memory-mapped PCIe Enhanced Configuration Access Mechanism (ECAM).
pub struct EcamSpace {
    pub region: EcamRegion,
    pub base_virt: u64,
}

impl EcamSpace {
    pub fn new(region: EcamRegion, hhdm_offset: u64) -> Self {
        Self {
            region,
            base_virt: hhdm_offset + region.base_phys,
        }
    }

    pub fn from_mapped_virt(region: EcamRegion, base_virt: u64) -> Self {
        Self { region, base_virt }
    }

    #[inline]
    pub fn config_addr(&self, bdf: PciBdf, offset: u16) -> u64 {
        let bus = bdf.bus.wrapping_sub(self.region.start_bus) as u64;
        let dev = (bdf.device as u64) & 0x1F;
        let func = (bdf.function as u64) & 0x7;
        self.base_virt + ((bus << 20) | (dev << 15) | (func << 12) | ((offset as u64) & 0xFFF))
    }

    #[inline]
    fn addr(&self, bdf: PciBdf, offset: u16) -> u64 {
        self.config_addr(bdf, offset)
    }

    #[inline]
    pub fn read8(&self, bdf: PciBdf, offset: u16) -> u8 {
        unsafe { core::ptr::read_volatile(self.addr(bdf, offset) as *const u8) }
    }

    #[inline]
    pub fn read16(&self, bdf: PciBdf, offset: u16) -> u16 {
        unsafe { core::ptr::read_volatile(self.addr(bdf, offset) as *const u16) }
    }

    #[inline]
    pub fn read32(&self, bdf: PciBdf, offset: u16) -> u32 {
        unsafe { core::ptr::read_volatile(self.addr(bdf, offset) as *const u32) }
    }

    #[inline]
    pub fn write8(&self, bdf: PciBdf, offset: u16, val: u8) {
        unsafe { core::ptr::write_volatile(self.addr(bdf, offset) as *mut u8, val) };
    }

    #[inline]
    pub fn write16(&self, bdf: PciBdf, offset: u16, val: u16) {
        unsafe { core::ptr::write_volatile(self.addr(bdf, offset) as *mut u16, val) };
    }

    #[inline]
    pub fn write32(&self, bdf: PciBdf, offset: u16, val: u32) {
        unsafe { core::ptr::write_volatile(self.addr(bdf, offset) as *mut u32, val) };
    }

    pub fn enable_bus_master_and_mmio(&self, bdf: PciBdf) {
        let cmd = self.read16(bdf, 0x04);
        // Bit 1 = Memory Space Enable, Bit 2 = Bus Master Enable
        self.write16(bdf, 0x04, cmd | (1 << 1) | (1 << 2));
    }

    /// Walks the PCI standard capability list (`0x34`) and returns the config offset of `cap_id`.
    pub fn find_capability(&self, bdf: PciBdf, target_cap_id: u8) -> Option<u16> {
        let status = self.read16(bdf, 0x06);
        if (status & (1 << 4)) == 0 {
            return None;
        }
        let mut ptr = self.read8(bdf, 0x34) & !0x3;
        let mut hops = 0usize;
        while ptr != 0 && hops < 48 {
            let cap_id = self.read8(bdf, ptr as u16);
            if cap_id == target_cap_id {
                return Some(ptr as u16);
            }
            ptr = self.read8(bdf, (ptr as u16) + 1) & !0x3;
            hops += 1;
        }
        None
    }

    /// Reads Primary/Secondary/Subordinate bus numbers for a PCI-to-PCI bridge (`header_type == 1`).
    pub fn read_bridge_buses(&self, bdf: PciBdf) -> Option<PciBridgeBuses> {
        let hdr = self.read8(bdf, 0x0E) & 0x7F;
        if hdr != 1 {
            return None;
        }
        Some(PciBridgeBuses {
            primary: self.read8(bdf, 0x18),
            secondary: self.read8(bdf, 0x19),
            subordinate: self.read8(bdf, 0x1A),
        })
    }

    /// Enumerates PCIe devices on `start_bus..=max_bus` AND follows any PCI-to-PCI bridge
    /// (`header_type == 1`) secondary..=subordinate bus ranges within `self.region`.
    pub fn enumerate(&self, max_bus: u8, out: &mut [Option<PciDevice>]) -> usize {
        let mut count = 0usize;
        let mut visited = [false; 256];
        let mut queue = [0u8; 256];
        let mut q_head = 0usize;
        let mut q_tail = 0usize;

        let end = max_bus.min(self.region.end_bus);
        for bus in self.region.start_bus..=end {
            if !visited[bus as usize] {
                visited[bus as usize] = true;
                queue[q_tail] = bus;
                q_tail += 1;
            }
        }

        while q_head < q_tail && count < out.len() {
            let bus = queue[q_head];
            q_head += 1;
            self.scan_bus(bus, out, &mut count, &mut visited, &mut queue, &mut q_tail);
        }
        count
    }

    /// Enumerates starting from `self.region.start_bus`, discovering downstream buses strictly via
    /// PCI-to-PCI bridge (`header_type == 1`) secondary/subordinate ranges.
    pub fn enumerate_from_root(&self, out: &mut [Option<PciDevice>]) -> usize {
        self.enumerate(self.region.start_bus, out)
    }

    fn scan_bus(
        &self,
        bus: u8,
        out: &mut [Option<PciDevice>],
        count: &mut usize,
        visited: &mut [bool; 256],
        queue: &mut [u8; 256],
        q_tail: &mut usize,
    ) {
        for device in 0..32u8 {
            let bdf0 = PciBdf {
                segment: self.region.segment,
                bus,
                device,
                function: 0,
            };
            let vid = self.read16(bdf0, 0x00);
            if vid == 0xFFFF || vid == 0 {
                continue;
            }
            let hdr0 = self.read8(bdf0, 0x0E);
            let max_fn = if (hdr0 & 0x80) != 0 { 8u8 } else { 1u8 };
            for function in 0..max_fn {
                if *count >= out.len() {
                    return;
                }
                let bdf = PciBdf {
                    segment: self.region.segment,
                    bus,
                    device,
                    function,
                };
                if let Some(dev) = self.probe_device(bdf) {
                    if dev.header_type == 1
                        && let Some(buses) = self.read_bridge_buses(bdf)
                        && buses.secondary >= self.region.start_bus
                        && buses.secondary <= buses.subordinate
                    {
                        let sub_end = buses.subordinate.min(self.region.end_bus);
                        for child_bus in buses.secondary..=sub_end {
                            if !visited[child_bus as usize] && *q_tail < queue.len() {
                                visited[child_bus as usize] = true;
                                queue[*q_tail] = child_bus;
                                *q_tail += 1;
                            }
                        }
                    }
                    out[*count] = Some(dev);
                    *count += 1;
                }
            }
        }
    }

    fn probe_device(&self, bdf: PciBdf) -> Option<PciDevice> {
        let vendor_id = self.read16(bdf, 0x00);
        if vendor_id == 0xFFFF || vendor_id == 0 {
            return None;
        }
        let device_id = self.read16(bdf, 0x02);
        let class_rev = self.read32(bdf, 0x08);
        let class_code = ((class_rev >> 24) & 0xFF) as u8;
        let subclass = ((class_rev >> 16) & 0xFF) as u8;
        let prog_if = ((class_rev >> 8) & 0xFF) as u8;
        let header_type = self.read8(bdf, 0x0E) & 0x7F;

        let mut bars = [None; 6];
        if header_type == 0 {
            self.probe_bars(bdf, &mut bars, 6);
        } else if header_type == 1 {
            self.probe_bars(bdf, &mut bars, 2);
        }

        let (has_msi, has_msix) = self.probe_std_caps(bdf);
        let mut rebar_caps = [None; 6];
        let rebar_count = rebar::probe_rebar_caps(self, bdf, &mut rebar_caps);

        Some(PciDevice {
            bdf,
            vendor_id,
            device_id,
            class_code,
            subclass,
            prog_if,
            header_type,
            bars,
            has_msi,
            has_msix,
            rebar_caps,
            rebar_count,
        })
    }

    fn probe_bars(&self, bdf: PciBdf, bars: &mut [Option<PciBar>; 6], bar_count: usize) {
        // Temporarily pause I/O + MEM decode while sizing BARs
        let orig_cmd = self.read16(bdf, 0x04);
        self.write16(bdf, 0x04, orig_cmd & !0x03);

        let mut i = 0usize;
        while i < bar_count {
            let off = 0x10 + (i as u16) * 4;
            let orig_lo = self.read32(bdf, off);
            if orig_lo == 0 {
                // Probe anyway in case firmware left BAR unallocated
                self.write32(bdf, off, 0xFFFF_FFFF);
                let probe = self.read32(bdf, off);
                self.write32(bdf, off, 0);
                if probe == 0 {
                    i += 1;
                    continue;
                }
            }

            let is_io = (orig_lo & 1) != 0;
            if is_io {
                self.write32(bdf, off, 0xFFFF_FFFF);
                let mask = self.read32(bdf, off) & !0x3;
                self.write32(bdf, off, orig_lo);
                let size = (!mask).wrapping_add(1) as u64;
                if size > 0 {
                    bars[i] = Some(PciBar {
                        index: i as u8,
                        base: (orig_lo & !0x3) as u64,
                        size,
                        is_mmio: false,
                        is_64bit: false,
                        prefetchable: false,
                    });
                }
                i += 1;
            } else {
                let is_64bit = ((orig_lo >> 1) & 0x3) == 2;
                let prefetchable = (orig_lo & (1 << 3)) != 0;
                if is_64bit && i + 1 < bar_count {
                    let orig_hi = self.read32(bdf, off + 4);
                    self.write32(bdf, off, 0xFFFF_FFFF);
                    self.write32(bdf, off + 4, 0xFFFF_FFFF);
                    let mask_lo = self.read32(bdf, off) & !0xF;
                    let mask_hi = self.read32(bdf, off + 4);
                    self.write32(bdf, off, orig_lo);
                    self.write32(bdf, off + 4, orig_hi);

                    let mask = ((mask_hi as u64) << 32) | (mask_lo as u64);
                    let size = (!mask).wrapping_add(1);
                    let base = ((orig_hi as u64) << 32) | ((orig_lo & !0xF) as u64);
                    if size > 0 && mask != 0 {
                        bars[i] = Some(PciBar {
                            index: i as u8,
                            base,
                            size,
                            is_mmio: true,
                            is_64bit: true,
                            prefetchable,
                        });
                    }
                    i += 2;
                } else {
                    self.write32(bdf, off, 0xFFFF_FFFF);
                    let mask = self.read32(bdf, off) & !0xF;
                    self.write32(bdf, off, orig_lo);
                    let size = (!mask).wrapping_add(1) as u64;
                    if size > 0 && mask != 0 {
                        bars[i] = Some(PciBar {
                            index: i as u8,
                            base: (orig_lo & !0xF) as u64,
                            size,
                            is_mmio: true,
                            is_64bit: false,
                            prefetchable,
                        });
                    }
                    i += 1;
                }
            }
        }

        self.write16(bdf, 0x04, orig_cmd);
    }

    fn probe_std_caps(&self, bdf: PciBdf) -> (bool, bool) {
        (
            self.find_capability(bdf, PCI_CAP_ID_MSI).is_some(),
            self.find_capability(bdf, PCI_CAP_ID_MSIX).is_some(),
        )
    }
}
