use drv_pci::acpi::{self, EcamRegion};
use drv_pci::rebar::{self, PCIE_EXT_CAP_REBAR, SparseRebarAllocator, VirtualMmioBridge};
use drv_pci::{
    EcamSpace, MsixTable, PCI_CAP_ID_MSI, PCI_CAP_ID_MSIX, PciBar, PciBdf, PciDevice,
};
use kernel_hal::{FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr};
use std::collections::BTreeMap;

struct MockFrameAlloc {
    next: u64,
}

impl FrameAllocator for MockFrameAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        let p = self.next;
        self.next += 4096;
        Some(PhysAddr::new(p))
    }
    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        let p = self.next;
        self.next += (count as u64) * 4096;
        Some(PhysAddr::new(p))
    }
    fn dealloc_frame(&mut self, _frame: PhysAddr) {}
}

struct MockPageTable {
    maps: BTreeMap<u64, PhysAddr>,
}

impl PageTable for MockPageTable {
    const LEVELS: usize = 4;

    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        _flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        if self.maps.contains_key(&va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        self.maps.insert(va.as_u64(), pa);
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        self.maps.remove(&va.as_u64()).ok_or(HalError::NotMapped)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        self.maps.get(&(va.as_u64() & !0xFFF)).copied()
    }

    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self {
            maps: self.maps.clone(),
        })
    }

    fn activate(&self) {}
    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
}

fn ecam_offset(bus: u8, dev: u8, func: u8, off: usize) -> usize {
    ((bus as usize) << 20) | ((dev as usize) << 15) | ((func as usize) << 12) | off
}

#[test]
fn ecam_addr_uses_addition_for_unaligned_base_virt() {
    let region = EcamRegion {
        base_phys: 0xE000_0000,
        segment: 0,
        start_bus: 0,
        end_bus: 7,
    };
    // Non-256MiB-aligned base virtual address (would be corrupted by bitwise OR!)
    let base_virt = 0xFFFF_8000_0012_3000u64;
    let ecam = EcamSpace::from_mapped_virt(region, base_virt);
    let bdf = PciBdf {
        segment: 0,
        bus: 3,
        device: 5,
        function: 2,
    };
    let expected = base_virt + ((3u64 << 20) | (5u64 << 15) | (2u64 << 12) | 0x40);
    assert_eq!(ecam.config_addr(bdf, 0x40), expected);
}

#[test]
fn msi_64bit_enable_and_msix_table_programming() {
    let mut cfg_mem = vec![0xFFu8; 2 * 1024 * 1024]; // 2 buses
    let region = EcamRegion {
        base_phys: 0,
        segment: 0,
        start_bus: 0,
        end_bus: 1,
    };
    let ecam = EcamSpace::from_mapped_virt(region, cfg_mem.as_mut_ptr() as u64);
    let bdf = PciBdf {
        segment: 0,
        bus: 0,
        device: 1,
        function: 0,
    };
    let base = ecam_offset(0, 1, 0, 0);
    cfg_mem[base..base + 4096].fill(0);

    // Vendor/Device ID, Status (Cap List bit 4), Cap Pointer = 0x40
    ecam.write16(bdf, 0x00, 0x1002);
    ecam.write16(bdf, 0x02, 0x7480);
    ecam.write16(bdf, 0x06, 1 << 4);
    ecam.write8(bdf, 0x34, 0x40);

    // Cap @ 0x40: MSI (0x05), next=0x60, 64-bit + PVM capable
    ecam.write8(bdf, 0x40, PCI_CAP_ID_MSI);
    ecam.write8(bdf, 0x41, 0x60);
    ecam.write16(bdf, 0x42, (1 << 7) | (1 << 8));

    // Cap @ 0x60: MSI-X (0x11), next=0, table_size=4 (encoded as 3), BIR=0, off=0, PBA BIR=0, off=0x100
    ecam.write8(bdf, 0x60, PCI_CAP_ID_MSIX);
    ecam.write8(bdf, 0x61, 0x00);
    ecam.write16(bdf, 0x62, 3); // 4 entries
    ecam.write32(bdf, 0x64, 0x0000); // Table in BAR0 + 0x0
    ecam.write32(bdf, 0x68, 0x0100); // PBA in BAR0 + 0x100

    // Enable 64-bit MSI
    let msi_cfg = MsiConfig {
        address: 0x0000_0001_FEE0_0000,
        data: 0x0000_0045,
    };
    ecam.enable_msi(bdf, msi_cfg).expect("enable_msi");
    assert_eq!(ecam.read32(bdf, 0x44), 0xFEE0_0000);
    assert_eq!(ecam.read32(bdf, 0x48), 0x0000_0001);
    assert_eq!(ecam.read16(bdf, 0x4C), 0x0045);
    assert_ne!(ecam.read16(bdf, 0x42) & 1, 0); // MSI Enable bit
    assert_ne!(ecam.read16(bdf, 0x04) & (1 << 10), 0); // INTx disabled

    // Allocate a backing 4KiB page for BAR0 (MSI-X table + PBA)
    let mut bar0_backing = vec![0u8; 4096];
    let bar0_ptr = bar0_backing.as_mut_ptr() as u64;
    // Set PBA bit 2 pending
    unsafe {
        core::ptr::write_volatile((bar0_ptr + 0x100) as *mut u64, 1u64 << 2);
    }

    let dev = PciDevice {
        bdf,
        vendor_id: 0x1002,
        device_id: 0x7480,
        class_code: 0x03,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0,
        bars: [
            Some(PciBar {
                index: 0,
                base: bar0_ptr,
                size: 4096,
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
        has_msi: true,
        has_msix: true,
        rebar_caps: [None; 6],
        rebar_count: 0,
    };

    let mut pt = MockPageTable {
        maps: BTreeMap::new(),
    };
    let mut alloc = MockFrameAlloc { next: 0x10_0000 };

    // First verify VirtualMmioBridge mapping + unmapping + bounds checks
    let mut bridge =
        VirtualMmioBridge::with_limit(0xFFFF_C000_0000_0000, 0xFFFF_C000_0000_5000, 4096);
    let va1 = bridge
        .map_aperture(0xFE00_0040, 256, false, &mut pt, &mut alloc)
        .expect("map_aperture");
    assert_eq!(va1.as_u64() & 0xFFF, 0x40);
    assert!(pt.translate(va1).is_some());
    // Exceeding VA limit must fail cleanly
    assert_eq!(
        bridge.map_aperture(0xFE01_0000, 6 * 4096, false, &mut pt, &mut alloc),
        Err(HalError::OutOfMemory)
    );
    // Unmap aperture reclaims VA range and unmaps page
    bridge
        .unmap_aperture(va1, 256, &mut pt)
        .expect("unmap_aperture");
    assert!(pt.translate(va1).is_none());
    assert_eq!(bridge.next_virt(), bridge.base_virt());
    // Out-of-bounds unmap must fail
    assert_eq!(
        bridge.unmap_aperture(VirtAddr::new(0x1000), 4096, &mut pt),
        Err(HalError::NotMapped)
    );

    // Now exercise MsixTable vector programming & PBA on real memory
    let msix = MsixTable {
        bdf: dev.bdf,
        cap_offset: 0x60,
        table_size: 4,
        table_bir: 0,
        table_offset: 0,
        pba_bir: 0,
        pba_offset: 0x100,
        table_virt: VirtAddr::new(bar0_ptr),
        pba_virt: VirtAddr::new(bar0_ptr + 0x100),
    };
    msix.program_vector(
        1,
        MsiConfig {
            address: 0xFEE0_1000,
            data: 0x61,
        },
    )
    .expect("program_vector");
    let entry1_addr = unsafe { core::ptr::read_volatile((bar0_ptr + 16) as *const u32) };
    let entry1_data = unsafe { core::ptr::read_volatile((bar0_ptr + 24) as *const u32) };
    let entry1_ctrl = unsafe { core::ptr::read_volatile((bar0_ptr + 28) as *const u32) };
    assert_eq!(entry1_addr, 0xFEE0_1000);
    assert_eq!(entry1_data, 0x61);
    assert_eq!(entry1_ctrl, 0);
    assert!(msix.is_pending(2).unwrap());
    assert!(!msix.is_pending(1).unwrap());
}

#[test]
fn pci_bridge_recursive_bus_scanning_discovers_downstream_endpoint() {
    // 4 buses = 4 MiB ECAM space
    let mut cfg_mem = vec![0xFFu8; 4 * 1024 * 1024];
    let region = EcamRegion {
        base_phys: 0,
        segment: 0,
        start_bus: 0,
        end_bus: 3,
    };
    let ecam = EcamSpace::from_mapped_virt(region, cfg_mem.as_mut_ptr() as u64);

    // Bus 0, Dev 1, Fn 0: PCI-to-PCI Bridge (header_type=1) forwarding bus 2..=3
    let br_bdf = PciBdf {
        segment: 0,
        bus: 0,
        device: 1,
        function: 0,
    };
    let br_off = ecam_offset(0, 1, 0, 0);
    cfg_mem[br_off..br_off + 4096].fill(0);
    ecam.write16(br_bdf, 0x00, 0x1022);
    ecam.write16(br_bdf, 0x02, 0x14EE);
    ecam.write32(br_bdf, 0x08, 0x0604_0000); // PCI-to-PCI bridge
    ecam.write8(br_bdf, 0x0E, 0x01); // header_type = 1
    ecam.write8(br_bdf, 0x18, 0); // primary = 0
    ecam.write8(br_bdf, 0x19, 2); // secondary = 2
    ecam.write8(br_bdf, 0x1A, 3); // subordinate = 3

    // Bus 3, Dev 0, Fn 0: Downstream NVMe endpoint behind the bridge
    let ep_bdf = PciBdf {
        segment: 0,
        bus: 3,
        device: 0,
        function: 0,
    };
    let ep_off = ecam_offset(3, 0, 0, 0);
    cfg_mem[ep_off..ep_off + 4096].fill(0);
    ecam.write16(ep_bdf, 0x00, 0x144D);
    ecam.write16(ep_bdf, 0x02, 0xA80A);
    ecam.write32(ep_bdf, 0x08, 0x0108_0200); // NVMe

    // Starting with max_bus = 0 MUST still find bus 3 endpoint via bridge secondary/subordinate!
    let mut found = [None; 16];
    let n = ecam.enumerate_from_root(&mut found);
    assert_eq!(n, 2);
    assert_eq!(found[0].unwrap().bdf, br_bdf);
    assert_eq!(found[1].unwrap().bdf, ep_bdf);
    assert_eq!(found[1].unwrap().vendor_id, 0x144D);
}

#[test]
fn sparse_rebar_resize_bar_in_place_updates_ecam_and_bar() {
    let mut cfg_mem = vec![0xFFu8; 1024 * 1024]; // 1 bus
    let region = EcamRegion {
        base_phys: 0,
        segment: 0,
        start_bus: 0,
        end_bus: 0,
    };
    let ecam = EcamSpace::from_mapped_virt(region, cfg_mem.as_mut_ptr() as u64);
    let bdf = PciBdf {
        segment: 0,
        bus: 0,
        device: 2,
        function: 0,
    };
    let off = ecam_offset(0, 2, 0, 0);
    cfg_mem[off..off + 4096].fill(0);
    ecam.write16(bdf, 0x00, 0x1002);
    ecam.write16(bdf, 0x02, 0x7550);
    ecam.write16(bdf, 0x04, 0x0006); // MEM + Bus Master enabled

    // Place dummy ext cap at 0x100 pointing to ReBAR Extended Capability (0x0015) at 0x200
    ecam.write32(bdf, 0x100, (0x200u32 << 20) | 0x0001);
    // Cap reg (0x204): bits [31:4] support 256MiB (bit 8 -> 1<<12) and 16GiB (bit 14 -> 1<<18)
    let sizes_mask = (1u32 << 8) | (1u32 << 14); // 256 MiB | 16 GiB
    ecam.write32(bdf, 0x200, PCIE_EXT_CAP_REBAR as u32);
    ecam.write32(bdf, 0x204, sizes_mask << 4);
    // Ctrl reg (0x208): bar_index=0, num_bars=1 (bits 7:5 = 1), current_size=256MiB (exp=8)
    ecam.write32(bdf, 0x208, (1 << 5) | (8 << 8));

    let mut caps = [None; 6];
    let cnt = rebar::probe_rebar_caps(&ecam, bdf, &mut caps);
    assert_eq!(cnt, 1);
    let mut entry = caps[0].unwrap();
    assert_eq!(entry.current_size_bytes, 256 * 1024 * 1024);
    assert_eq!(entry.max_size_bytes, 16 * 1024 * 1024 * 1024);

    let mut rebar_alloc = SparseRebarAllocator::new(0x40_0000_0000, 0x1000_0000_0000);
    let slot = rebar_alloc
        .reserve_sparse_slot(bdf, 0, entry.current_size_bytes, entry.max_size_bytes)
        .expect("reserve_sparse_slot");
    assert_eq!(slot.reserved_max_bytes, 16 * 1024 * 1024 * 1024);
    assert_eq!(slot.bus_base % slot.reserved_max_bytes, 0);

    // Resize in-place from 256 MiB -> 16 GiB
    let new_base = rebar_alloc
        .resize_bar_in_place(&ecam, bdf, &mut entry, 16 * 1024 * 1024 * 1024)
        .expect("resize_bar_in_place");
    assert_eq!(new_base, slot.bus_base);
    assert_eq!(entry.current_size_bytes, 16 * 1024 * 1024 * 1024);

    // Verify ECAM ReBAR control size exponent is now 14 (16 GiB) and BAR0 holds 64-bit bus_base
    let ctrl_after = ecam.read32(bdf, 0x208);
    assert_eq!((ctrl_after >> 8) & 0x3F, 14);
    let bar_lo = ecam.read32(bdf, 0x10);
    let bar_hi = ecam.read32(bdf, 0x14);
    assert_eq!(bar_lo, (slot.bus_base as u32) | 0x0C);
    assert_eq!(bar_hi, (slot.bus_base >> 32) as u32);
    assert_ne!(ecam.read16(bdf, 0x04) & (1 << 1), 0); // MEM re-enabled
}

#[test]
fn acpi_mcfg_checksum_verification_accepts_valid_and_rejects_corrupted() {
    let mut mem = vec![0u8; 4096];
    let base_ptr = mem.as_ptr() as u64;

    // Place RSDP v2 at offset 0x100, XSDT at 0x200, MCFG at 0x300
    let rsdp_off = 0x100usize;
    let xsdt_off = 0x200usize;
    let mcfg_off = 0x300usize;

    // Build MCFG (36B header + 8B reserved + 16B entry = 60 bytes)
    let mcfg_len = 60usize;
    mem[mcfg_off..mcfg_off + 4].copy_from_slice(b"MCFG");
    mem[mcfg_off + 4..mcfg_off + 8].copy_from_slice(&(mcfg_len as u32).to_le_bytes());
    mem[mcfg_off + 8] = 1; // revision
    let ent = mcfg_off + 44;
    mem[ent..ent + 8].copy_from_slice(&0xE000_0000u64.to_le_bytes());
    mem[ent + 8..ent + 10].copy_from_slice(&0u16.to_le_bytes());
    mem[ent + 10] = 0; // start_bus
    mem[ent + 11] = 255; // end_bus
    let mcfg_sum: u8 = mem[mcfg_off..mcfg_off + mcfg_len]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    mem[mcfg_off + 9] = 0u8.wrapping_sub(mcfg_sum);

    // Build XSDT (36B header + 8B entry = 44 bytes)
    let xsdt_len = 44usize;
    mem[xsdt_off..xsdt_off + 4].copy_from_slice(b"XSDT");
    mem[xsdt_off + 4..xsdt_off + 8].copy_from_slice(&(xsdt_len as u32).to_le_bytes());
    mem[xsdt_off + 8] = 1;
    mem[xsdt_off + 36..xsdt_off + 44].copy_from_slice(&(mcfg_off as u64).to_le_bytes());
    let xsdt_sum: u8 = mem[xsdt_off..xsdt_off + xsdt_len]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    mem[xsdt_off + 9] = 0u8.wrapping_sub(xsdt_sum);

    // Build RSDP v2 (36 bytes)
    mem[rsdp_off..rsdp_off + 8].copy_from_slice(b"RSD PTR ");
    mem[rsdp_off + 15] = 2; // revision 2
    let v1_sum: u8 = mem[rsdp_off..rsdp_off + 20]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    mem[rsdp_off + 8] = 0u8.wrapping_sub(v1_sum);
    mem[rsdp_off + 20..rsdp_off + 24].copy_from_slice(&36u32.to_le_bytes());
    mem[rsdp_off + 24..rsdp_off + 32].copy_from_slice(&(xsdt_off as u64).to_le_bytes());
    let v2_sum: u8 = mem[rsdp_off..rsdp_off + 36]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    mem[rsdp_off + 32] = 0u8.wrapping_sub(v2_sum);

    let ecam = unsafe { acpi::find_pcie_ecam(rsdp_off as u64, base_ptr) }
        .expect("valid ACPI MCFG should parse");
    assert_eq!(ecam.base_phys, 0xE000_0000);
    assert_eq!(ecam.start_bus, 0);
    assert_eq!(ecam.end_bus, 255);

    // Corrupt 1 byte in MCFG -> checksum must fail!
    mem[ent + 11] ^= 0x01;
    assert!(unsafe { acpi::find_pcie_ecam(rsdp_off as u64, base_ptr) }.is_none());
}
