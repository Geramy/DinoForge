use kernel_hal::{FrameAllocator, HalError, PhysAddr};

/// Fixed zero-allocation DMA translation capacity per IOMMU instance.
pub const MAX_IOMMU_MAPPINGS: usize = 64;
/// Fixed command ring capacity for software mirror / offline inspection.
pub const CMD_RING_LEN: usize = 16;
/// Hardware DMA command ring entries (256 * 16B = 4 KiB single page).
pub const HW_CMD_RING_ENTRIES: usize = 256;
/// Pre-allocated physical frames per bound hardware IOMMU for multi-level I/O page tables.
pub(crate) const PT_POOL_CAPACITY: usize = 32;
/// Maximum simultaneously active hardware page-table domains per IOMMU instance.
pub(crate) const MAX_HW_DOMAINS: usize = 8;

pub(crate) const PAGE_SIZE_4K: usize = 4096;
pub(crate) const PAGE_MASK_4K: u64 = (PAGE_SIZE_4K as u64) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DmaMapping {
    valid: bool,
    domain_id: u32,
    iova: u64,
    pa: PhysAddr,
    len: usize,
    writable: bool,
    pte: u64,
}

impl DmaMapping {
    const EMPTY: Self = Self {
        valid: false,
        domain_id: 0,
        iova: 0,
        pa: PhysAddr::new(0),
        len: 0,
        writable: false,
        pte: 0,
    };

    #[inline]
    const fn overlaps(&self, domain_id: u32, iova: u64, len: usize) -> bool {
        if !self.valid || self.domain_id != domain_id {
            return false;
        }
        let a_start = self.iova;
        let a_end = self.iova.saturating_add(self.len as u64);
        let b_start = iova;
        let b_end = iova.saturating_add(len as u64);
        a_start < b_end && b_start < a_end
    }
}

/// Shared zero-allocation fixed-size IOVA -> PA translation table used by all IOMMU engines.
pub(crate) struct FixedIovaTable {
    entries: [DmaMapping; MAX_IOMMU_MAPPINGS],
}

impl FixedIovaTable {
    pub(crate) const fn new() -> Self {
        Self {
            entries: [DmaMapping::EMPTY; MAX_IOMMU_MAPPINGS],
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
        pte: u64,
        page_mask: u64,
    ) -> Result<(), HalError> {
        if len == 0
            || (iova & page_mask) != 0
            || (pa.as_u64() & page_mask) != 0
            || ((len as u64) & page_mask) != 0
        {
            return Err(HalError::InvalidAlignment);
        }
        if iova.checked_add(len as u64).is_none() || pa.as_u64().checked_add(len as u64).is_none() {
            return Err(HalError::InvalidAlignment);
        }

        let mut free_slot: Option<usize> = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.overlaps(domain_id, iova, len) {
                return Err(HalError::AlreadyMapped);
            }
            if !entry.valid && free_slot.is_none() {
                free_slot = Some(idx);
            }
        }

        let slot = free_slot.ok_or(HalError::Exhausted)?;
        self.entries[slot] = DmaMapping {
            valid: true,
            domain_id,
            iova,
            pa,
            len,
            writable,
            pte,
        };
        Ok(())
    }

    pub(crate) fn remove(
        &mut self,
        domain_id: u32,
        iova: u64,
        len: usize,
        page_mask: u64,
    ) -> Result<(), HalError> {
        if len == 0 || (iova & page_mask) != 0 || ((len as u64) & page_mask) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        for entry in self.entries.iter_mut() {
            if entry.valid && entry.domain_id == domain_id && entry.iova == iova && entry.len == len
            {
                *entry = DmaMapping::EMPTY;
                return Ok(());
            }
        }
        Err(HalError::NotMapped)
    }

    pub(crate) fn translate(&self, domain_id: u32, iova: u64) -> Option<PhysAddr> {
        for entry in self.entries.iter() {
            if entry.valid && entry.domain_id == domain_id {
                let end = entry.iova.saturating_add(entry.len as u64);
                if iova >= entry.iova && iova < end {
                    let offset = iova - entry.iova;
                    return Some(PhysAddr::new(entry.pa.as_u64() + offset));
                }
            }
        }
        None
    }

    pub(crate) fn lookup_pte(&self, domain_id: u32, iova: u64) -> Option<u64> {
        for entry in self.entries.iter() {
            if entry.valid && entry.domain_id == domain_id {
                let end = entry.iova.saturating_add(entry.len as u64);
                if iova >= entry.iova && iova < end {
                    return Some(entry.pte);
                }
            }
        }
        None
    }

    pub(crate) fn count(&self) -> usize {
        let mut n = 0usize;
        for entry in self.entries.iter() {
            if entry.valid {
                n += 1;
            }
        }
        n
    }
}

/// Zero-alloc physical page-table frame pool populated during `bind_hardware`.
#[derive(Clone, Copy)]
pub(crate) struct PtFramePool<const N: usize> {
    pub(crate) frames: [u64; N],
    pub(crate) len: usize,
    pub(crate) used: usize,
}

impl<const N: usize> PtFramePool<N> {
    pub(crate) const fn empty() -> Self {
        Self {
            frames: [0; N],
            len: 0,
            used: 0,
        }
    }

    pub(crate) fn alloc_zeroed(
        &mut self,
        hhdm_offset: u64,
        page_bytes: usize,
    ) -> Result<u64, HalError> {
        if self.used >= self.len {
            return Err(HalError::OutOfMemory);
        }
        let pa = self.frames[self.used];
        self.used += 1;
        unsafe {
            core::ptr::write_bytes((hhdm_offset + pa) as *mut u8, 0, page_bytes);
        }
        Ok(pa)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DomainRoot {
    pub(crate) valid: bool,
    pub(crate) domain_id: u32,
    pub(crate) root_phys: u64,
}

impl DomainRoot {
    pub(crate) const EMPTY: Self = Self {
        valid: false,
        domain_id: 0,
        root_phys: 0,
    };
}

pub(crate) fn find_domain_root(roots: &[DomainRoot; MAX_HW_DOMAINS], domain_id: u32) -> Option<u64> {
    for r in roots {
        if r.valid && r.domain_id == domain_id {
            return Some(r.root_phys);
        }
    }
    None
}

pub(crate) fn get_or_alloc_domain_root<const N: usize>(
    roots: &mut [DomainRoot; MAX_HW_DOMAINS],
    pool: &mut PtFramePool<N>,
    hhdm_offset: u64,
    page_bytes: usize,
    domain_id: u32,
) -> Result<u64, HalError> {
    if let Some(root) = find_domain_root(roots, domain_id) {
        return Ok(root);
    }
    for r in roots.iter_mut() {
        if !r.valid {
            let pa = pool.alloc_zeroed(hhdm_offset, page_bytes)?;
            *r = DomainRoot {
                valid: true,
                domain_id,
                root_phys: pa,
            };
            return Ok(pa);
        }
    }
    Err(HalError::Exhausted)
}

pub(crate) fn alloc_zero_4k<FA: FrameAllocator>(
    hhdm_offset: u64,
    alloc: &mut FA,
) -> Result<u64, HalError> {
    let pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
    unsafe { core::ptr::write_bytes((hhdm_offset + pa) as *mut u8, 0, PAGE_SIZE_4K) };
    Ok(pa)
}

// ============================================================================
// Real ACPI IVRS (AMD-Vi) and ACPI IORT (ARM SMMUv3) Table Parsers
// ============================================================================

/// Parsed AMD-Vi IOMMU hardware unit from an ACPI `IVRS` IVHD block (type `0x10`/`0x11`/`0x40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IvrsIommuUnit {
    pub ivhd_type: u8,
    pub flags: u8,
    pub device_id: u16,
    pub cap_offset: u16,
    pub mmio_base_phys: u64,
    pub pci_segment: u16,
    pub iommu_info: u16,
    pub dev_id_start: u16,
    pub dev_id_end: u16,
}

/// Parsed ARM SMMUv3 node from an ACPI `IORT` table (node type `4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IortSmmuV3Node {
    pub mmio_base_phys: u64,
    pub flags: u32,
    pub model: u32,
    pub event_gsiv: u32,
    pub pri_gsiv: u32,
    pub gerr_gsiv: u32,
    pub sync_gsiv: u32,
    pub id_mapping_count: u32,
}

fn acpi_sum_zero(bytes: &[u8]) -> bool {
    let mut s = 0u8;
    for &b in bytes {
        s = s.wrapping_add(b);
    }
    s == 0
}

#[inline]
fn read_le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Parses an ACPI `IVRS` table (verifying signature, length, and byte-sum checksum) and writes
/// discovered AMD-Vi IVHD IOMMU hardware units into `out`, returning the count parsed.
pub fn parse_acpi_ivrs(
    table: &[u8],
    out: &mut [Option<IvrsIommuUnit>],
) -> Result<usize, HalError> {
    // ACPI SDT header (36B) + IVinfo (4B) + Reserved (8B) = 48B
    if table.len() < 48 || &table[0..4] != b"IVRS" {
        return Err(HalError::Unsupported);
    }
    let total_len = read_le_u32(table, 4) as usize;
    if total_len < 48 || total_len > table.len() || !acpi_sum_zero(&table[..total_len]) {
        return Err(HalError::Unsupported);
    }

    let mut pos = 48usize;
    let mut count = 0usize;
    while pos + 4 <= total_len {
        let block_type = table[pos];
        let flags = table[pos + 1];
        let block_len = read_le_u16(table, pos + 2) as usize;
        if block_len < 4 || pos + block_len > total_len {
            return Err(HalError::InvalidAlignment);
        }

        // IVHD types: 0x10 (24B header), 0x11 and 0x40 (40B header)
        let hdr_len = match block_type {
            0x10 => Some(24usize),
            0x11 | 0x40 => Some(40usize),
            _ => None,
        };
        if let Some(hl) = hdr_len
            && block_len >= hl
            && count < out.len()
        {
            let device_id = read_le_u16(table, pos + 4);
            let cap_offset = read_le_u16(table, pos + 6);
            let mmio_base_phys = read_le_u64(table, pos + 8);
            let pci_segment = read_le_u16(table, pos + 16);
            let iommu_info = read_le_u16(table, pos + 18);

            // Parse IVHD device entries to capture BDF range covered by this IOMMU
            let mut dev_min = u16::MAX;
            let mut dev_max = 0u16;
            let mut epos = pos + hl;
            let block_end = pos + block_len;
            while epos + 4 <= block_end {
                let etype = table[epos];
                let dev_id = read_le_u16(table, epos + 1);
                let step = match etype {
                    1..=4 => {
                        if etype == 1 {
                            dev_min = 0;
                            dev_max = 0xFFFF;
                        } else {
                            dev_min = dev_min.min(dev_id);
                            dev_max = dev_max.max(dev_id);
                        }
                        4usize
                    }
                    66 | 67 | 70 | 72 => {
                        dev_min = dev_min.min(dev_id);
                        dev_max = dev_max.max(dev_id);
                        8usize
                    }
                    _ => break,
                };
                if epos + step > block_end {
                    break;
                }
                epos += step;
            }
            if dev_min == u16::MAX {
                dev_min = 0;
            }

            out[count] = Some(IvrsIommuUnit {
                ivhd_type: block_type,
                flags,
                device_id,
                cap_offset,
                mmio_base_phys,
                pci_segment,
                iommu_info,
                dev_id_start: dev_min,
                dev_id_end: dev_max,
            });
            count += 1;
        }
        pos += block_len;
    }

    Ok(count)
}

/// Parses an ACPI `IORT` table (verifying signature, length, and byte-sum checksum) and writes
/// discovered ARM SMMUv3 nodes (node type `4`) into `out`, returning the count parsed.
pub fn parse_acpi_iort(
    table: &[u8],
    out: &mut [Option<IortSmmuV3Node>],
) -> Result<usize, HalError> {
    // ACPI SDT header (36B) + NumNodes (4B) + NodeOffset (4B) + Reserved (4B) = 48B
    if table.len() < 48 || &table[0..4] != b"IORT" {
        return Err(HalError::Unsupported);
    }
    let total_len = read_le_u32(table, 4) as usize;
    if total_len < 48 || total_len > table.len() || !acpi_sum_zero(&table[..total_len]) {
        return Err(HalError::Unsupported);
    }

    let num_nodes = read_le_u32(table, 36) as usize;
    let mut pos = read_le_u32(table, 40) as usize;
    if pos < 48 || pos > total_len {
        return Err(HalError::InvalidAlignment);
    }

    let mut count = 0usize;
    for _ in 0..num_nodes {
        if pos + 16 > total_len {
            break;
        }
        let node_type = table[pos];
        let node_len = read_le_u16(table, pos + 1) as usize;
        if node_len < 16 || pos + node_len > total_len {
            return Err(HalError::InvalidAlignment);
        }

        // Node Type 4 = SMMUv3 (minimum 52 bytes through sync_gsiv)
        if node_type == 4 && node_len >= 52 && count < out.len() {
            let id_mapping_count = read_le_u32(table, pos + 8);
            let mmio_base_phys = read_le_u64(table, pos + 16);
            let flags = read_le_u32(table, pos + 24);
            let model = read_le_u32(table, pos + 32);
            let event_gsiv = read_le_u32(table, pos + 36);
            let pri_gsiv = read_le_u32(table, pos + 40);
            let gerr_gsiv = read_le_u32(table, pos + 44);
            let sync_gsiv = read_le_u32(table, pos + 48);

            out[count] = Some(IortSmmuV3Node {
                mmio_base_phys,
                flags,
                model,
                event_gsiv,
                pri_gsiv,
                gerr_gsiv,
                sync_gsiv,
                id_mapping_count,
            });
            count += 1;
        }
        pos += node_len;
    }

    Ok(count)
}
