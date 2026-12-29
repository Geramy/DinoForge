//! ACPI IVRS (AMD-Vi) and IORT (ARM SMMUv3) hardware table parsers.

use kernel_hal::HalError;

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
