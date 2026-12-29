//! AMD IP Discovery v2/v4 binary table parser (`#![no_std]`).
//!
//! Real AMD GPUs starting with Navi / RDNA 2..4 (`gfx1151` Strix Halo, `gfx1201` RDNA 4)
//! place an IP Discovery binary blob at the top of VRAM (`vram_size - 64 KiB`,
//! discovered via `MM_RCC_CONFIG_MEMSIZE`). Parsing this table yields the exact hardware
//! IP versions (GC, SDMA, PSP, OSSSYS/IH, DCN, MES) and MMIO register base dword offsets
//! per instance without hardcoding register tables per PCI ID.


mod types;
pub use types::*;

use core::mem::size_of;
use kernel_driver_kit::mmio::MmioRegion;

/// Standard AMD IP Discovery 16-bit byte-sum checksum.
#[inline]
pub fn discovery_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u16 = 0;
    for &b in bytes {
        sum = sum.wrapping_add(b as u16);
    }
    sum
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn write_u16_le(buf: &mut [u8], off: usize, val: u16) -> Option<()> {
    let slice = buf.get_mut(off..off.checked_add(2)?)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Some(())
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) -> Option<()> {
    let slice = buf.get_mut(off..off.checked_add(4)?)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Some(())
}

/// Parses a real AMD IP Discovery binary blob into an `IpDiscoveryTable`.
///
/// Validates `IP_DISCOVERY_SIG`, bounds, binary checksum starting at byte offset `10`
/// (`offsetof(struct binary_header, binary_size)` in Linux `amdgpu_discovery.c`),
/// IPD table checksum, `IpDiscoveryHeader`, each `DieHeader`, and every IP entry.
pub fn parse_ip_discovery(blob: &[u8]) -> Option<IpDiscoveryTable> {
    if blob.len() < size_of::<BinaryHeader>() {
        return None;
    }

    let binary_signature = read_u32_le(blob, 0)?;
    if binary_signature != IP_DISCOVERY_SIG {
        return None;
    }
    let version_major = read_u16_le(blob, 4)?;
    let version_minor = read_u16_le(blob, 6)?;
    let binary_checksum = read_u16_le(blob, 8)?;
    let binary_size = read_u16_le(blob, 10)? as usize;

    if binary_size < size_of::<BinaryHeader>() || binary_size > blob.len() {
        return None;
    }

    // Linux `amdgpu_discovery.c`: binary checksum sums starting at byte offset 10
    // (`offsetof(struct binary_header, binary_size)` = 10 through `binary_size`).
    if binary_checksum != 0 && discovery_checksum(&blob[10..binary_size]) != binary_checksum {
        return None;
    }

    // Read IP_DISCOVERY TableInfo at index 0 (offset 12 in BinaryHeader).
    let table_info_off = 12 + TABLE_ID_IP_DISCOVERY * size_of::<TableInfo>();
    let ipd_offset = read_u16_le(blob, table_info_off)? as usize;
    let ipd_checksum = read_u16_le(blob, table_info_off + 2)?;
    let ipd_size = read_u16_le(blob, table_info_off + 4)? as usize;

    let ipd_end = ipd_offset.checked_add(ipd_size)?;
    if ipd_size < size_of::<IpDiscoveryHeader>() || ipd_end > binary_size {
        return None;
    }
    if ipd_checksum != 0 && discovery_checksum(&blob[ipd_offset..ipd_end]) != ipd_checksum {
        return None;
    }

    // Parse IpDiscoveryHeader.
    let ipd_sig = read_u32_le(blob, ipd_offset)?;
    if ipd_sig != IP_DISCOVERY_TABLE_SIG && ipd_sig != IP_DISCOVERY_SIG {
        return None;
    }
    let num_dies = read_u16_le(blob, ipd_offset + 12)?;
    if num_dies == 0 || (num_dies as usize) > MAX_DIES {
        return None;
    }

    let mut table = IpDiscoveryTable {
        version_major,
        version_minor,
        num_dies,
        ips: [IpRecord::EMPTY; MAX_DISCOVERED_IPS],
        count: 0,
    };

    for die_idx in 0..(num_dies as usize) {
        let di_off = ipd_offset + 14 + die_idx * size_of::<DieInfo>();
        let _listed_die_id = read_u16_le(blob, di_off)?;
        let die_offset = read_u16_le(blob, di_off + 2)? as usize;

        if die_offset.checked_add(size_of::<DieHeader>())? > binary_size {
            return None;
        }
        let die_id = read_u16_le(blob, die_offset)?;
        let num_ips = read_u16_le(blob, die_offset + 2)?;

        let mut cursor = die_offset + size_of::<DieHeader>();
        for _ in 0..num_ips {
            // Fixed 8-byte IP entry prefix:
            // [0..2] hw_id, [2] instance, [3] num_base_address,
            // [4] major, [5] minor, [6] revision, [7] harvest/variant.
            let prefix_end = cursor.checked_add(8)?;
            if prefix_end > binary_size {
                return None;
            }
            let hw_id = read_u16_le(blob, cursor)?;
            let instance = blob[cursor + 2];
            let num_base_addr = blob[cursor + 3];
            let major = blob[cursor + 4];
            let minor = blob[cursor + 5];
            let revision = blob[cursor + 6];
            let harvest = blob[cursor + 7] & 0x0F;
            cursor = prefix_end;

            let bases_bytes = (num_base_addr as usize).checked_mul(4)?;
            let bases_end = cursor.checked_add(bases_bytes)?;
            if bases_end > binary_size {
                return None;
            }

            let mut base_addresses = [0u32; MAX_BASE_ADDRESSES];
            let stored = (num_base_addr as usize).min(MAX_BASE_ADDRESSES);
            for (seg_idx, slot) in base_addresses.iter_mut().enumerate().take(stored) {
                *slot = read_u32_le(blob, cursor + seg_idx * 4)?;
            }
            cursor = bases_end;

            if table.count < MAX_DISCOVERED_IPS {
                table.ips[table.count] = IpRecord {
                    hw_id,
                    die_id,
                    instance,
                    major,
                    minor,
                    revision,
                    harvest,
                    num_base_addresses: stored as u8,
                    base_addresses,
                };
                table.count += 1;
            }
        }
    }

    Some(table)
}

/// Reads and parses the AMD IP Discovery binary table directly from the top of mapped VRAM
/// (`vram_size_bytes - 64 KiB`, matching Linux `amdgpu_discovery_read_binary_from_mem`).
pub fn read_discovery_from_vram(
    vram_mmio: MmioRegion,
    vram_size_bytes: u64,
) -> Option<IpDiscoveryTable> {
    if vram_mmio.base() == 0 || vram_size_bytes < IP_DISCOVERY_VRAM_OFFSET_FROM_TOP {
        return None;
    }
    let tmr_off = vram_size_bytes - IP_DISCOVERY_VRAM_OFFSET_FROM_TOP;

    // First read the 60-byte BinaryHeader (15 dwords) to validate signature & binary_size.
    let mut buf = [0u8; IP_DISCOVERY_TMR_MAX_BYTES];
    for dw in 0..(size_of::<BinaryHeader>() / 4) {
        let off = dw * 4;
        let val = vram_mmio.read32(tmr_off + off as u64);
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    let sig = read_u32_le(&buf, 0)?;
    if sig != IP_DISCOVERY_SIG {
        return None;
    }
    let binary_size = read_u16_le(&buf, 10)? as usize;
    if binary_size < size_of::<BinaryHeader>() || binary_size > IP_DISCOVERY_TMR_MAX_BYTES {
        return None;
    }
    if (binary_size as u64) > IP_DISCOVERY_VRAM_OFFSET_FROM_TOP {
        return None;
    }

    // Read the remaining bytes in 32-bit MMIO reads.
    let mut pos = size_of::<BinaryHeader>();
    while pos + 4 <= binary_size {
        let val = vram_mmio.read32(tmr_off + pos as u64);
        buf[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
        pos += 4;
    }
    while pos < binary_size {
        buf[pos] = vram_mmio.read8(tmr_off + pos as u64);
        pos += 1;
    }

    parse_ip_discovery(&buf[..binary_size])
}

/// Serializes a synthetic AMD IP Discovery binary blob into `out` (zero-alloc, `#![no_std]`).
///
/// Returns the total written byte length, ready to be passed directly to `parse_ip_discovery`.
pub fn build_synthetic_discovery(
    version_major: u16,
    version_minor: u16,
    ips: &[IpRecord],
    out: &mut [u8],
) -> Option<usize> {
    let ipd_offset = size_of::<BinaryHeader>();
    let die_offset = ipd_offset + size_of::<IpDiscoveryHeader>();

    let mut total_ip_bytes: usize = 0;
    for ip in ips {
        let n_bases = (ip.num_base_addresses as usize).min(MAX_BASE_ADDRESSES);
        total_ip_bytes = total_ip_bytes.checked_add(8 + n_bases * 4)?;
    }

    let total_size = die_offset
        .checked_add(size_of::<DieHeader>())?
        .checked_add(total_ip_bytes)?;
    if total_size > out.len() || total_size > u16::MAX as usize {
        return None;
    }

    out[..total_size].fill(0);

    // 1. Write DieHeader + packed IP records.
    let die_id = ips.first().map_or(0, |ip| ip.die_id);
    write_u16_le(out, die_offset, die_id)?;
    write_u16_le(out, die_offset + 2, u16::try_from(ips.len()).ok()?)?;

    let mut cursor = die_offset + size_of::<DieHeader>();
    for ip in ips {
        let n_bases = (ip.num_base_addresses as usize).min(MAX_BASE_ADDRESSES);
        write_u16_le(out, cursor, ip.hw_id)?;
        out[cursor + 2] = ip.instance;
        out[cursor + 3] = n_bases as u8;
        out[cursor + 4] = ip.major;
        out[cursor + 5] = ip.minor;
        out[cursor + 6] = ip.revision;
        out[cursor + 7] = ip.harvest & 0x0F;
        cursor += 8;

        for seg in 0..n_bases {
            write_u32_le(out, cursor, ip.base_addresses[seg])?;
            cursor += 4;
        }
    }

    // 2. Write IpDiscoveryHeader.
    let ipd_size = total_size - ipd_offset;
    write_u32_le(out, ipd_offset, IP_DISCOVERY_TABLE_SIG)?;
    write_u16_le(out, ipd_offset + 4, 4)?; // v4 IP discovery table
    write_u16_le(out, ipd_offset + 6, ipd_size as u16)?;
    write_u32_le(out, ipd_offset + 8, TABLE_ID_IP_DISCOVERY as u32)?;
    write_u16_le(out, ipd_offset + 12, 1)?; // 1 die
    write_u16_le(out, ipd_offset + 14, die_id)?;
    write_u16_le(out, ipd_offset + 16, die_offset as u16)?;

    let ipd_checksum = discovery_checksum(&out[ipd_offset..total_size]);

    // 3. Write BinaryHeader and compute full binary checksum starting at offset 10.
    write_u32_le(out, 0, IP_DISCOVERY_SIG)?;
    write_u16_le(out, 4, version_major)?;
    write_u16_le(out, 6, version_minor)?;
    write_u16_le(out, 10, total_size as u16)?;

    let table_info_off = 12 + TABLE_ID_IP_DISCOVERY * size_of::<TableInfo>();
    write_u16_le(out, table_info_off, ipd_offset as u16)?;
    write_u16_le(out, table_info_off + 2, ipd_checksum)?;
    write_u16_le(out, table_info_off + 4, ipd_size as u16)?;
    write_u16_le(out, table_info_off + 6, 0)?;

    let binary_checksum = discovery_checksum(&out[10..total_size]);
    write_u16_le(out, 8, binary_checksum)?;

    Some(total_size)
}
