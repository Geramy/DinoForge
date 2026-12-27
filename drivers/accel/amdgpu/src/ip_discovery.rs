//! AMD IP Discovery v2/v4 binary table parser (`#![no_std]`).
//!
//! Real AMD GPUs starting with Navi / RDNA 2..4 (`gfx1151` Strix Halo, `gfx1201` RDNA 4)
//! place an IP Discovery binary blob at the top of VRAM (`vram_size - 64 KiB`,
//! discovered via `MM_RCC_CONFIG_MEMSIZE`). Parsing this table yields the exact hardware
//! IP versions (GC, SDMA, PSP, OSSSYS/IH, DCN, MES) and MMIO register base dword offsets
//! per instance without hardcoding register tables per PCI ID.

use core::mem::size_of;
use kernel_driver_kit::mmio::MmioRegion;

/// Binary header magic signature from AMD `discovery.h` (`BINARY_SIGNATURE`).
pub const IP_DISCOVERY_SIG: u32 = 0x0028_2114;

/// IP Discovery sub-table ASCII signature (`"IPD "` in little-endian).
pub const IP_DISCOVERY_TABLE_SIG: u32 = u32::from_le_bytes(*b"IPD ");

/// Index of the IP Discovery table inside `BinaryHeader::table_list`.
pub const TABLE_ID_IP_DISCOVERY: usize = 0;

/// Standard offset from the top of VRAM where AMD PSP places the IP Discovery TMR (64 KiB).
pub const IP_DISCOVERY_VRAM_OFFSET_FROM_TOP: u64 = 64 * 1024;
/// Standard maximum size of the IP Discovery TMR blob (10 KiB in Linux `amdgpu_discovery.c`).
pub const IP_DISCOVERY_TMR_MAX_BYTES: usize = 10 * 1024;

/// Standard AMD IP Discovery `hw_id` constants (from AMD `discovery.h`).
pub const HW_ID_GC: u16 = 1;
pub const HW_ID_SDMA0: u16 = 2;
pub const HW_ID_SDMA1: u16 = 3;
pub const HW_ID_OSSSYS: u16 = 10;
pub const HW_ID_IH: u16 = HW_ID_OSSSYS;
pub const HW_ID_DCN: u16 = 12;
pub const HW_ID_PSP: u16 = 13;
pub const HW_ID_SMUIO: u16 = 16;
pub const HW_ID_MES: u16 = 19;

/// Maximum number of MMIO base-address segments stored per IP block.
pub const MAX_BASE_ADDRESSES: usize = 6;

/// Maximum number of discovered IP records stored in an `IpDiscoveryTable`
/// (large enough for multi-XCD CDNA3/CDNA4 and full RDNA3.5/RDNA4 SOCs).
pub const MAX_DISCOVERED_IPS: usize = 128;

/// Maximum dies supported by the AMD IP Discovery header format.
pub const MAX_DIES: usize = 16;

/// Number of top-level sub-tables listed in `BinaryHeader`.
pub const TOTAL_TABLES: usize = 6;

/// Sub-table directory descriptor inside `BinaryHeader`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TableInfo {
    pub offset: u16,
    pub checksum: u16,
    pub size: u16,
    pub padding: u16,
}

/// Top-level AMD IP Discovery binary header (60 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BinaryHeader {
    pub binary_signature: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub binary_checksum: u16,
    pub binary_size: u16,
    pub table_list: [TableInfo; TOTAL_TABLES],
}

/// Per-die directory entry inside `IpDiscoveryHeader`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DieInfo {
    pub die_id: u16,
    pub die_offset: u16,
}

/// IP Discovery sub-table header (80 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IpDiscoveryHeader {
    pub signature: u32,
    pub version: u16,
    pub info_size: u16,
    pub id: u32,
    pub num_dies: u16,
    pub die_info: [DieInfo; MAX_DIES],
    pub padding: u16,
}

/// Per-die IP list header preceding the packed variable-length IP entries.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DieHeader {
    pub die_id: u16,
    pub num_ips: u16,
}

const _: () = assert!(size_of::<TableInfo>() == 8);
const _: () = assert!(size_of::<BinaryHeader>() == 60);
const _: () = assert!(size_of::<DieInfo>() == 4);
const _: () = assert!(size_of::<IpDiscoveryHeader>() == 80);
const _: () = assert!(size_of::<DieHeader>() == 4);

/// Decoded AMD IP block record with hardware version and MMIO dword base offsets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IpRecord {
    pub hw_id: u16,
    pub die_id: u16,
    pub instance: u8,
    pub major: u8,
    pub minor: u8,
    pub revision: u8,
    pub harvest: u8,
    pub num_base_addresses: u8,
    /// MMIO base offsets in 32-bit dwords (multiply by 4 for BAR5 byte offset).
    pub base_addresses: [u32; MAX_BASE_ADDRESSES],
}

impl IpRecord {
    pub const EMPTY: Self = Self {
        hw_id: 0,
        die_id: 0,
        instance: 0,
        major: 0,
        minor: 0,
        revision: 0,
        harvest: 0,
        num_base_addresses: 0,
        base_addresses: [0; MAX_BASE_ADDRESSES],
    };

    /// Creates an `IpRecord` from explicit version and MMIO dword base offsets.
    pub fn new(
        hw_id: u16,
        die_id: u16,
        instance: u8,
        major: u8,
        minor: u8,
        revision: u8,
        bases: &[u32],
    ) -> Self {
        let mut base_addresses = [0u32; MAX_BASE_ADDRESSES];
        let count = bases.len().min(MAX_BASE_ADDRESSES);
        let mut i = 0;
        while i < count {
            base_addresses[i] = bases[i];
            i += 1;
        }
        Self {
            hw_id,
            die_id,
            instance,
            major,
            minor,
            revision,
            harvest: 0,
            num_base_addresses: count as u8,
            base_addresses,
        }
    }

    /// Returns the BAR5 byte offset (`base_dword * 4`) for MMIO segment `segment`.
    #[inline]
    pub const fn base_byte_offset(&self, segment: usize) -> Option<u64> {
        if segment < self.num_base_addresses as usize && segment < MAX_BASE_ADDRESSES {
            Some((self.base_addresses[segment] as u64) * 4)
        } else {
            None
        }
    }

    /// Returns `(major, minor, revision)`.
    #[inline]
    pub const fn version(&self) -> (u8, u8, u8) {
        (self.major, self.minor, self.revision)
    }
}

/// Fixed-capacity `#![no_std]` parsed IP Discovery table supporting up to 128 IP blocks.
#[derive(Debug, Clone, Copy)]
pub struct IpDiscoveryTable {
    pub version_major: u16,
    pub version_minor: u16,
    pub num_dies: u16,
    ips: [IpRecord; MAX_DISCOVERED_IPS],
    count: usize,
}

impl IpDiscoveryTable {
    pub const fn empty() -> Self {
        Self {
            version_major: 0,
            version_minor: 0,
            num_dies: 0,
            ips: [IpRecord::EMPTY; MAX_DISCOVERED_IPS],
            count: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Looks up an IP block by `hw_id` and `instance` index.
    pub fn find_ip(&self, hw_id: u16, instance: u8) -> Option<&IpRecord> {
        self.ips[..self.count]
            .iter()
            .find(|ip| ip.hw_id == hw_id && ip.instance == instance)
    }

    /// Returns the BAR5 byte offset of `(hw_id, instance, segment)`.
    pub fn mmio_base_bytes(&self, hw_id: u16, instance: u8, segment: usize) -> Option<u64> {
        self.find_ip(hw_id, instance)?.base_byte_offset(segment)
    }

    /// Returns the Graphics & Compute (GC) IP version `(major, minor, revision)`.
    pub fn gc_version(&self) -> Option<(u8, u8, u8)> {
        self.find_ip(HW_ID_GC, 0).map(IpRecord::version)
    }

    /// Maps the discovered Graphics & Compute (GC) IP version to
    /// `(AmdGpuFamily, isa_name, unified_memory)`.
    pub fn classify_gc_family(&self) -> Option<(crate::AmdGpuFamily, &'static str, bool)> {
        use crate::AmdGpuFamily;
        match self.gc_version()? {
            (9, 4, 1) => Some((AmdGpuFamily::Cdna1Gfx908, "gfx908", false)),
            (9, 4, 2) => Some((AmdGpuFamily::Cdna2Gfx90a, "gfx90a", false)),
            (9, 4, 3 | 4) => Some((AmdGpuFamily::Cdna3Gfx942, "gfx942", false)),
            (9, 5, _) => Some((AmdGpuFamily::Cdna4Gfx950, "gfx950", false)),
            (10, 1, _) => Some((AmdGpuFamily::Rdna1Gfx1010, "gfx1010", false)),
            (10, 3, _) => Some((AmdGpuFamily::Rdna2Gfx1030, "gfx1030", false)),
            (11, 0, _) => Some((AmdGpuFamily::Rdna3Gfx1100, "gfx1100", false)),
            (11, 5, 0) => Some((AmdGpuFamily::Rdna35Gfx1150, "gfx1150", true)),
            (11, 5, 1) => Some((AmdGpuFamily::StrixHaloGfx1151, "gfx1151", true)),
            (12, 0, _) => Some((AmdGpuFamily::Rdna4Gfx1201, "gfx1201", false)),
            _ => None,
        }
    }

    /// Iterates over all discovered IP blocks in table order.
    pub fn iter(&self) -> impl Iterator<Item = &IpRecord> {
        self.ips[..self.count].iter()
    }
}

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
