use core::mem::size_of;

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
    pub(super) ips: [IpRecord; MAX_DISCOVERED_IPS],
    pub(super) count: usize,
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

