//! AMD SEV-SNP CPUID capability probing, Reverse Map Table (`RmpEntry`), and attestation reports.

/// Decoded AMD Encrypted Memory Capabilities from CPUID leaf `0x8000_001F`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SevSnpInfo {
    pub sme_supported: bool,
    pub sev_supported: bool,
    pub sev_es: bool,
    pub sev_snp: bool,
    pub c_bit_pos: u8,
    pub phys_addr_reduction: u8,
}

impl SevSnpInfo {
    /// Decodes raw `(eax, ebx)` returned by CPUID leaf `0x8000_001F`.
    pub const fn from_cpuid_regs(eax: u32, ebx: u32) -> Self {
        Self {
            sme_supported: (eax & (1 << 0)) != 0,
            sev_supported: (eax & (1 << 1)) != 0,
            sev_es: (eax & (1 << 3)) != 0,
            sev_snp: (eax & (1 << 4)) != 0,
            c_bit_pos: (ebx & 0x3F) as u8,
            phys_addr_reduction: ((ebx >> 6) & 0x3F) as u8,
        }
    }

    /// Returns the PTE encryption C-bit mask (`1 << c_bit_pos`) if SME/SEV is supported.
    pub const fn c_bit_mask(&self) -> u64 {
        if (self.sme_supported || self.sev_supported || self.sev_snp)
            && self.c_bit_pos > 0
            && self.c_bit_pos < 64
        {
            1u64 << self.c_bit_pos
        } else {
            0
        }
    }
}

/// Safely probes AMD CPUID leaf `0x8000_001F` on `x86_64` hosts; returns clean defaults elsewhere.
pub fn probe_cpuid_8000_001f() -> SevSnpInfo {
    #[cfg(target_arch = "x86_64")]
    {
        #[allow(unused_unsafe)]
        let vendor = unsafe { core::arch::x86_64::__cpuid(0x0000_0000) };
        let is_amd = vendor.ebx == 0x6874_7541
            && vendor.edx == 0x6974_6E65
            && vendor.ecx == 0x444D_4163;
        if !is_amd {
            return SevSnpInfo::default();
        }
        #[allow(unused_unsafe)]
        let ext_max = unsafe { core::arch::x86_64::__cpuid(0x8000_0000) };
        if ext_max.eax < 0x8000_001F {
            return SevSnpInfo::default();
        }
        #[allow(unused_unsafe)]
        let leaf = unsafe { core::arch::x86_64::__cpuid(0x8000_001F) };
        SevSnpInfo::from_cpuid_regs(leaf.eax, leaf.ebx)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        SevSnpInfo::default()
    }
}

/// 16-byte AMD SEV-SNP Reverse Map Table (RMP) entry descriptor (AMD64 APM Vol. 2).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RmpEntry {
    /// Low 64 bits: `[0] assigned`, `[1] pagesize (0=4K, 1=2M)`, `[2] immutable`,
    /// `[51:12] gpa`, `[52] validated`.
    pub lo: u64,
    /// High 64 bits: `[31:0] asid`, `[32] vmsa`, `[63:33] vmpl permissions`.
    pub hi: u64,
}

const _: () = assert!(core::mem::size_of::<RmpEntry>() == 16);

impl RmpEntry {
    const ASSIGNED_BIT: u64 = 1 << 0;
    const LARGE_PAGE_BIT: u64 = 1 << 1;
    const IMMUTABLE_BIT: u64 = 1 << 2;
    const VALIDATED_BIT: u64 = 1 << 52;
    const GPA_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    pub const fn new(
        gpa: u64,
        asid: u32,
        assigned: bool,
        validated: bool,
        large_page: bool,
    ) -> Self {
        let mut lo = gpa & Self::GPA_MASK;
        if assigned {
            lo |= Self::ASSIGNED_BIT;
        }
        if large_page {
            lo |= Self::LARGE_PAGE_BIT;
        }
        if validated {
            lo |= Self::VALIDATED_BIT;
        }
        Self {
            lo,
            hi: asid as u64,
        }
    }

    pub const fn with_immutable(mut self, immutable: bool) -> Self {
        if immutable {
            self.lo |= Self::IMMUTABLE_BIT;
        } else {
            self.lo &= !Self::IMMUTABLE_BIT;
        }
        self
    }

    pub const fn is_assigned(&self) -> bool {
        (self.lo & Self::ASSIGNED_BIT) != 0
    }

    pub const fn is_large_page(&self) -> bool {
        (self.lo & Self::LARGE_PAGE_BIT) != 0
    }

    pub const fn is_immutable(&self) -> bool {
        (self.lo & Self::IMMUTABLE_BIT) != 0
    }

    pub const fn is_validated(&self) -> bool {
        (self.lo & Self::VALIDATED_BIT) != 0
    }

    pub const fn gpa(&self) -> u64 {
        self.lo & Self::GPA_MASK
    }

    pub const fn asid(&self) -> u32 {
        (self.hi & 0xFFFF_FFFF) as u32
    }

    pub const fn to_le_bytes(&self) -> [u8; 16] {
        let l = self.lo.to_le_bytes();
        let h = self.hi.to_le_bytes();
        [
            l[0], l[1], l[2], l[3], l[4], l[5], l[6], l[7], h[0], h[1], h[2], h[3], h[4], h[5],
            h[6], h[7],
        ]
    }
}

/// Compact AMD SEV-SNP attestation report.
///
/// Callers MUST inspect `is_hardware_attested`: `true` guarantees the `vcek_sig` was produced by
/// real AMD PSP/SNP firmware via `SNP_GUEST_REQUEST` / C2P mailbox; `false` indicates software
/// simulation with a zeroed `vcek_sig` (never a forged signature).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SevSnpAttestationReport {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub measurement: [u8; 48],
    pub report_data: [u8; 64],
    pub vcek_sig: [u8; 64],
    /// `true` ONLY when signed by real AMD PSP/SEV-SNP hardware firmware.
    pub is_hardware_attested: bool,
}

/// Alias for `SevSnpAttestationReport`.
pub type SnpAttestationReport = SevSnpAttestationReport;

impl SevSnpAttestationReport {
    pub const VERSION_2: u32 = 2;

    pub const fn empty() -> Self {
        Self {
            version: Self::VERSION_2,
            guest_svn: 0,
            policy: 0,
            measurement: [0u8; 48],
            report_data: [0u8; 64],
            vcek_sig: [0u8; 64],
            is_hardware_attested: false,
        }
    }
}
