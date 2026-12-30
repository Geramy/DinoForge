//! Universal Multi-Domain DVFS Types (`ClockDomain`, `OppPoint`, `DomainOppSet`).
//!
//! Shared across all hardware platforms (Nintendo Switch 1 Tegra210, AMD Strix Halo SMU/CPPC,
//! Apple Silicon SMC/PMGR, Qualcomm RPMh/PMIC). Strict `#![no_std]`, zero `alloc`, zero `dyn`.

use runtime_abi::DramOppTable;

/// Number of system frequency domains tracked by the universal DVFS governor.
pub const CLOCK_DOMAIN_COUNT: usize = 7;

/// Maximum discrete OPPs stored per clock domain inside the governor.
pub const MAX_DOMAIN_OPPS: usize = 16;

/// System-wide scalable clock / frequency domain identifier.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockDomain {
    Cpu = 0,
    DramEmc = 1,
    Gpu = 2,
    Storage = 3,
    Bus = 4,
    Display = 5,
    Npu = 6,
}

impl ClockDomain {
    pub const ALL: [Self; CLOCK_DOMAIN_COUNT] = [
        Self::Cpu,
        Self::DramEmc,
        Self::Gpu,
        Self::Storage,
        Self::Bus,
        Self::Display,
        Self::Npu,
    ];

    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Cpu),
            1 => Some(Self::DramEmc),
            2 => Some(Self::Gpu),
            3 => Some(Self::Storage),
            4 => Some(Self::Bus),
            5 => Some(Self::Display),
            6 => Some(Self::Npu),
            _ => None,
        }
    }

    #[inline]
    pub const fn idx(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::DramEmc => "dram-emc",
            Self::Gpu => "gpu",
            Self::Storage => "storage",
            Self::Bus => "bus",
            Self::Display => "display",
            Self::Npu => "npu",
        }
    }
}

/// One discrete Operating Performance Point (frequency + required rail voltage + switch latency).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OppPoint {
    pub freq_khz: u32,
    pub voltage_mv: u16,
    pub transition_us: u16,
}

impl OppPoint {
    pub const fn new(freq_khz: u32, voltage_mv: u16, transition_us: u16) -> Self {
        Self {
            freq_khz,
            voltage_mv,
            transition_us,
        }
    }
}

/// Sorted ascending list of discrete frequencies (in kHz) supported by a single [`ClockDomain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainOppSet {
    pub freqs_khz: [u32; MAX_DOMAIN_OPPS],
    pub len: usize,
}

impl DomainOppSet {
    pub const fn empty() -> Self {
        Self {
            freqs_khz: [0; MAX_DOMAIN_OPPS],
            len: 0,
        }
    }

    /// Builds a sorted, deduplicated OPP table from raw frequencies in kHz (ignoring zeros).
    pub fn from_slice(freqs: &[u32]) -> Self {
        let mut set = Self::empty();
        for &f in freqs {
            if f == 0 || set.len >= MAX_DOMAIN_OPPS {
                continue;
            }
            if set.freqs_khz[..set.len].contains(&f) {
                continue;
            }
            set.freqs_khz[set.len] = f;
            set.len += 1;
        }
        // Simple insertion sort (N <= 16, zero alloc).
        let mut i = 1;
        while i < set.len {
            let key = set.freqs_khz[i];
            let mut j = i;
            while j > 0 && set.freqs_khz[j - 1] > key {
                set.freqs_khz[j] = set.freqs_khz[j - 1];
                j -= 1;
            }
            set.freqs_khz[j] = key;
            i += 1;
        }
        set
    }

    /// Builds a `DramEmc` OPP set from a CRC-verified bootloader [`DramOppTable`].
    pub fn from_dram_opp_table(table: &DramOppTable, allow_docked: bool) -> Self {
        let mut raw = [0u32; MAX_DOMAIN_OPPS];
        let mut count = 0usize;
        let n = (table.opp_count as usize).min(MAX_DOMAIN_OPPS);
        let mut i = 0;
        while i < n {
            let e = table.entries[i];
            if e.is_usable() && (allow_docked || !e.is_docked_only()) && count < MAX_DOMAIN_OPPS {
                raw[count] = e.freq_khz;
                count += 1;
            }
            i += 1;
        }
        Self::from_slice(&raw[..count])
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn min_khz(&self) -> u32 {
        if self.len == 0 { 0 } else { self.freqs_khz[0] }
    }

    #[inline]
    pub const fn max_khz(&self) -> u32 {
        if self.len == 0 {
            0
        } else {
            self.freqs_khz[self.len - 1]
        }
    }

    /// Picks the lowest OPP `>= target_khz`, or `max_khz()` if `target_khz` exceeds all entries.
    pub fn ceiling_opp(&self, target_khz: u32) -> u32 {
        if self.len == 0 {
            return target_khz;
        }
        let mut i = 0;
        while i < self.len {
            if self.freqs_khz[i] >= target_khz {
                return self.freqs_khz[i];
            }
            i += 1;
        }
        self.freqs_khz[self.len - 1]
    }

    /// Returns the next lower discrete OPP below `current_khz` (for smooth one-step ramp-down).
    pub fn step_down_from(&self, current_khz: u32) -> u32 {
        if self.len == 0 {
            return current_khz;
        }
        let mut i = self.len;
        while i > 0 {
            i -= 1;
            if self.freqs_khz[i] < current_khz {
                return self.freqs_khz[i];
            }
        }
        self.freqs_khz[0]
    }

    /// Maps a utilization / policy percentage (`0..=100`) onto the OPP ladder.
    pub fn freq_for_pct(&self, pct: u8) -> u32 {
        if self.len == 0 {
            return 0;
        }
        if pct == 0 {
            return self.freqs_khz[0];
        }
        let clamped = pct.min(100) as u64;
        let min_f = self.freqs_khz[0] as u64;
        let max_f = self.freqs_khz[self.len - 1] as u64;
        let desired = min_f + ((max_f - min_f) * clamped) / 100;
        self.ceiling_opp(desired as u32)
    }
}
