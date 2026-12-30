//! Tegra X1 (`T210` / `T210B01`) Stage-1 `~133 MHz` LPDDR4/4X RAM OPP Trainer (`DFEMC001`).
//!
//! Builds the hardware-exact 10-step `~133 MHz` EMC frequency ladder (`204..=1600 MHz`) from the
//! `38.4 MHz` crystal (`PLL_M` / `PLL_MB` + `CLK_SOURCE_EMC`), scales JEDEC LPDDR4/4X `tCK`
//! timings, and trains + canary-verifies each higher OPP over a zero-`dyn` [`DramTrainBus`].
//!
//! **QEMU / Physical Hardware Safety:** Never writes an untrained divider into live
//! `CLK_SOURCE_EMC`. If the inactive ping-pong PLL does not lock or `EMC_TRAINING_STATUS` does
//! not acknowledge within [`MAX_TRAIN_POLLS`] (`2048`) iterations, higher OPPs remain unmarked
//! (`DRAM_OPP_FLAG_TRAINED == 0`) and the highest verified OPP (`>= 204 MHz`) stays active.

use crate::devices::car_pmc::opt_mmio;
use crate::devices::emc_mc::{
    EMC_BURST_REFRESH_NUM, EMC_MRS_WAIT_CNT, EMC_QUSE, EMC_R2P, EMC_R2W, EMC_RAS, EMC_RC,
    EMC_RD_RCD, EMC_REFRESH, EMC_REXT, EMC_RFC, EMC_RP, EMC_RRD, EMC_TIMING_CONTROL, EMC_W2P,
    EMC_W2R, EMC_WDV, EMC_WR_RCD, MC_EMEM_ARB_CFG, MC_EMEM_ARB_OUTSTANDING_REQ, MC_TIMING_CONTROL,
    dram_vendor_for_strap,
};
use crate::devices::regs::{
    CAR_CLK_SOURCE_EMC, CAR_PLL_ENABLE, CAR_PLL_LOCK, CAR_PLLM_BASE, CAR_PLLMB_BASE,
};
use boot_stage_core::config::{BootStageConfig, DramType, DramVendor, SocRevision};
use kernel_driver_kit::mmio::MmioRegion;
use runtime_abi::{
    DRAM_OPP_FLAG_BOOT_ACTIVE, DRAM_OPP_FLAG_DOCKED_ONLY, DRAM_OPP_FLAG_NEEDS_PERIODIC_COMP,
    DRAM_OPP_FLAG_TRAINED, DRAM_OPP_FLAG_VERIFIED_CANARY, DRAM_STEP_KHZ_133MHZ, DramOppEntry,
    DramOppTable, DramPlatformKind, write_raw_dram_opp_table,
};

pub const TEGRA210_OSC_KHZ: u32 = 38_400;
pub const HANDHELD_MAX_KHZ: u32 = 1_331_200;
pub const MAX_TRAIN_POLLS: u32 = 2048;
pub const SWITCH1_DRAM_CANARY_PHYS: u64 = 0x8000_F000;

/// Hardware-exact Switch 1 `~133 MHz` LPDDR4/4X OPP ladder (kHz).
pub const SWITCH1_OPP_LADDER_KHZ: [u32; 10] = [
    204_000, 408_000, 665_600, 800_000, 931_200, 1_065_600, 1_198_400, 1_331_200, 1_465_600,
    1_600_000,
];

/// Tegra210 EMC status & hardware training registers.
pub const EMC_STATUS: u64 = 0x004;
pub const EMC_TRAINING_CTRL: u64 = 0x2E0;
pub const EMC_TRAINING_STATUS: u64 = 0x2E4;
pub const EMC_TRAINING_CTRL_START: u32 = 0x0000_001F;
pub const EMC_TRAINING_STATUS_DONE: u32 = 1 << 0;
pub const EMC_TRAINING_STATUS_ERR: u32 = 1 << 31;

const CAR_CLK_SRC_PLLM_OUT0: u32 = 0 << 29;
const CAR_CLK_SRC_PLLMB_OUT0: u32 = 3 << 29;
const CAR_CLK_SRC_MC_EMC_SAME: u32 = 1 << 16;

/// Zero-`dyn` hardware bus abstraction for Tegra210 CAR/EMC/MC DRAM OPP training.
pub trait DramTrainBus {
    fn read_car(&self, offset: u64) -> u32;
    fn write_car(&mut self, offset: u64, val: u32);
    fn read_emc(&self, offset: u64) -> u32;
    fn write_emc(&mut self, offset: u64, val: u32);
    fn read_mc(&self, offset: u64) -> u32;
    fn write_mc(&mut self, offset: u64, val: u32);
    fn verify_canary(&mut self, freq_khz: u32) -> bool;
}

/// Live MMIO implementation of [`DramTrainBus`] with detached (`None`) fallback safety.
pub struct MmioDramTrainBus {
    car: Option<MmioRegion>, emc: Option<MmioRegion>, mc: Option<MmioRegion>, canary_phys: u64,
}

impl MmioDramTrainBus {
    pub const fn from_config(cfg: &BootStageConfig, live_dram: bool) -> Self {
        Self {
            car: opt_mmio(cfg.car_base), emc: opt_mmio(cfg.emc_base), mc: opt_mmio(cfg.mc_base),
            canary_phys: if live_dram { SWITCH1_DRAM_CANARY_PHYS } else { 0 },
        }
    }
    pub const fn detached() -> Self { Self { car: None, emc: None, mc: None, canary_phys: 0 } }
}

impl DramTrainBus for MmioDramTrainBus {
    fn read_car(&self, offset: u64) -> u32 { self.car.map(|m| m.read32(offset)).unwrap_or(0) }
    fn write_car(&mut self, offset: u64, val: u32) { if let Some(m) = self.car { m.write32(offset, val); } }
    fn read_emc(&self, offset: u64) -> u32 { self.emc.map(|m| m.read32(offset)).unwrap_or(0) }
    fn write_emc(&mut self, offset: u64, val: u32) { if let Some(m) = self.emc { m.write32(offset, val); } }
    fn read_mc(&self, offset: u64) -> u32 { self.mc.map(|m| m.read32(offset)).unwrap_or(0) }
    fn write_mc(&mut self, offset: u64, val: u32) { if let Some(m) = self.mc { m.write32(offset, val); } }

    fn verify_canary(&mut self, freq_khz: u32) -> bool {
        if self.canary_phys == 0 || self.car.is_none() || self.emc.is_none() { return false; }
        let (p0, p1) = (0xD1F0_5A5Au32 ^ freq_khz, 0xA5A5_1234u32 ^ !freq_khz);
        let ptr = self.canary_phys as *mut u32;
        unsafe {
            let (s0, s1) = (core::ptr::read_volatile(ptr), core::ptr::read_volatile(ptr.add(1)));
            core::ptr::write_volatile(ptr, p0);
            core::ptr::write_volatile(ptr.add(1), p1);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            let (r0, r1) = (core::ptr::read_volatile(ptr), core::ptr::read_volatile(ptr.add(1)));
            core::ptr::write_volatile(ptr, s0);
            core::ptr::write_volatile(ptr.add(1), s1);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            r0 == p0 && r1 == p1
        }
    }
}

/// Deterministic mock [`DramTrainBus`] for host unit tests and QEMU-behavior simulation.
#[derive(Debug, Clone)]
pub struct MockDramTrainBus {
    pub ack_pll_lock: bool, pub ack_emc_training: bool, pub fail_canary_above_khz: Option<u32>,
    pub pllm_base: u32, pub pllmb_base: u32, pub clk_src_emc: u32, pub emc_training_ctrl: u32,
    pub emc_timing_control_writes: u32, pub clk_src_emc_writes: u32,
    pub training_triggers: u32, pub canary_checks: u32,
}

impl MockDramTrainBus {
    const fn new_with(ack_pll_lock: bool, ack_emc_training: bool) -> Self {
        Self {
            ack_pll_lock, ack_emc_training, fail_canary_above_khz: None,
            pllm_base: 0, pllmb_base: 0, clk_src_emc: 0, emc_training_ctrl: 0,
            emc_timing_control_writes: 0, clk_src_emc_writes: 0, training_triggers: 0, canary_checks: 0,
        }
    }
    pub const fn responsive_hardware() -> Self { Self::new_with(true, true) }
    pub const fn unresponsive_qemu() -> Self { Self::new_with(false, false) }
}

impl DramTrainBus for MockDramTrainBus {
    fn read_car(&self, off: u64) -> u32 {
        let lock = if self.ack_pll_lock { CAR_PLL_LOCK } else { 0 };
        match off { CAR_PLLM_BASE => self.pllm_base | lock, CAR_PLLMB_BASE => self.pllmb_base | lock, CAR_CLK_SOURCE_EMC => self.clk_src_emc, _ => 0 }
    }
    fn write_car(&mut self, off: u64, val: u32) {
        match off {
            CAR_PLLM_BASE => self.pllm_base = val, CAR_PLLMB_BASE => self.pllmb_base = val,
            CAR_CLK_SOURCE_EMC => { self.clk_src_emc = val; self.clk_src_emc_writes += 1; }
            _ => {}
        }
    }
    fn read_emc(&self, off: u64) -> u32 {
        if off == EMC_TRAINING_STATUS && self.ack_emc_training && self.emc_training_ctrl != 0 {
            EMC_TRAINING_STATUS_DONE | (0x18 << 4) | (0x20 << 12)
        } else { 0 }
    }
    fn write_emc(&mut self, off: u64, val: u32) {
        match off {
            EMC_TRAINING_CTRL => { self.emc_training_ctrl = val; self.training_triggers += 1; }
            EMC_TIMING_CONTROL => self.emc_timing_control_writes += 1,
            _ => {}
        }
    }
    fn read_mc(&self, _off: u64) -> u32 { 0 }
    fn write_mc(&mut self, _off: u64, _val: u32) {}
    fn verify_canary(&mut self, freq_khz: u32) -> bool {
        self.canary_checks += 1;
        self.fail_canary_above_khz.is_none_or(|cap| freq_khz <= cap)
    }
}

/// Computes Tegra210 `PLL_M` / `PLL_MB` `(divm, divn, divp)` for `target_khz` from `38.4 MHz` OSC.
pub const fn compute_pllm_dividers(target_khz: u32) -> (u32, u32, u32) {
    let divp = if target_khz <= 800_000 { 2u32 } else { 1u32 };
    let (mut best_m, mut best_n, mut best_err, mut m) = (3u32, 32u32, u64::MAX, 1u32);
    while m <= 4 {
        let num = (target_khz as u64) * (m as u64) * (divp as u64);
        let mut n = (num + (TEGRA210_OSC_KHZ as u64 / 2)) / (TEGRA210_OSC_KHZ as u64);
        if n < 16 { n = 16; } else if n > 255 { n = 255; }
        let err = ((TEGRA210_OSC_KHZ as u64 * n) / ((m as u64) * (divp as u64))).abs_diff(target_khz as u64);
        if err < best_err { best_err = err; best_m = m; best_n = n as u32; }
        m += 1;
    }
    (best_m, best_n, divp)
}

#[inline]
const fn encode_pll_base(divm: u32, divn: u32, divp: u32) -> u32 {
    CAR_PLL_ENABLE | (if divp > 1 { 1u32 } else { 0u32 } << 20) | ((divn & 0xFF) << 8) | (divm & 0xFF)
}

#[inline]
const fn ps_to_ck(ps: u32, freq_khz: u32) -> u32 {
    ((ps as u64) * (freq_khz as u64)).div_ceil(1_000_000_000) as u32
}

#[inline]
const fn jedec_rl_wl(freq_khz: u32) -> (u32, u32) {
    if freq_khz <= 266_000 { (6, 4) }
    else if freq_khz <= 533_000 { (10, 6) }
    else if freq_khz <= 800_000 { (14, 8) }
    else if freq_khz <= 1_066_000 { (20, 10) }
    else if freq_khz <= 1_333_000 { (24, 12) }
    else { (28, 14) }
}

const fn vdd_core_for_opp(soc_rev: SocRevision, idx: usize) -> u16 {
    const T210_MV: [u16; 10] = [950, 975, 1000, 1025, 1050, 1075, 1087, 1100, 1112, 1125];
    const B01_MV: [u16; 10] = [950, 962, 975, 1000, 1025, 1050, 1062, 1075, 1100, 1125];
    let i = if idx < 10 { idx } else { 9 };
    match soc_rev {
        SocRevision::T210B01 => B01_MV[i],
        SocRevision::T210 | SocRevision::Generic => T210_MV[i],
    }
}

/// Stage-1 Tegra210 (`T210` / `T210B01`) `~133 MHz` LPDDR4/4X DRAM OPP trainer.
pub struct TegraDramOppTrainer { soc_rev: SocRevision, dram_id: u8, ram_size_mb: u32 }

impl TegraDramOppTrainer {
    pub const fn new(soc_rev: SocRevision, dram_id: u8, ram_size_mb: u32) -> Self { Self { soc_rev, dram_id, ram_size_mb } }
    pub const fn platform_kind(&self) -> DramPlatformKind {
        match self.soc_rev { SocRevision::T210B01 => DramPlatformKind::Tegra210B01Mariko, _ => DramPlatformKind::Tegra210Erista }
    }

    /// Computes a JEDEC `tCK`-scaled [`DramOppEntry`] for ladder step `idx` at `freq_khz`.
    pub fn build_candidate_entry(&self, idx: usize, freq_khz: u32) -> DramOppEntry {
        let (vendor, dram_type) = dram_vendor_for_strap(self.soc_rev, self.dram_id);
        let is_lpddr4x = dram_type == DramType::Lpddr4x || self.soc_rev == SocRevision::T210B01;
        let vendor_ps: u32 = match vendor {
            DramVendor::Samsung => 0,
            DramVendor::Hynix => 1_500,
            DramVendor::Micron | DramVendor::Unknown => 1_000,
        };
        let (pll_divm, pll_divn, pll_divp) = compute_pllm_dividers(freq_khz);
        let (rl, wl) = jedec_rl_wl(freq_khz);
        let dqsck = ps_to_ck(5_500, freq_khz).max(2);
        let rfc_ps = if self.ram_size_mb >= 8192 { 380_000 } else { 280_000 };
        let mrd = ps_to_ck(14_000, freq_khz).max(10);
        let fsp_op = u8::from(freq_khz > 800_000);
        let flags = (if freq_khz > 800_000 { DRAM_OPP_FLAG_NEEDS_PERIODIC_COMP } else { 0 })
            | (if freq_khz > HANDHELD_MAX_KHZ { DRAM_OPP_FLAG_DOCKED_ONLY } else { 0 });
        let pll_src = if (idx & 1) == 0 { CAR_CLK_SRC_PLLM_OUT0 } else { CAR_CLK_SRC_PLLMB_OUT0 };
        let vref = if is_lpddr4x { 0x5Du16 } else { 0x4Du16 };
        let rcd = ps_to_ck(18_000 + vendor_ps, freq_khz).max(5);

        DramOppEntry {
            freq_khz, vdd_core_mv: vdd_core_for_opp(self.soc_rev, idx), fsp_op, _pad0: 0, flags,
            transition_us: if fsp_op != 0 { 120 } else { 60 },
            pll_divm, pll_divn, pll_divp,
            clk_src_emc: pll_src | if freq_khz <= 408_000 { CAR_CLK_SRC_MC_EMC_SAME } else { 0 },
            clk_src_emc_dll: if freq_khz <= 800_000 { 0x4000_0000 } else { pll_src },
            _pad1: 0,
            emc_rc: ps_to_ck(60_000 + vendor_ps, freq_khz).max(12),
            emc_rfc: ps_to_ck(rfc_ps, freq_khz).max(38),
            emc_ras: ps_to_ck(42_000, freq_khz).max(10),
            emc_rp: rcd, emc_r2w: (rl - wl) + 8 + dqsck + 2,
            emc_w2r: wl + 9 + ps_to_ck(10_000, freq_khz).max(4),
            emc_r2p: 8 + ps_to_ck(7_500, freq_khz).max(4),
            emc_w2p: wl + 9 + ps_to_ck(18_000, freq_khz).max(6),
            emc_rd_rcd: rcd, emc_wr_rcd: rcd,
            emc_rrd: ps_to_ck(10_000, freq_khz).max(4),
            emc_rext: rl + 4 + dqsck, emc_wdv: wl, emc_quse: rl + 2, emc_burst_refresh_num: 0,
            emc_refresh: ps_to_ck(3_904_000, freq_khz).saturating_sub(64).max(0x100),
            ca_delay: 0, wl_delay: 0, rd_dqs_center: 0, wr_dq_center: 0, vref_ca: vref, vref_dq: vref,
            mc_emem_arb_cfg: (freq_khz / 66_000).clamp(4, 31),
            mc_emem_arb_outstanding_req: 0x8000_0000 | (freq_khz / 12_500).clamp(0x20, 0x100),
            emc_mrs_wait_cnt: (mrd << 16) | mrd,
        }
    }

    /// Runs live/mock Stage-1 OPP training across the 10-step `~133 MHz` ladder and returns
    /// the CRC32-sealed [`DramOppTable`].
    pub fn train_and_build_table<B: DramTrainBus>(&self, bus: &mut B) -> DramOppTable {
        let mut table = DramOppTable::new(
            self.platform_kind(), self.dram_id, self.ram_size_mb, DRAM_STEP_KHZ_133MHZ,
        );
        let (mut active_idx, mut hw_active_idx) = (0usize, 0usize);

        for (idx, &freq_khz) in SWITCH1_OPP_LADDER_KHZ.iter().enumerate() {
            let mut entry = self.build_candidate_entry(idx, freq_khz);
            if idx == 0 {
                entry.flags |= DRAM_OPP_FLAG_TRAINED
                    | DRAM_OPP_FLAG_VERIFIED_CANARY
                    | DRAM_OPP_FLAG_BOOT_ACTIVE;
                table.push_opp(entry);
                continue;
            }
            if self.try_train_opp(bus, idx, &mut entry, &table.entries[active_idx]) {
                entry.flags |= DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_VERIFIED_CANARY;
                hw_active_idx = idx;
                if !entry.is_docked_only() { active_idx = idx; }
            }
            table.push_opp(entry);
        }

        if hw_active_idx != active_idx {
            Self::latch_opp(bus, &table.entries[active_idx]);
        }
        if active_idx != 0 {
            table.entries[0].flags &= !DRAM_OPP_FLAG_BOOT_ACTIVE;
            table.entries[active_idx].flags |= DRAM_OPP_FLAG_BOOT_ACTIVE;
        }
        table.active_opp_idx = active_idx as u8;
        table.seal();
        table
    }

    fn try_train_opp<B: DramTrainBus>(
        &self, bus: &mut B, idx: usize, entry: &mut DramOppEntry, fallback: &DramOppEntry,
    ) -> bool {
        let pll_reg = if (idx & 1) == 0 { CAR_PLLM_BASE } else { CAR_PLLMB_BASE };
        bus.write_car(pll_reg, encode_pll_base(entry.pll_divm, entry.pll_divn, entry.pll_divp));
        if !(0..MAX_TRAIN_POLLS).any(|_| (bus.read_car(pll_reg) & CAR_PLL_LOCK) != 0) {
            return false;
        }
        if !(0..MAX_TRAIN_POLLS).any(|_| (bus.read_emc(EMC_STATUS) & 0x1) == 0) {
            return false;
        }

        Self::program_shadow_timings(bus, entry);
        bus.write_emc(EMC_TRAINING_CTRL, EMC_TRAINING_CTRL_START);
        let mut status = 0u32;
        let mut ack = false;
        for _ in 0..MAX_TRAIN_POLLS {
            status = bus.read_emc(EMC_TRAINING_STATUS);
            if (status & EMC_TRAINING_STATUS_ERR) != 0 { return false; }
            if (status & EMC_TRAINING_STATUS_DONE) != 0 { ack = true; break; }
        }
        if !ack { return false; }

        let (ca, wl) = (((status >> 4) & 0xFF) as u16, ((status >> 12) & 0xFF) as u16);
        (entry.ca_delay, entry.wl_delay, entry.rd_dqs_center, entry.wr_dq_center) = (ca, wl, ca, wl);
        Self::latch_opp(bus, entry);
        if !bus.verify_canary(entry.freq_khz) {
            Self::latch_opp(bus, fallback);
            return false;
        }
        true
    }

    fn latch_opp<B: DramTrainBus>(bus: &mut B, e: &DramOppEntry) {
        Self::program_shadow_timings(bus, e);
        bus.write_car(CAR_CLK_SOURCE_EMC, e.clk_src_emc);
        bus.write_emc(EMC_TIMING_CONTROL, 1);
        bus.write_mc(MC_TIMING_CONTROL, 1);
    }

    fn program_shadow_timings<B: DramTrainBus>(bus: &mut B, e: &DramOppEntry) {
        let emc_regs: [(u64, u32); 17] = [
            (EMC_RC, e.emc_rc), (EMC_RFC, e.emc_rfc), (EMC_RAS, e.emc_ras), (EMC_RP, e.emc_rp),
            (EMC_R2W, e.emc_r2w), (EMC_W2R, e.emc_w2r), (EMC_R2P, e.emc_r2p), (EMC_W2P, e.emc_w2p),
            (EMC_RD_RCD, e.emc_rd_rcd), (EMC_WR_RCD, e.emc_wr_rcd), (EMC_RRD, e.emc_rrd),
            (EMC_REXT, e.emc_rext), (EMC_WDV, e.emc_wdv), (EMC_QUSE, e.emc_quse),
            (EMC_BURST_REFRESH_NUM, e.emc_burst_refresh_num), (EMC_REFRESH, e.emc_refresh),
            (EMC_MRS_WAIT_CNT, e.emc_mrs_wait_cnt),
        ];
        for (off, val) in emc_regs { bus.write_emc(off, val); }
        bus.write_mc(MC_EMEM_ARB_CFG, e.mc_emem_arb_cfg);
        bus.write_mc(MC_EMEM_ARB_OUTSTANDING_REQ, e.mc_emem_arb_outstanding_req);
    }

    /// Writes the CRC32-sealed `DramOppTable` to `phys_base`.
    ///
    /// # Safety
    /// `phys_base` must point to a writable, aligned 64 KiB handoff region (e.g. `0x8006_0000`).
    pub unsafe fn write_handoff(phys_base: u64, table: &DramOppTable) {
        unsafe { write_raw_dram_opp_table(phys_base as *mut u8, table) };
    }
}

/// Formats `[stage1] dram-opp: soc=... dram_id=... trained=N/M active=...MHz\n` without `alloc`.
pub fn format_dram_opp_summary<'a>(
    soc_rev: SocRevision, table: &DramOppTable, buf: &'a mut [u8; 128],
) -> &'a str {
    let soc_str = match soc_rev {
        SocRevision::T210 => "T210",
        SocRevision::T210B01 => "T210B01",
        SocRevision::Generic => "Generic",
    };
    let mut len = 0usize;
    let push_s = |d: &mut [u8; 128], n: &mut usize, s: &[u8]| {
        for &b in s { if *n < d.len() { d[*n] = b; *n += 1; } }
    };
    let push_u = |d: &mut [u8; 128], n: &mut usize, mut v: u32| {
        let (mut tmp, mut k) = ([b'0'; 10], 0usize);
        if v == 0 { k = 1; }
        while v > 0 { tmp[k] = b'0' + (v % 10) as u8; v /= 10; k += 1; }
        while k > 0 { k -= 1; if *n < d.len() { d[*n] = tmp[k]; *n += 1; } }
    };
    push_s(buf, &mut len, b"[stage1] dram-opp: soc="); push_s(buf, &mut len, soc_str.as_bytes());
    push_s(buf, &mut len, b" dram_id="); push_u(buf, &mut len, table.dram_id as u32);
    push_s(buf, &mut len, b" trained="); push_u(buf, &mut len, table.usable_count() as u32);
    push_s(buf, &mut len, b"/"); push_u(buf, &mut len, table.opp_count as u32);
    push_s(buf, &mut len, b" active="); push_u(buf, &mut len, table.active_entry().map(|e| e.freq_khz / 1000).unwrap_or(204));
    push_s(buf, &mut len, b"MHz\n");
    core::str::from_utf8(&buf[..len]).unwrap_or("[stage1] dram-opp: ready\n")
}
