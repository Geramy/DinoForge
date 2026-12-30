
/// Real AMD SMU MP1 SMN register addresses (Strix Halo / Rembrandt / Phoenix).
pub const MP1_SMN_C2PMSG_66: u32 = 0x03B1_0528;
pub const MP1_SMN_C2PMSG_82: u32 = 0x03B1_05A4;
pub const MP1_SMN_C2PMSG_90: u32 = 0x03B1_0598;

/// Relative BAR MMIO offsets when the MP1 C2P mailbox aperture is mapped.
pub const SMU_BAR_MSG_OFF: u64 = 0x00;
pub const SMU_BAR_PARAM_OFF: u64 = 0x04;
pub const SMU_BAR_RESP_OFF: u64 = 0x08;
pub const SMU_RESP_OK: u32 = 0x01;

/// Real AMD SMU MP1 C2P power-limit opcodes (parameter in milliwatts).
pub const SMU_MSG_SET_STAPM_LIMIT: u32 = 0x14;
pub const SMU_MSG_SET_FAST_LIMIT: u32 = 0x15;
pub const SMU_MSG_SET_SLOW_LIMIT: u32 = 0x16;

/// Real AMD SMU MP1 C2P multi-domain DVFS opcodes (parameter in MHz or CPPC perf level).
pub const SMU_MSG_SET_SOFT_MAX_GFXCLK: u32 = 0x20;
pub const SMU_MSG_SET_HARD_MIN_FCLK_BY_FREQ: u32 = 0x24;
pub const SMU_MSG_SET_CPPC_PERF_TARGET: u32 = 0x3A;

/// AMD Strix Halo frequency bounds (kHz).
pub const AMD_CPU_MIN_KHZ: u32 = 1_400_000;
pub const AMD_CPU_MAX_KHZ: u32 = 5_100_000;
pub const AMD_DRAM_MIN_KHZ: u32 = 1_600_000;
pub const AMD_DRAM_MAX_KHZ: u32 = 4_266_000;
pub const AMD_GPU_MIN_KHZ: u32 = 400_000;
pub const AMD_GPU_MAX_KHZ: u32 = 2_900_000;

/// Standard ACPI Embedded Controller (EC) I/O ports, status bits, and commands.
pub const EC_PORT_DATA: u16 = 0x62;
pub const EC_PORT_SC: u16 = 0x66;
pub const EC_SC_OBF: u8 = 0x01;
pub const EC_SC_IBF: u8 = 0x02;
pub const EC_CMD_READ: u8 = 0x80;
pub const EC_CMD_WRITE: u8 = 0x81;

/// Relative MMIO offsets for memory-mapped EC data/status/command registers alongside the SMU BAR.
pub const EC_MMIO_DATA_OFF: u64 = 0x20;
pub const EC_MMIO_SC_OFF: u64 = 0x24;

/// ACPI EC address-space offsets for fan PWM duty, USB-PD charger limit, and backlight.
pub const EC_ADDR_FAN_DUTY: u8 = 0x40;
pub const EC_ADDR_CHARGE_LIMIT_W: u8 = 0x44;
pub const EC_ADDR_CHARGE_ENABLE: u8 = 0x45;
pub const EC_ADDR_BACKLIGHT_LO: u8 = 0x48;
pub const EC_ADDR_BACKLIGHT_HI: u8 = 0x49;

/// AMD Collaborative Processor Performance Control Request MSR (`MSR_AMD_CPPC_REQ`).
pub const MSR_AMD_CPPC_REQ: u32 = 0xC001_02B3;

pub const SMU_TX_LOG_CAP: usize = 32;
pub const EC_TX_LOG_CAP: usize = 32;

/// Encodes `MSR_AMD_CPPC_REQ (0xC001_02B3)` per AMD64 APM Vol. 2:
/// - `[7:0]`   `max_perf`
/// - `[15:8]`  `min_perf`
/// - `[23:16]` `des_perf`
/// - `[31:24]` `epp` (Energy Performance Preference: `0` = max perf, `255` = max power saving)
#[inline]
pub const fn encode_amd_cppc_req(min_perf: u8, max_perf: u8, des_perf: u8, epp: u8) -> u64 {
    ((epp as u64) << 24)
        | ((des_perf as u64) << 16)
        | ((min_perf as u64) << 8)
        | (max_perf as u64)
}

/// Decodes `MSR_AMD_CPPC_REQ` into `(min_perf, max_perf, des_perf, epp)`.
#[inline]
pub const fn decode_amd_cppc_req(val: u64) -> (u8, u8, u8, u8) {
    let max_perf = (val & 0xFF) as u8;
    let min_perf = ((val >> 8) & 0xFF) as u8;
    let des_perf = ((val >> 16) & 0xFF) as u8;
    let epp = ((val >> 24) & 0xFF) as u8;
    (min_perf, max_perf, des_perf, epp)
}

/// Recorded SMU MP1 C2P mailbox command frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SmuC2pTransaction {
    pub opcode: u32,
    pub param: u32,
}

/// Recorded ACPI EC bus command frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcpiEcTransaction {
    pub cmd: u8,
    pub addr: u8,
    pub data: u8,
}

