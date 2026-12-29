use super::{Switch1PayloadConfig, MAX_SWITCH1_PAYLOAD_BYTES};

const TEGRA_IRAM_PAYLOAD_START: u32 = 0x4001_0000;
const TEGRA_IRAM_END: u32 = 0x4004_0000;
const MIN_BPMP_STACK_RESERVE: u32 = 4096;

pub(super) fn validate_iram_placement(
    cfg: &Switch1PayloadConfig<'_>,
    total_size: usize,
) -> Result<u32, &'static str> {
    if total_size > MAX_SWITCH1_PAYLOAD_BYTES {
        return Err("Switch1 BPMP payload exceeds 126 KiB IRAM limit");
    }
    if cfg.iram_entry < TEGRA_IRAM_PAYLOAD_START || cfg.iram_entry >= TEGRA_IRAM_END {
        return Err("Switch1 BPMP entry is outside usable IRAM payload region");
    }
    let size = u32::try_from(total_size).map_err(|_| "Switch1 BPMP payload size overflows u32")?;
    let end = cfg
        .iram_entry
        .checked_add(size)
        .ok_or("Switch1 BPMP payload end overflows u32")?;
    let stack_floor = cfg
        .iram_stack_top
        .checked_sub(MIN_BPMP_STACK_RESERVE)
        .ok_or("Switch1 BPMP stack has no reserve")?;
    if cfg.iram_stack_top > TEGRA_IRAM_END || end > TEGRA_IRAM_END || end > stack_floor {
        return Err("Switch1 BPMP payload overlaps IRAM end or reserved stack");
    }
    Ok(size)
}
