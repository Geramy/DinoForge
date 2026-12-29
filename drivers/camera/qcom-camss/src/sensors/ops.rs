use super::types::*;
use crate::cci::{CciController};
use kernel_hal::HalError;

/// Probes a camera sensor's 16-bit chip ID over CCI and returns it.
pub fn probe_sensor_id(
    cci: &CciController,
    desc: &SensorDescriptor,
) -> Result<u16, HalError> {
    cci.read_reg16_u16(desc.cci_master, desc.i2c_addr_7bit, desc.chip_id_reg)
}

/// Writes sensor init sequence and resolution/binning mode registers (stream stays off).
pub fn init_sensor(
    cci: &CciController,
    desc: &SensorDescriptor,
    mode_id: SensorModeId,
) -> Result<SensorModeDesc, HalError> {
    let mode = desc.find_mode(mode_id).ok_or(HalError::Unsupported)?;
    // Ensure stream is halted before reprogramming PLL/geometry
    cci.write_reg16_u8(desc.cci_master, desc.i2c_addr_7bit, desc.stream_ctrl_reg, 0x00)?;

    for rw in desc.init_seq {
        cci.write_reg16_u8(desc.cci_master, desc.i2c_addr_7bit, rw.reg, rw.val)?;
    }
    for rw in mode.reg_seq {
        cci.write_reg16_u8(desc.cci_master, desc.i2c_addr_7bit, rw.reg, rw.val)?;
    }
    cci.write_reg16_u16(
        desc.cci_master,
        desc.i2c_addr_7bit,
        desc.frame_length_reg,
        mode.frame_length_lines,
    )?;

    // In Macro mode on Rear Ultrawide, preset VCM to close-range macro position (~820/1023)
    if mode_id == SensorModeId::Macro && desc.vcm_i2c_addr_7bit.is_some() {
        let _ = set_vcm_focus(cci, desc, 820);
    }
    Ok(mode)
}

/// Enables or disables MIPI CSI-2 sensor streaming (`STREAM_CTRL` register `0x0100`).
pub fn set_streaming(
    cci: &CciController,
    desc: &SensorDescriptor,
    enable: bool,
) -> Result<(), HalError> {
    cci.write_reg16_u8(
        desc.cci_master,
        desc.i2c_addr_7bit,
        desc.stream_ctrl_reg,
        if enable { 0x01 } else { 0x00 },
    )
}

/// Atomically programs exposure time (`exposure_us`) and ISO gain (`iso_x100`, where `100 == ISO 100`)
/// using the sensor's group-parameter hold (`0x0104`).
pub fn set_exposure_and_gain(
    cci: &CciController,
    desc: &SensorDescriptor,
    mode: &SensorModeDesc,
    exposure_us: u32,
    iso_x100: u32,
) -> Result<ExposureApplied, HalError> {
    if exposure_us == 0 || iso_x100 == 0 || mode.line_length_pck == 0 {
        return Err(HalError::InvalidAlignment);
    }
    // lines = exposure_us * pixel_clock_khz / (line_length_pck * 1000)
    let lines = ((exposure_us as u64) * (mode.pixel_clock_khz as u64))
        / ((mode.line_length_pck as u64) * 1000);
    let coarse_lines = lines.clamp(4, 0xFFF0) as u16;
    let vts = mode.frame_length_lines.max(coarse_lines.saturating_add(16));

    // Split ISO into analog gain (1x..16x) and digital gain (1x..4x, Q8.8)
    let gain_x256 = ((iso_x100 as u64) * 256 / 100).clamp(256, 64 * 256);
    let analog_x256 = gain_x256.min(16 * 256);
    // SMIA analog gain code: reg = 1024 - 1024 / (analog_x256 / 256) = 1024 - 262144 / analog_x256
    let analog_reg = (1024u64.saturating_sub(262_144 / analog_x256)).min(960) as u16;
    let digital_q8 = ((gain_x256 * 256) / analog_x256).clamp(256, 1024) as u16;

    // Group hold ON -> write VTS, coarse integration, analog gain, digital gain -> Group hold OFF
    cci.write_reg16_u8(desc.cci_master, desc.i2c_addr_7bit, desc.group_hold_reg, 0x01)?;
    cci.write_reg16_u16(desc.cci_master, desc.i2c_addr_7bit, desc.frame_length_reg, vts)?;
    cci.write_reg16_u16(
        desc.cci_master,
        desc.i2c_addr_7bit,
        desc.coarse_integ_reg,
        coarse_lines,
    )?;
    cci.write_reg16_u16(
        desc.cci_master,
        desc.i2c_addr_7bit,
        desc.analog_gain_reg,
        analog_reg,
    )?;
    cci.write_reg16_u16(
        desc.cci_master,
        desc.i2c_addr_7bit,
        desc.digital_gain_reg,
        digital_q8,
    )?;
    cci.write_reg16_u8(desc.cci_master, desc.i2c_addr_7bit, desc.group_hold_reg, 0x00)?;

    Ok(ExposureApplied {
        coarse_integ_lines: coarse_lines,
        frame_length_lines: vts,
        analog_gain_reg: analog_reg,
        digital_gain_reg: digital_q8,
    })
}

/// Commands the 10-bit Voice-Coil Motor (VCM) autofocus actuator (`0` = infinity, `1023` = macro).
pub fn set_vcm_focus(
    cci: &CciController,
    desc: &SensorDescriptor,
    position_10bit: u16,
) -> Result<(), HalError> {
    let vcm_addr = desc.vcm_i2c_addr_7bit.ok_or(HalError::Unsupported)?;
    if position_10bit > 1023 {
        return Err(HalError::InvalidAlignment);
    }
    // DW9800 / AK7375 standard 10-bit DAC layout: reg 0x03 = MSB[9:8], reg 0x04 = LSB[7:0]
    let msb = ((position_10bit >> 8) & 0x03) as u8;
    let lsb = (position_10bit & 0xFF) as u8;
    cci.write_reg8_u8(desc.cci_master, vcm_addr, 0x02, 0x02)?; // Active ringing-control mode
    cci.write_reg8_u8(desc.cci_master, vcm_addr, 0x03, msb)?;
    cci.write_reg8_u8(desc.cci_master, vcm_addr, 0x04, lsb)?;
    Ok(())
}

/// Configures the 2-axis Optical Image Stabilization (OIS) Hall/gyro actuator (Sony LYT-710 Rear Main).
pub fn set_ois_mode(
    cci: &CciController,
    desc: &SensorDescriptor,
    mode: OisMode,
    target_x: i16,
    target_y: i16,
) -> Result<(), HalError> {
    let ois_addr = desc.ois_i2c_addr_7bit.ok_or(HalError::Unsupported)?;
    // Program OIS mode register (0x0000), servo enable (0x0001), and manual X/Y shift (0x0002/0x0004)
    cci.write_reg16_u8(desc.cci_master, ois_addr, 0x0000, mode as u8)?;
    let servo_en = if mode == OisMode::Off { 0x00 } else { 0x01 };
    cci.write_reg16_u8(desc.cci_master, ois_addr, 0x0001, servo_en)?;
    if mode == OisMode::ManualShift {
        cci.write_reg16_u16(desc.cci_master, ois_addr, 0x0002, target_x as u16)?;
        cci.write_reg16_u16(desc.cci_master, ois_addr, 0x0004, target_y as u16)?;
    }
    Ok(())
}

// ============================================================================
// Synchronized Dual-Back Camera Fusion Session (`DualBackCameraSession`)
// ============================================================================

