use super::regs::*;
use super::CciController;
use kernel_hal::HalError;

impl CciController {
    /// Writes a burst of bytes starting at a 16-bit big-endian sensor register address.
    pub fn write_reg16_burst(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
        data: &[u8],
    ) -> Result<(), HalError> {
        if data.is_empty() || data.len() > CCI_MAX_BURST_BYTES {
            return Err(HalError::InvalidAlignment);
        }
        let mut payload = [0u8; CCI_MAX_BURST_BYTES + 2];
        payload[0] = (reg >> 8) as u8;
        payload[1] = (reg & 0xFF) as u8;
        payload[2..2 + data.len()].copy_from_slice(data);

        let mut write_words = [0u32; 10];
        let nw = Self::pack_write_words(&payload[..2 + data.len()], false, &mut write_words)?;

        let mut cmd_buf = [0u32; 12];
        cmd_buf[0] = Self::pack_set_param_cmd(slave_7bit, 2);
        cmd_buf[1..1 + nw].copy_from_slice(&write_words[..nw]);
        cmd_buf[1 + nw] = Self::pack_report_cmd(1);

        self.execute_queue(master, CciQueue::Queue0, &cmd_buf[..nw + 2], false)
    }

    /// Writes a single byte to a 16-bit big-endian sensor register.
    pub fn write_reg16_u8(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
        val: u8,
    ) -> Result<(), HalError> {
        self.write_reg16_burst(master, slave_7bit, reg, &[val])
    }

    /// Writes a 16-bit big-endian value to a 16-bit big-endian sensor register.
    pub fn write_reg16_u16(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
        val: u16,
    ) -> Result<(), HalError> {
        self.write_reg16_burst(master, slave_7bit, reg, &val.to_be_bytes())
    }

    /// Writes a single byte to an 8-bit register (e.g., VCM AF / OIS actuator I2C slave).
    pub fn write_reg8_u8(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u8,
        val: u8,
    ) -> Result<(), HalError> {
        let mut write_words = [0u32; 10];
        let nw = Self::pack_write_words(&[reg, val], false, &mut write_words)?;
        let mut cmd_buf = [0u32; 12];
        cmd_buf[0] = Self::pack_set_param_cmd(slave_7bit, 2);
        cmd_buf[1..1 + nw].copy_from_slice(&write_words[..nw]);
        cmd_buf[1 + nw] = Self::pack_report_cmd(2);
        self.execute_queue(master, CciQueue::Queue0, &cmd_buf[..nw + 2], false)
    }

    /// Reads `out.len()` bytes from a 16-bit big-endian sensor register via repeated-START.
    pub fn read_reg16_burst(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
        out: &mut [u8],
    ) -> Result<(), HalError> {
        if out.is_empty() || out.len() > CCI_MAX_BURST_BYTES {
            return Err(HalError::InvalidAlignment);
        }
        let addr_bytes = [(reg >> 8) as u8, (reg & 0xFF) as u8];
        let mut addr_words = [0u32; 10];
        let nw = Self::pack_write_words(&addr_bytes, true, &mut addr_words)?;

        let mut cmd_buf = [0u32; 14];
        cmd_buf[0] = Self::pack_set_param_cmd(slave_7bit, 2);
        cmd_buf[1..1 + nw].copy_from_slice(&addr_words[..nw]);
        cmd_buf[1 + nw] = Self::pack_read_cmd(out.len());
        cmd_buf[2 + nw] = Self::pack_report_cmd(3);

        self.execute_queue(master, CciQueue::Queue0, &cmd_buf[..nw + 3], true)?;

        // Drain the hardware 32-bit read FIFO
        let read_data_reg = Self::master_base(master) + 0x18;
        let mut pos = 0usize;
        while pos < out.len() {
            let word = self.regs.read32(read_data_reg);
            let take = (out.len() - pos).min(4);
            for i in 0..take {
                out[pos + i] = ((word >> (i * 8)) & 0xFF) as u8;
            }
            pos += take;
        }
        Ok(())
    }

    /// Reads a single byte from a 16-bit big-endian sensor register.
    pub fn read_reg16_u8(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
    ) -> Result<u8, HalError> {
        let mut buf = [0u8; 1];
        self.read_reg16_burst(master, slave_7bit, reg, &mut buf)?;
        Ok(buf[0])
    }

    /// Reads a 16-bit big-endian value from a 16-bit big-endian sensor register.
    pub fn read_reg16_u16(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
    ) -> Result<u16, HalError> {
        let mut buf = [0u8; 2];
        self.read_reg16_burst(master, slave_7bit, reg, &mut buf)?;
        Ok(u16::from_be_bytes(buf))
    }

    /// Reads a single byte from an 8-bit register (e.g., VCM / OIS status).
    pub fn read_reg8_u8(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u8,
    ) -> Result<u8, HalError> {
        let mut addr_words = [0u32; 10];
        let nw = Self::pack_write_words(&[reg], true, &mut addr_words)?;
        let mut cmd_buf = [0u32; 14];
        cmd_buf[0] = Self::pack_set_param_cmd(slave_7bit, 2);
        cmd_buf[1..1 + nw].copy_from_slice(&addr_words[..nw]);
        cmd_buf[1 + nw] = Self::pack_read_cmd(1);
        cmd_buf[2 + nw] = Self::pack_report_cmd(4);
        self.execute_queue(master, CciQueue::Queue0, &cmd_buf[..nw + 3], true)?;
        let word = self.regs.read32(Self::master_base(master) + 0x18);
        Ok((word & 0xFF) as u8)
    }

    /// Emits a hardware CCI sync event on `(master, queue)` to align dual-back camera stream-on.
    pub fn emit_sync_trigger(&self, master: CciMaster, queue: CciQueue) -> Result<(), HalError> {
        let cmds = [Self::pack_trig_event_cmd(0), Self::pack_report_cmd(0x10)];
        self.execute_queue(master, queue, &cmds, false)
    }
}
