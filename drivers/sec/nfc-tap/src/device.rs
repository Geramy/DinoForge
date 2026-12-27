//! Qualcomm SM7635 QUPv3 GENI I2C Master, NXP SN220 NFC+eSE Hardware Leaf & `NfcController`.

use crate::emv::EmvTapEngine;
use crate::nci::{
    DEFAULT_DISCOVER_MODES, DEFAULT_RF_MAPPINGS, NCI_CONN_STATIC_RF, NCI_GID_RF_MGMT,
    NCI_HEADER_LEN, NCI_MAX_PACKET_LEN, NCI_MAX_PAYLOAD_LEN, NCI_OID_RF_DISCOVER,
    NCI_OID_RF_DISCOVER_MAP, NCI_STATUS_OK, NciMessageType, NciPacket, NfccInitInfo,
    RfDiscoverMapping, RfTechMode,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Probed Qualcomm SM7635 QUPv3 GENI I2C physical base connected to NXP SN220 / SN110T NFC + eSE.
pub const SM7635_QUPV3_NFC_I2C_BASE: u64 = 0x00A9_4000;
/// NXP SN220 / SN110T 7-bit I2C slave address.
pub const NXP_SN220_I2C_ADDR: u8 = 0x28;
/// NXP Manufacturer ID reported in NCI v2.0 `CORE_RESET_NTF`.
pub const NXP_NFCC_MFG_ID: u8 = 0x02;

/// Qualcomm QUPv3 GENI I2C Master register offsets.
pub const GENI_SER_M_CLK_CFG: u64 = 0x048;
pub const GENI_I2C_SCL_COUNTERS: u64 = 0x278;
pub const GENI_I2C_TX_TRANS_LEN: u64 = 0x26C;
pub const GENI_I2C_RX_TRANS_LEN: u64 = 0x270;
pub const GENI_M_CMD0: u64 = 0x600;
pub const GENI_M_IRQ_STATUS: u64 = 0x610;
pub const GENI_M_IRQ_ENABLE: u64 = 0x614;
pub const GENI_M_IRQ_CLEAR: u64 = 0x618;
pub const GENI_TX_FIFON: u64 = 0x700;
pub const GENI_RX_FIFON: u64 = 0x780;
pub const GENI_RX_FIFO_STATUS: u64 = 0x804;

/// QUPv3 GENI I2C `M_CMD0` opcodes (bits `[31:27]`) and slave address shift (bits `[15:9]`).
pub const GENI_I2C_OP_WRITE: u32 = 1 << 27;
pub const GENI_I2C_OP_READ: u32 = 2 << 27;
pub const GENI_I2C_SLAVE_SHIFT: u32 = 9;

/// QUPv3 GENI I2C `M_IRQ_STATUS` bits.
pub const GENI_I2C_IRQ_CMD_DONE: u32 = 1 << 0;
pub const GENI_I2C_IRQ_NACK: u32 = 1 << 10;
pub const GENI_I2C_IRQ_BUS_PROTO: u32 = 1 << 11;
pub const GENI_I2C_IRQ_ARB_LOST: u32 = 1 << 12;
pub const GENI_I2C_IRQ_ERRORS: u32 =
    GENI_I2C_IRQ_NACK | GENI_I2C_IRQ_BUS_PROTO | GENI_I2C_IRQ_ARB_LOST;

/// Static-dispatch I2C bus transport trait (zero `dyn`).
pub trait I2cBus: Sized {
    fn init_i2c(&mut self, fast_mode_plus: bool) -> Result<(), HalError>;
    fn i2c_write(&mut self, addr7: u8, data: &[u8]) -> Result<(), HalError>;
    fn i2c_read(&mut self, addr7: u8, out: &mut [u8]) -> Result<(), HalError>;
}

/// Real Qualcomm SM7635 QUPv3 GENI I2C Master MMIO controller (`0x00A9_4000`).
#[derive(Debug, Clone, Copy)]
pub struct QupGeniI2cMaster {
    regs: Option<MmioRegion>,
    tx_count: u64,
    rx_count: u64,
}

impl QupGeniI2cMaster {
    pub const fn new(mmio_virt: Option<u64>) -> Self {
        Self {
            regs: match mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            tx_count: 0,
            rx_count: 0,
        }
    }

    pub const fn tx_count(&self) -> u64 {
        self.tx_count
    }

    pub const fn rx_count(&self) -> u64 {
        self.rx_count
    }

    fn wait_cmd_done(r: MmioRegion) -> Result<(), HalError> {
        for _ in 0..10_000u32 {
            let irq = r.read32(GENI_M_IRQ_STATUS);
            if (irq & GENI_I2C_IRQ_ERRORS) != 0 {
                r.write32(GENI_M_IRQ_CLEAR, irq);
                return Err(HalError::Unsupported);
            }
            if (irq & GENI_I2C_IRQ_CMD_DONE) != 0 {
                r.write32(GENI_M_IRQ_CLEAR, irq);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    fn wait_rx_word(r: MmioRegion) -> Result<u32, HalError> {
        for _ in 0..10_000u32 {
            let irq = r.read32(GENI_M_IRQ_STATUS);
            if (irq & GENI_I2C_IRQ_ERRORS) != 0 {
                r.write32(GENI_M_IRQ_CLEAR, irq);
                return Err(HalError::Unsupported);
            }
            if (r.read32(GENI_RX_FIFO_STATUS) & 0x1FFF) != 0 {
                return Ok(r.read32(GENI_RX_FIFON));
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }
}

impl I2cBus for QupGeniI2cMaster {
    fn init_i2c(&mut self, fast_mode_plus: bool) -> Result<(), HalError> {
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        // 400 kHz Fast Mode (0x0010_1A28) or 1 MHz Fast-Mode Plus (0x0008_0D14)
        let scl_cfg = if fast_mode_plus {
            0x0008_0D14
        } else {
            0x0010_1A28
        };
        r.write32(GENI_SER_M_CLK_CFG, (1 << 4) | 1);
        r.write32(GENI_I2C_SCL_COUNTERS, scl_cfg);
        r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        r.write32(GENI_M_IRQ_ENABLE, GENI_I2C_IRQ_CMD_DONE | GENI_I2C_IRQ_ERRORS);
        Ok(())
    }

    fn i2c_write(&mut self, addr7: u8, data: &[u8]) -> Result<(), HalError> {
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        if data.is_empty() {
            return Ok(());
        }
        r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        r.write32(GENI_I2C_TX_TRANS_LEN, data.len() as u32);
        let cmd = GENI_I2C_OP_WRITE | (((addr7 & 0x7F) as u32) << GENI_I2C_SLAVE_SHIFT);
        r.write32(GENI_M_CMD0, cmd);
        for chunk in data.chunks(4) {
            let mut word = 0u32;
            for (i, &b) in chunk.iter().enumerate() {
                word |= (b as u32) << (i * 8);
            }
            r.write32(GENI_TX_FIFON, word);
        }
        Self::wait_cmd_done(r)?;
        self.tx_count = self.tx_count.saturating_add(1);
        Ok(())
    }

    fn i2c_read(&mut self, addr7: u8, out: &mut [u8]) -> Result<(), HalError> {
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        if out.is_empty() {
            return Ok(());
        }
        r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        r.write32(GENI_I2C_RX_TRANS_LEN, out.len() as u32);
        let cmd = GENI_I2C_OP_READ | (((addr7 & 0x7F) as u32) << GENI_I2C_SLAVE_SHIFT);
        r.write32(GENI_M_CMD0, cmd);
        let mut pos = 0usize;
        while pos < out.len() {
            let word = Self::wait_rx_word(r)?;
            let take = (out.len() - pos).min(4);
            for i in 0..take {
                out[pos + i] = ((word >> (i * 8)) & 0xFF) as u8;
            }
            pos += take;
        }
        Self::wait_cmd_done(r)?;
        self.rx_count = self.rx_count.saturating_add(1);
        Ok(())
    }
}

/// Silicon-specific CRTP leaf trait for NFC + eSE controllers (zero `dyn`).
pub trait NfcHw: DriverMeta {
    fn hw_power_reset(&mut self) -> Result<(), HalError>;
    fn hw_send_nci(&mut self, pkt: &NciPacket) -> Result<(), HalError>;
    fn hw_recv_nci(&mut self) -> Result<NciPacket, HalError>;
    fn hw_ese_present(&self) -> bool;
}

/// Concrete Qualcomm SM7635 NXP SN220 / SN110T NFC + eSE hardware leaf over QUPv3 I2C (`0x28`).
pub struct NxpSn220Hw<B: I2cBus = QupGeniI2cMaster> {
    pub i2c: B,
    pub i2c_addr: u8,
    pub powered: bool,
    pub ese_present: bool,
}

impl<B: I2cBus> DriverMeta for NxpSn220Hw<B> {
    const NAME: &'static str = "nxp-sn220-nfc";
    const KIND: DriverKind = DriverKind::Security;
}

impl NxpSn220Hw<QupGeniI2cMaster> {
    pub const fn new_sm7635(qup_i2c_mmio_virt: Option<u64>) -> Self {
        Self::with_bus(
            QupGeniI2cMaster::new(qup_i2c_mmio_virt),
            NXP_SN220_I2C_ADDR,
            true,
        )
    }
}

impl<B: I2cBus> NxpSn220Hw<B> {
    pub const fn with_bus(i2c: B, i2c_addr: u8, ese_present: bool) -> Self {
        Self {
            i2c,
            i2c_addr,
            powered: false,
            ese_present,
        }
    }
}

impl<B: I2cBus> NfcHw for NxpSn220Hw<B> {
    fn hw_power_reset(&mut self) -> Result<(), HalError> {
        self.i2c.init_i2c(false)?;
        self.powered = true;
        Ok(())
    }

    fn hw_send_nci(&mut self, pkt: &NciPacket) -> Result<(), HalError> {
        let mut wire = [0u8; NCI_MAX_PACKET_LEN];
        let len = pkt.encode(&mut wire)?;
        self.i2c.i2c_write(self.i2c_addr, &wire[..len])
    }

    fn hw_recv_nci(&mut self) -> Result<NciPacket, HalError> {
        let mut raw = [0u8; NCI_MAX_PACKET_LEN];
        self.i2c
            .i2c_read(self.i2c_addr, &mut raw[..NCI_HEADER_LEN])?;
        let plen = raw[2] as usize;
        if plen > 0 {
            self.i2c
                .i2c_read(self.i2c_addr, &mut raw[NCI_HEADER_LEN..NCI_HEADER_LEN + plen])?;
        }
        NciPacket::decode(&raw[..NCI_HEADER_LEN + plen])
    }

    fn hw_ese_present(&self) -> bool {
        self.ese_present
    }
}

/// Discovery lifecycle state of the NFC controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfcState {
    Uninitialized,
    Initialized,
    Discovering,
}

/// CRTP NFC + eSE Controller combining NCI v2.0 transport and EMV Tap-to-Pay HCE/eSE state machine.
pub struct NfcController<H: NfcHw = NxpSn220Hw<QupGeniI2cMaster>> {
    pub hw: H,
    pub emv: EmvTapEngine,
    pub state: NfcState,
    pub nfcc_info: NfccInitInfo,
    pub tx_packets: u64,
    pub rx_packets: u64,
}

impl<H: NfcHw> DriverMeta for NfcController<H> {
    const NAME: &'static str = H::NAME;
    const KIND: DriverKind = DriverKind::Security;
}

impl<H: NfcHw> NfcController<H> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            emv: EmvTapEngine::new(),
            state: NfcState::Uninitialized,
            nfcc_info: NfccInitInfo {
                nci_version: 0,
                manufacturer_id: 0,
                nfcc_features: 0,
                max_logical_conns: 0,
                max_routing_table_size: 0,
                max_ctrl_pkt_payload: 0,
                max_data_pkt_payload: 0,
            },
            tx_packets: 0,
            rx_packets: 0,
        }
    }

    /// Sends an NCI v2.0 packet and increments telemetry.
    pub fn send_nci(&mut self, pkt: &NciPacket) -> Result<(), HalError> {
        self.hw.hw_send_nci(pkt)?;
        self.tx_packets = self.tx_packets.saturating_add(1);
        Ok(())
    }

    /// Receives an NCI v2.0 packet and increments telemetry.
    pub fn recv_nci(&mut self) -> Result<NciPacket, HalError> {
        let pkt = self.hw.hw_recv_nci()?;
        self.rx_packets = self.rx_packets.saturating_add(1);
        Ok(pkt)
    }

    /// Executes the full NCI v2.0 initialization and RF discovery bring-up sequence.
    pub fn init_and_start_discovery(&mut self) -> Result<NfccInitInfo, HalError> {
        self.init_and_start_discovery_with(&DEFAULT_RF_MAPPINGS, &DEFAULT_DISCOVER_MODES)
    }

    /// Same as [`Self::init_and_start_discovery`] with custom RF mappings and tech discovery modes.
    pub fn init_and_start_discovery_with(
        &mut self,
        mappings: &[RfDiscoverMapping],
        modes: &[RfTechMode],
    ) -> Result<NfccInitInfo, HalError> {
        self.hw.hw_power_reset()?;

        let reset_cmd = NciPacket::core_reset_cmd(false);
        self.send_nci(&reset_cmd)?;
        let reset_rsp = self.recv_nci()?;
        if reset_rsp.msg_type != NciMessageType::Response
            || reset_rsp.payload_slice().first().copied() != Some(NCI_STATUS_OK)
        {
            return Err(HalError::Unsupported);
        }
        let reset_ntf = self.recv_nci()?;
        let (nci_ver, mfg_id) = reset_ntf.parse_core_reset_ntf()?;

        let init_cmd = NciPacket::core_init_cmd([0x00, 0x00]);
        self.send_nci(&init_cmd)?;
        let init_rsp = self.recv_nci()?;
        let info = init_rsp.parse_core_init_rsp(nci_ver, mfg_id)?;
        self.nfcc_info = info;
        self.state = NfcState::Initialized;

        let map_cmd = NciPacket::rf_discover_map_cmd(mappings)?;
        self.send_nci(&map_cmd)?;
        let map_rsp = self.recv_nci()?;
        if map_rsp.msg_type != NciMessageType::Response
            || map_rsp.gid_or_conn != NCI_GID_RF_MGMT
            || map_rsp.oid != NCI_OID_RF_DISCOVER_MAP
            || map_rsp.payload_slice().first().copied() != Some(NCI_STATUS_OK)
        {
            return Err(HalError::Unsupported);
        }

        let disc_cmd = NciPacket::rf_discover_cmd(modes)?;
        self.send_nci(&disc_cmd)?;
        let disc_rsp = self.recv_nci()?;
        if disc_rsp.msg_type != NciMessageType::Response
            || disc_rsp.gid_or_conn != NCI_GID_RF_MGMT
            || disc_rsp.oid != NCI_OID_RF_DISCOVER
            || disc_rsp.payload_slice().first().copied() != Some(NCI_STATUS_OK)
        {
            return Err(HalError::Unsupported);
        }

        self.state = NfcState::Discovering;
        Ok(info)
    }

    /// Transmits raw ISO-DEP / eSE payload inside an NCI `DATA` packet on `conn_id`.
    pub fn send_data(&mut self, conn_id: u8, payload: &[u8]) -> Result<(), HalError> {
        let pkt = NciPacket::data(conn_id, payload)?;
        self.send_nci(&pkt)
    }

    /// Receives an NCI `DATA` packet, verifying it matches `NciMessageType::Data`.
    pub fn recv_data(&mut self) -> Result<NciPacket, HalError> {
        let pkt = self.recv_nci()?;
        if pkt.msg_type != NciMessageType::Data {
            return Err(HalError::Unsupported);
        }
        Ok(pkt)
    }

    /// Handles an incoming ISO-DEP Command APDU delivered inside an NCI `DATA` packet,
    /// executes the EMV Tap-to-Pay state machine, and transmits the Response APDU back
    /// over NCI `DATA` (`ConnID = NCI_CONN_STATIC_RF`).
    pub fn handle_rf_tap_apdu_over_nci(
        &mut self,
        rx_pkt: &NciPacket,
        now_ms: u64,
    ) -> Result<NciPacket, HalError> {
        if rx_pkt.msg_type != NciMessageType::Data {
            return Err(HalError::Unsupported);
        }
        let mut resp_buf = [0u8; NCI_MAX_PAYLOAD_LEN];
        let resp_len = self
            .emv
            .process_apdu(rx_pkt.payload_slice(), now_ms, &mut resp_buf);
        let tx_pkt = NciPacket::data(NCI_CONN_STATIC_RF, &resp_buf[..resp_len])?;
        self.send_nci(&tx_pkt)?;
        Ok(tx_pkt)
    }
}
