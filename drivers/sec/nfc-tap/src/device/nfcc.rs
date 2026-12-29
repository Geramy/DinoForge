//! NXP SN220 NFC + eSE CRTP leaf (`NxpSn220Hw`) and high-level `NfcController`.

use super::qup_i2c::{I2cBus, NXP_SN220_I2C_ADDR, QupGeniI2cMaster};
use crate::emv::EmvTapEngine;
use crate::nci::{
    DEFAULT_DISCOVER_MODES, DEFAULT_RF_MAPPINGS, NCI_CONN_STATIC_RF, NCI_GID_RF_MGMT,
    NCI_HEADER_LEN, NCI_MAX_PACKET_LEN, NCI_MAX_PAYLOAD_LEN, NCI_OID_RF_DISCOVER,
    NCI_OID_RF_DISCOVER_MAP, NCI_STATUS_OK, NciMessageType, NciPacket, NfccInitInfo,
    RfDiscoverMapping, RfTechMode,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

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
