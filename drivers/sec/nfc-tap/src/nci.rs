//! NFC Controller Interface (NCI) v2.0 packet framing and command/response codecs.
//!
//! Covers the core NCI v2.0 wire protocol used over I2C with the NXP SN220 / SN110T NFCC:
//! - Control Packets (`MT = 1` Command, `MT = 2` Response, `MT = 3` Notification)
//! - Data Packets (`MT = 0`, `ConnID = 0x00` RF ISO-DEP / `0x01` eSE pipe)
//! - `CORE_RESET_CMD` / `CORE_RESET_RSP` / `CORE_RESET_NTF`
//! - `CORE_INIT_CMD` / `CORE_INIT_RSP`
//! - `RF_DISCOVER_MAP_CMD` / `RF_DISCOVER_MAP_RSP`
//! - `RF_DISCOVER_CMD` / `RF_DISCOVER_RSP` (NFC-A/B/F/V Poll & Listen modes)

use kernel_hal::HalError;

/// Maximum NCI v2.0 control/data payload length (1-byte length field).
pub const NCI_MAX_PAYLOAD_LEN: usize = 255;
/// NCI v2.0 header length (3 bytes).
pub const NCI_HEADER_LEN: usize = 3;
/// Maximum serialized NCI v2.0 packet length (`3 + 255 = 258` bytes).
pub const NCI_MAX_PACKET_LEN: usize = NCI_HEADER_LEN + NCI_MAX_PAYLOAD_LEN;

/// NCI v2.0 specification version byte reported in `CORE_RESET_NTF`.
pub const NCI_VERSION_2_0: u8 = 0x20;

/// NCI Message Types (`MT`, bits `[7:5]` of header byte 0).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NciMessageType {
    Data = 0,
    Command = 1,
    Response = 2,
    Notification = 3,
}

impl NciMessageType {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v & 0x07 {
            0 => Some(Self::Data),
            1 => Some(Self::Command),
            2 => Some(Self::Response),
            3 => Some(Self::Notification),
            _ => None,
        }
    }
}

/// NCI Group Identifiers (GID, bits `[3:0]` of byte 0 for control packets).
pub const NCI_GID_CORE: u8 = 0x00;
pub const NCI_GID_RF_MGMT: u8 = 0x01;
pub const NCI_GID_NFCEE_MGMT: u8 = 0x02;
pub const NCI_GID_PROPRIETARY: u8 = 0x0F;

/// `NCI_GID_CORE` Opcode Identifiers (OID).
pub const NCI_OID_CORE_RESET: u8 = 0x00;
pub const NCI_OID_CORE_INIT: u8 = 0x01;
pub const NCI_OID_CORE_SET_CONFIG: u8 = 0x02;
pub const NCI_OID_CORE_CONN_CREDITS_NTF: u8 = 0x06;

/// `NCI_GID_RF_MGMT` Opcode Identifiers (OID).
pub const NCI_OID_RF_DISCOVER_MAP: u8 = 0x00;
pub const NCI_OID_RF_SET_LISTEN_MODE_ROUTING: u8 = 0x01;
pub const NCI_OID_RF_DISCOVER: u8 = 0x03;
pub const NCI_OID_RF_INTF_ACTIVATED_NTF: u8 = 0x05;
pub const NCI_OID_RF_DEACTIVATE: u8 = 0x06;

/// Static NCI Data Connection IDs.
pub const NCI_CONN_STATIC_RF: u8 = 0x00;
pub const NCI_CONN_STATIC_ESE: u8 = 0x01;

/// NCI Status Codes.
pub const NCI_STATUS_OK: u8 = 0x00;
pub const NCI_STATUS_REJECTED: u8 = 0x01;
pub const NCI_STATUS_FAILED: u8 = 0x03;
pub const NCI_STATUS_SEMANTIC_ERROR: u8 = 0x05;
pub const NCI_STATUS_INVALID_PARAM: u8 = 0x06;

/// `CORE_RESET_CMD` reset type values.
pub const NCI_RESET_KEEP_CONFIG: u8 = 0x00;
pub const NCI_RESET_CLEAR_CONFIG: u8 = 0x01;

/// NCI v2.0 RF Protocols (Table 133).
pub const RF_PROTO_T1T: u8 = 0x01;
pub const RF_PROTO_T2T: u8 = 0x02;
pub const RF_PROTO_T3T: u8 = 0x03;
pub const RF_PROTO_ISO_DEP: u8 = 0x04;
pub const RF_PROTO_NFC_DEP: u8 = 0x05;
pub const RF_PROTO_T5T: u8 = 0x06;

/// NCI v2.0 RF Interfaces (Table 134).
pub const RF_INTF_FRAME: u8 = 0x01;
pub const RF_INTF_ISO_DEP: u8 = 0x02;
pub const RF_INTF_NFC_DEP: u8 = 0x03;

/// NCI v2.0 RF Mapping Modes.
pub const RF_MAP_MODE_POLL: u8 = 0x01;
pub const RF_MAP_MODE_LISTEN: u8 = 0x02;
pub const RF_MAP_MODE_POLL_AND_LISTEN: u8 = RF_MAP_MODE_POLL | RF_MAP_MODE_LISTEN;

/// NCI v2.0 RF Technology and Mode values (`RF_DISCOVER_CMD`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfTechMode {
    NfcAPassivePoll = 0x00,
    NfcBPassivePoll = 0x01,
    NfcFPassivePoll = 0x02,
    NfcVPassivePoll = 0x06,
    NfcAPassiveListen = 0x80,
    NfcBPassiveListen = 0x81,
    NfcFPassiveListen = 0x82,
}

/// Default discovery profile covering NFC-A/B/F/V Poll plus NFC-A/B Listen (HCE + eSE Tap-to-Pay).
pub const DEFAULT_DISCOVER_MODES: [RfTechMode; 6] = [
    RfTechMode::NfcAPassivePoll,
    RfTechMode::NfcBPassivePoll,
    RfTechMode::NfcFPassivePoll,
    RfTechMode::NfcVPassivePoll,
    RfTechMode::NfcAPassiveListen,
    RfTechMode::NfcBPassiveListen,
];

/// RF Discover Mapping triple `(protocol, mode, interface)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfDiscoverMapping {
    pub protocol: u8,
    pub mode: u8,
    pub interface: u8,
}

/// Default NCI v2.0 RF protocol-to-interface mappings for ISO-DEP (EMV HCE/eSE), T2T, T3T, T5T.
pub const DEFAULT_RF_MAPPINGS: [RfDiscoverMapping; 4] = [
    RfDiscoverMapping {
        protocol: RF_PROTO_ISO_DEP,
        mode: RF_MAP_MODE_POLL_AND_LISTEN,
        interface: RF_INTF_ISO_DEP,
    },
    RfDiscoverMapping {
        protocol: RF_PROTO_T2T,
        mode: RF_MAP_MODE_POLL,
        interface: RF_INTF_FRAME,
    },
    RfDiscoverMapping {
        protocol: RF_PROTO_T3T,
        mode: RF_MAP_MODE_POLL,
        interface: RF_INTF_FRAME,
    },
    RfDiscoverMapping {
        protocol: RF_PROTO_T5T,
        mode: RF_MAP_MODE_POLL,
        interface: RF_INTF_FRAME,
    },
];

/// Decoded NFCC info returned by `CORE_RESET_NTF` + `CORE_INIT_RSP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NfccInitInfo {
    pub nci_version: u8,
    pub manufacturer_id: u8,
    pub nfcc_features: u32,
    pub max_logical_conns: u8,
    pub max_routing_table_size: u16,
    pub max_ctrl_pkt_payload: u8,
    pub max_data_pkt_payload: u8,
}

/// Zero-heap NCI v2.0 framed packet (control or data).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NciPacket {
    pub msg_type: NciMessageType,
    pub pbf: bool,
    /// `GID` for control packets, `ConnID` for data packets.
    pub gid_or_conn: u8,
    /// `OID` for control packets, `0x00` for data packets.
    pub oid: u8,
    pub payload_len: u8,
    pub payload: [u8; NCI_MAX_PAYLOAD_LEN],
}

impl core::fmt::Debug for NciPacket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NciPacket")
            .field("msg_type", &self.msg_type)
            .field("pbf", &self.pbf)
            .field("gid_or_conn", &self.gid_or_conn)
            .field("oid", &self.oid)
            .field("payload_len", &self.payload_len)
            .finish()
    }
}

impl NciPacket {
    pub const fn empty() -> Self {
        Self {
            msg_type: NciMessageType::Data,
            pbf: false,
            gid_or_conn: 0,
            oid: 0,
            payload_len: 0,
            payload: [0u8; NCI_MAX_PAYLOAD_LEN],
        }
    }

    /// Constructs a control packet (`Command`, `Response`, or `Notification`).
    pub fn control(
        msg_type: NciMessageType,
        gid: u8,
        oid: u8,
        data: &[u8],
    ) -> Result<Self, HalError> {
        if msg_type == NciMessageType::Data || data.len() > NCI_MAX_PAYLOAD_LEN {
            return Err(HalError::InvalidAlignment);
        }
        let mut pkt = Self::empty();
        pkt.msg_type = msg_type;
        pkt.gid_or_conn = gid & 0x0F;
        pkt.oid = oid & 0x3F;
        pkt.payload_len = data.len() as u8;
        pkt.payload[..data.len()].copy_from_slice(data);
        Ok(pkt)
    }

    /// Constructs an NCI v2.0 `DATA` packet on `conn_id` (`0x00` = Static RF, `0x01` = eSE).
    pub fn data(conn_id: u8, data: &[u8]) -> Result<Self, HalError> {
        if data.len() > NCI_MAX_PAYLOAD_LEN {
            return Err(HalError::InvalidAlignment);
        }
        let mut pkt = Self::empty();
        pkt.msg_type = NciMessageType::Data;
        pkt.gid_or_conn = conn_id & 0x0F;
        pkt.oid = 0;
        pkt.payload_len = data.len() as u8;
        pkt.payload[..data.len()].copy_from_slice(data);
        Ok(pkt)
    }

    /// Returns the valid slice of payload bytes.
    pub fn payload_slice(&self) -> &[u8] {
        &self.payload[..self.payload_len as usize]
    }

    /// Encodes the NCI packet into `out` and returns the total wire byte count.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, HalError> {
        let total = NCI_HEADER_LEN + self.payload_len as usize;
        if out.len() < total {
            return Err(HalError::Exhausted);
        }
        let pbf_bit = if self.pbf { 0x10 } else { 0x00 };
        out[0] = ((self.msg_type as u8) << 5) | pbf_bit | (self.gid_or_conn & 0x0F);
        out[1] = if self.msg_type == NciMessageType::Data {
            0x00
        } else {
            self.oid & 0x3F
        };
        out[2] = self.payload_len;
        out[NCI_HEADER_LEN..total].copy_from_slice(self.payload_slice());
        Ok(total)
    }

    /// Decodes a wire NCI v2.0 packet from `raw`.
    pub fn decode(raw: &[u8]) -> Result<Self, HalError> {
        if raw.len() < NCI_HEADER_LEN {
            return Err(HalError::InvalidAlignment);
        }
        let msg_type = NciMessageType::from_u8(raw[0] >> 5).ok_or(HalError::Unsupported)?;
        let pbf = (raw[0] & 0x10) != 0;
        let gid_or_conn = raw[0] & 0x0F;
        let oid = if msg_type == NciMessageType::Data {
            0
        } else {
            raw[1] & 0x3F
        };
        let payload_len = raw[2];
        let total = NCI_HEADER_LEN + payload_len as usize;
        if raw.len() < total {
            return Err(HalError::InvalidAlignment);
        }
        let mut pkt = Self::empty();
        pkt.msg_type = msg_type;
        pkt.pbf = pbf;
        pkt.gid_or_conn = gid_or_conn;
        pkt.oid = oid;
        pkt.payload_len = payload_len;
        pkt.payload[..payload_len as usize].copy_from_slice(&raw[NCI_HEADER_LEN..total]);
        Ok(pkt)
    }

    /// Builds `CORE_RESET_CMD` (`GID=0x00, OID=0x00`).
    pub fn core_reset_cmd(clear_config: bool) -> Self {
        let reset_type = if clear_config {
            NCI_RESET_CLEAR_CONFIG
        } else {
            NCI_RESET_KEEP_CONFIG
        };
        Self::control(
            NciMessageType::Command,
            NCI_GID_CORE,
            NCI_OID_CORE_RESET,
            &[reset_type],
        )
        .unwrap_or_else(|_| Self::empty())
    }

    /// Builds NCI v2.0 `CORE_INIT_CMD` (`GID=0x00, OID=0x01`, 2-byte Feature Enable `[0x00, 0x00]`).
    pub fn core_init_cmd(feature_enable: [u8; 2]) -> Self {
        Self::control(
            NciMessageType::Command,
            NCI_GID_CORE,
            NCI_OID_CORE_INIT,
            &feature_enable,
        )
        .unwrap_or_else(|_| Self::empty())
    }

    /// Builds `RF_DISCOVER_MAP_CMD` (`GID=0x01, OID=0x00`) mapping RF protocols to interfaces.
    pub fn rf_discover_map_cmd(mappings: &[RfDiscoverMapping]) -> Result<Self, HalError> {
        if mappings.is_empty() || mappings.len() * 3 + 1 > NCI_MAX_PAYLOAD_LEN {
            return Err(HalError::InvalidAlignment);
        }
        let mut buf = [0u8; NCI_MAX_PAYLOAD_LEN];
        buf[0] = mappings.len() as u8;
        let mut pos = 1usize;
        for m in mappings {
            buf[pos] = m.protocol;
            buf[pos + 1] = m.mode;
            buf[pos + 2] = m.interface;
            pos += 3;
        }
        Self::control(
            NciMessageType::Command,
            NCI_GID_RF_MGMT,
            NCI_OID_RF_DISCOVER_MAP,
            &buf[..pos],
        )
    }

    /// Builds `RF_DISCOVER_CMD` (`GID=0x01, OID=0x03`) for NFC-A/B/F/V discovery.
    pub fn rf_discover_cmd(modes: &[RfTechMode]) -> Result<Self, HalError> {
        if modes.is_empty() || modes.len() * 2 + 1 > NCI_MAX_PAYLOAD_LEN {
            return Err(HalError::InvalidAlignment);
        }
        let mut buf = [0u8; NCI_MAX_PAYLOAD_LEN];
        buf[0] = modes.len() as u8;
        let mut pos = 1usize;
        for &mode in modes {
            buf[pos] = mode as u8;
            buf[pos + 1] = 0x01; // discovery frequency = every cycle
            pos += 2;
        }
        Self::control(
            NciMessageType::Command,
            NCI_GID_RF_MGMT,
            NCI_OID_RF_DISCOVER,
            &buf[..pos],
        )
    }

    /// Parses `CORE_RESET_NTF` payload into `(nci_version, manufacturer_id)`.
    pub fn parse_core_reset_ntf(&self) -> Result<(u8, u8), HalError> {
        if self.msg_type != NciMessageType::Notification
            || self.gid_or_conn != NCI_GID_CORE
            || self.oid != NCI_OID_CORE_RESET
        {
            return Err(HalError::Unsupported);
        }
        let p = self.payload_slice();
        if p.len() < 4 {
            return Err(HalError::InvalidAlignment);
        }
        // NCI v2.0 CORE_RESET_NTF: [0]=trigger, [1]=config_status, [2]=nci_version, [3]=mfg_id
        Ok((p[2], p[3]))
    }

    /// Parses `CORE_INIT_RSP` (NCI v2.0) payload into [`NfccInitInfo`].
    pub fn parse_core_init_rsp(&self, nci_version: u8, manufacturer_id: u8) -> Result<NfccInitInfo, HalError> {
        if self.msg_type != NciMessageType::Response
            || self.gid_or_conn != NCI_GID_CORE
            || self.oid != NCI_OID_CORE_INIT
        {
            return Err(HalError::Unsupported);
        }
        let p = self.payload_slice();
        if p.len() < 11 || p[0] != NCI_STATUS_OK {
            return Err(HalError::Unsupported);
        }
        let nfcc_features = u32::from_le_bytes([p[1], p[2], p[3], p[4]]);
        let max_logical_conns = p[5];
        let max_routing_table_size = u16::from_le_bytes([p[6], p[7]]);
        let max_ctrl_pkt_payload = p[8];
        let max_data_pkt_payload = p[9];
        Ok(NfccInitInfo {
            nci_version,
            manufacturer_id,
            nfcc_features,
            max_logical_conns,
            max_routing_table_size,
            max_ctrl_pkt_payload,
            max_data_pkt_payload,
        })
    }
}
