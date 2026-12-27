//! Qualcomm IPC Router (QRTR) v1 framing and control-plane service discovery.
//!
//! Wire format matches Linux/Qualcomm `qrtr_hdr_v1` (32 bytes, little-endian) and
//! `qrtr_ctrl_pkt` (20 bytes, little-endian) used between APSS and MPSS on SM7635 (`M7635`).
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.

/// QRTR protocol version 1.
pub const QRTR_PROTO_VER_1: u32 = 1;
/// Size of a QRTR v1 wire header in bytes.
pub const QRTR_HDR_V1_LEN: usize = 32;
/// Size of a QRTR control packet payload (`qrtr_ctrl_pkt`) in bytes.
pub const QRTR_CTRL_PKT_LEN: usize = 20;

/// Special QRTR port for the IPC router control endpoint.
pub const QRTR_PORT_CTRL: u32 = 0xFFFF_FFFE;
/// Broadcast QRTR node ID.
pub const QRTR_NODE_BCAST: u32 = 0xFFFF_FFFF;
/// Local APSS host node ID on SM7635.
pub const QRTR_NODE_APSS: u32 = 1;
/// Remote MPSS (M7635 cellular baseband) node ID on SM7635.
pub const QRTR_NODE_MODEM: u32 = 0;

/// QRTR packet / control command types.
pub const QRTR_TYPE_DATA: u32 = 1;
pub const QRTR_TYPE_HELLO: u32 = 2;
pub const QRTR_TYPE_BYE: u32 = 3;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_DEL_SERVER: u32 = 5;
pub const QRTR_TYPE_DEL_CLIENT: u32 = 6;
pub const QRTR_TYPE_RESUME_TX: u32 = 7;
pub const QRTR_TYPE_EXIT: u32 = 8;
pub const QRTR_TYPE_PING: u32 = 9;
pub const QRTR_TYPE_NEW_LOOKUP: u32 = 10;
pub const QRTR_TYPE_DEL_LOOKUP: u32 = 11;

/// Explicit control-command aliases matching Qualcomm/Linux QRTR naming.
pub const CTRL_CMD_HELLO: u32 = QRTR_TYPE_HELLO;
pub const CTRL_CMD_BYE: u32 = QRTR_TYPE_BYE;
pub const CTRL_CMD_NEW_SERVER: u32 = QRTR_TYPE_NEW_SERVER;
pub const CTRL_CMD_DEL_SERVER: u32 = QRTR_TYPE_DEL_SERVER;
pub const CTRL_CMD_NEW_LOOKUP: u32 = QRTR_TYPE_NEW_LOOKUP;
pub const CTRL_CMD_DEL_LOOKUP: u32 = QRTR_TYPE_DEL_LOOKUP;

/// Maximum number of discovered remote QMI service endpoints cached in `QrtrServiceTable`.
pub const MAX_QRTR_SERVICES: usize = 32;

/// Errors produced by QRTR v1 encoding, decoding, and service table operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrtrError {
    BufferTooSmall,
    InvalidVersion(u32),
    InvalidPacketType(u32),
    TruncatedPayload,
    TableFull,
    ServiceNotFound,
}

/// Strongly typed QRTR v1 packet type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrtrPacketType {
    Data,
    Hello,
    Bye,
    NewServer,
    DelServer,
    DelClient,
    ResumeTx,
    Exit,
    Ping,
    NewLookup,
    DelLookup,
}

impl QrtrPacketType {
    pub const fn to_u32(self) -> u32 {
        match self {
            Self::Data => QRTR_TYPE_DATA,
            Self::Hello => QRTR_TYPE_HELLO,
            Self::Bye => QRTR_TYPE_BYE,
            Self::NewServer => QRTR_TYPE_NEW_SERVER,
            Self::DelServer => QRTR_TYPE_DEL_SERVER,
            Self::DelClient => QRTR_TYPE_DEL_CLIENT,
            Self::ResumeTx => QRTR_TYPE_RESUME_TX,
            Self::Exit => QRTR_TYPE_EXIT,
            Self::Ping => QRTR_TYPE_PING,
            Self::NewLookup => QRTR_TYPE_NEW_LOOKUP,
            Self::DelLookup => QRTR_TYPE_DEL_LOOKUP,
        }
    }

    pub const fn from_u32(val: u32) -> Result<Self, QrtrError> {
        match val {
            QRTR_TYPE_DATA => Ok(Self::Data),
            QRTR_TYPE_HELLO => Ok(Self::Hello),
            QRTR_TYPE_BYE => Ok(Self::Bye),
            QRTR_TYPE_NEW_SERVER => Ok(Self::NewServer),
            QRTR_TYPE_DEL_SERVER => Ok(Self::DelServer),
            QRTR_TYPE_DEL_CLIENT => Ok(Self::DelClient),
            QRTR_TYPE_RESUME_TX => Ok(Self::ResumeTx),
            QRTR_TYPE_EXIT => Ok(Self::Exit),
            QRTR_TYPE_PING => Ok(Self::Ping),
            QRTR_TYPE_NEW_LOOKUP => Ok(Self::NewLookup),
            QRTR_TYPE_DEL_LOOKUP => Ok(Self::DelLookup),
            other => Err(QrtrError::InvalidPacketType(other)),
        }
    }
}

/// Qualcomm IPC Router v1 packet header (32 bytes, little-endian on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QrtrHeaderV1 {
    pub version: u32,
    pub pkt_type: QrtrPacketType,
    pub src_node_id: u32,
    pub src_port_id: u32,
    pub confirm_rx: u32,
    pub size: u32,
    pub dst_node_id: u32,
    pub dst_port_id: u32,
}

impl QrtrHeaderV1 {
    pub const fn new_data(
        src_node_id: u32,
        src_port_id: u32,
        dst_node_id: u32,
        dst_port_id: u32,
        size: u32,
        confirm_rx: bool,
    ) -> Self {
        Self {
            version: QRTR_PROTO_VER_1,
            pkt_type: QrtrPacketType::Data,
            src_node_id,
            src_port_id,
            confirm_rx: if confirm_rx { 1 } else { 0 },
            size,
            dst_node_id,
            dst_port_id,
        }
    }

    pub const fn new_ctrl(
        pkt_type: QrtrPacketType,
        src_node_id: u32,
        dst_node_id: u32,
        size: u32,
    ) -> Self {
        Self {
            version: QRTR_PROTO_VER_1,
            pkt_type,
            src_node_id,
            src_port_id: QRTR_PORT_CTRL,
            confirm_rx: 0,
            size,
            dst_node_id,
            dst_port_id: QRTR_PORT_CTRL,
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, QrtrError> {
        if out.len() < QRTR_HDR_V1_LEN {
            return Err(QrtrError::BufferTooSmall);
        }
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.pkt_type.to_u32().to_le_bytes());
        out[8..12].copy_from_slice(&self.src_node_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.src_port_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.confirm_rx.to_le_bytes());
        out[20..24].copy_from_slice(&self.size.to_le_bytes());
        out[24..28].copy_from_slice(&self.dst_node_id.to_le_bytes());
        out[28..32].copy_from_slice(&self.dst_port_id.to_le_bytes());
        Ok(QRTR_HDR_V1_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, QrtrError> {
        if buf.len() < QRTR_HDR_V1_LEN {
            return Err(QrtrError::BufferTooSmall);
        }
        let version = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if version != QRTR_PROTO_VER_1 {
            return Err(QrtrError::InvalidVersion(version));
        }
        let raw_type = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let pkt_type = QrtrPacketType::from_u32(raw_type)?;
        Ok(Self {
            version,
            pkt_type,
            src_node_id: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            src_port_id: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            confirm_rx: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            size: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            dst_node_id: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
            dst_port_id: u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]),
        })
    }
}

/// QRTR control-plane payload (`qrtr_ctrl_pkt`, 20 bytes) for service discovery (`NEW_SERVER`,
/// `DEL_SERVER`, `NEW_LOOKUP`, `DEL_LOOKUP`, `HELLO`, `BYE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QrtrCtrlPacket {
    pub cmd: u32,
    pub service: u32,
    pub instance: u32,
    pub node: u32,
    pub port: u32,
}

impl QrtrCtrlPacket {
    pub const fn new_server(service: u32, instance: u32, node: u32, port: u32) -> Self {
        Self {
            cmd: CTRL_CMD_NEW_SERVER,
            service,
            instance,
            node,
            port,
        }
    }

    pub const fn del_server(service: u32, instance: u32, node: u32, port: u32) -> Self {
        Self {
            cmd: CTRL_CMD_DEL_SERVER,
            service,
            instance,
            node,
            port,
        }
    }

    pub const fn new_lookup(service: u32, instance: u32, node: u32, port: u32) -> Self {
        Self {
            cmd: CTRL_CMD_NEW_LOOKUP,
            service,
            instance,
            node,
            port,
        }
    }

    pub const fn del_lookup(service: u32, instance: u32, node: u32, port: u32) -> Self {
        Self {
            cmd: CTRL_CMD_DEL_LOOKUP,
            service,
            instance,
            node,
            port,
        }
    }

    pub const fn hello() -> Self {
        Self {
            cmd: CTRL_CMD_HELLO,
            service: 0,
            instance: 0,
            node: 0,
            port: 0,
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, QrtrError> {
        if out.len() < QRTR_CTRL_PKT_LEN {
            return Err(QrtrError::BufferTooSmall);
        }
        out[0..4].copy_from_slice(&self.cmd.to_le_bytes());
        out[4..8].copy_from_slice(&self.service.to_le_bytes());
        out[8..12].copy_from_slice(&self.instance.to_le_bytes());
        out[12..16].copy_from_slice(&self.node.to_le_bytes());
        out[16..20].copy_from_slice(&self.port.to_le_bytes());
        Ok(QRTR_CTRL_PKT_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, QrtrError> {
        if buf.len() < QRTR_CTRL_PKT_LEN {
            return Err(QrtrError::BufferTooSmall);
        }
        Ok(Self {
            cmd: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            service: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            instance: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            node: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            port: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
        })
    }
}

/// Aligns a QRTR payload length up to the 4-byte wire framing boundary.
#[inline]
pub const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Encodes a complete QRTR v1 `DATA` frame (32B header + payload + 0..3B zero padding).
pub fn encode_data_packet(
    src_node: u32,
    src_port: u32,
    dst_node: u32,
    dst_port: u32,
    confirm_rx: bool,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, QrtrError> {
    let padded_len = align4(payload.len());
    let total = QRTR_HDR_V1_LEN + padded_len;
    if out.len() < total {
        return Err(QrtrError::BufferTooSmall);
    }
    let hdr = QrtrHeaderV1::new_data(
        src_node,
        src_port,
        dst_node,
        dst_port,
        payload.len() as u32,
        confirm_rx,
    );
    hdr.encode(out)?;
    out[QRTR_HDR_V1_LEN..QRTR_HDR_V1_LEN + payload.len()].copy_from_slice(payload);
    if padded_len > payload.len() {
        out[QRTR_HDR_V1_LEN + payload.len()..total].fill(0);
    }
    Ok(total)
}

/// Decodes a QRTR v1 `DATA` frame, returning `(header, exact_payload_slice)`.
pub fn decode_data_packet(frame: &[u8]) -> Result<(QrtrHeaderV1, &[u8]), QrtrError> {
    let hdr = QrtrHeaderV1::decode(frame)?;
    if hdr.pkt_type != QrtrPacketType::Data {
        return Err(QrtrError::InvalidPacketType(hdr.pkt_type.to_u32()));
    }
    let plen = hdr.size as usize;
    if frame.len() < QRTR_HDR_V1_LEN + plen {
        return Err(QrtrError::TruncatedPayload);
    }
    Ok((hdr, &frame[QRTR_HDR_V1_LEN..QRTR_HDR_V1_LEN + plen]))
}

/// Encodes a complete QRTR v1 control packet (`NEW_SERVER`, `NEW_LOOKUP`, `DEL_SERVER`, `HELLO`).
pub fn encode_ctrl_packet(
    src_node: u32,
    dst_node: u32,
    ctrl: &QrtrCtrlPacket,
    out: &mut [u8],
) -> Result<usize, QrtrError> {
    let total = QRTR_HDR_V1_LEN + QRTR_CTRL_PKT_LEN;
    if out.len() < total {
        return Err(QrtrError::BufferTooSmall);
    }
    let pkt_type = QrtrPacketType::from_u32(ctrl.cmd)?;
    let hdr = QrtrHeaderV1::new_ctrl(pkt_type, src_node, dst_node, QRTR_CTRL_PKT_LEN as u32);
    hdr.encode(out)?;
    ctrl.encode(&mut out[QRTR_HDR_V1_LEN..total])?;
    Ok(total)
}

/// Decodes a QRTR v1 control frame, returning `(header, ctrl_packet)`.
pub fn decode_ctrl_packet(frame: &[u8]) -> Result<(QrtrHeaderV1, QrtrCtrlPacket), QrtrError> {
    let hdr = QrtrHeaderV1::decode(frame)?;
    if hdr.pkt_type == QrtrPacketType::Data {
        return Err(QrtrError::InvalidPacketType(QRTR_TYPE_DATA));
    }
    let plen = hdr.size as usize;
    if plen < QRTR_CTRL_PKT_LEN || frame.len() < QRTR_HDR_V1_LEN + QRTR_CTRL_PKT_LEN {
        return Err(QrtrError::TruncatedPayload);
    }
    let ctrl = QrtrCtrlPacket::decode(&frame[QRTR_HDR_V1_LEN..])?;
    Ok((hdr, ctrl))
}

/// Discovered QMI service endpoint announced by the modem over QRTR `NEW_SERVER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QrtrEndpoint {
    pub service: u32,
    pub instance: u32,
    pub node: u32,
    pub port: u32,
}

/// Fixed-capacity `no_std` QRTR service discovery table mapping QMI service IDs to `(node, port)`.
pub struct QrtrServiceTable {
    entries: [Option<QrtrEndpoint>; MAX_QRTR_SERVICES],
    count: usize,
}

impl QrtrServiceTable {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_QRTR_SERVICES],
            count: 0,
        }
    }

    pub const fn count(&self) -> usize {
        self.count
    }

    /// Registers or updates a discovered QRTR service endpoint.
    pub fn register(&mut self, ep: QrtrEndpoint) -> Result<(), QrtrError> {
        for slot in self.entries.iter_mut() {
            if let Some(existing) = slot
                && existing.service == ep.service
                && existing.instance == ep.instance
            {
                *existing = ep;
                return Ok(());
            }
        }
        for slot in self.entries.iter_mut() {
            if slot.is_none() {
                *slot = Some(ep);
                self.count += 1;
                return Ok(());
            }
        }
        Err(QrtrError::TableFull)
    }

    /// Removes a service endpoint announced as offline (`DEL_SERVER`).
    pub fn remove(&mut self, service: u32, instance: u32, node: u32, port: u32) -> bool {
        for slot in self.entries.iter_mut() {
            if let Some(existing) = slot
                && existing.service == service
                && existing.instance == instance
                && existing.node == node
                && existing.port == port
            {
                *slot = None;
                self.count = self.count.saturating_sub(1);
                return true;
            }
        }
        false
    }

    /// Looks up the first registered endpoint for a QMI service ID (e.g. `QMI_SVC_WDS`).
    pub fn lookup(&self, service: u32) -> Option<QrtrEndpoint> {
        for ep in self.entries.iter().flatten() {
            if ep.service == service {
                return Some(*ep);
            }
        }
        None
    }

    /// Builds a `CTRL_CMD_NEW_LOOKUP` frame requesting discovery of a QMI service on the modem.
    pub fn build_lookup_frame(
        src_node: u32,
        src_port: u32,
        service: u32,
        instance: u32,
        out: &mut [u8],
    ) -> Result<usize, QrtrError> {
        let ctrl = QrtrCtrlPacket::new_lookup(service, instance, src_node, src_port);
        encode_ctrl_packet(src_node, QRTR_NODE_BCAST, &ctrl, out)
    }

    /// Processes an incoming QRTR control frame, updating the table on `NEW_SERVER` / `DEL_SERVER`.
    pub fn handle_ctrl_frame(&mut self, frame: &[u8]) -> Result<QrtrCtrlPacket, QrtrError> {
        let (_hdr, ctrl) = decode_ctrl_packet(frame)?;
        match ctrl.cmd {
            CTRL_CMD_NEW_SERVER => {
                self.register(QrtrEndpoint {
                    service: ctrl.service,
                    instance: ctrl.instance,
                    node: ctrl.node,
                    port: ctrl.port,
                })?;
            }
            CTRL_CMD_DEL_SERVER => {
                self.remove(ctrl.service, ctrl.instance, ctrl.node, ctrl.port);
            }
            _ => {}
        }
        Ok(ctrl)
    }
}

impl Default for QrtrServiceTable {
    fn default() -> Self {
        Self::new()
    }
}
