//! Qualcomm IPC Router (QRTR) v1 framing and control-plane service discovery.
//!
//! Wire format matches Linux/Qualcomm `qrtr_hdr_v1` (32 bytes, little-endian) and
//! `qrtr_ctrl_pkt` (20 bytes, little-endian) used between APSS and MPSS on SM7635 (`M7635`).
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.


mod proto;
pub use proto::*;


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
