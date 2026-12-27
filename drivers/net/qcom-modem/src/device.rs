//! Qualcomm SM7635 (`M7635`) Cellular Modem Controller (`QcomModem` / `QcomModemEngine`)
//! and IRQ wakeup classifier.

use crate::ipa::{IpaDmaBacking, IpaGsiDevice, MAX_RMNET_MUX, QCOM_IPA_PHYS_BASE};
use crate::qmi::{
    DmsDeviceInfo, NAS_SIG_INFO_IND, NasServingInfo, QMI_SVC_DMS, QMI_SVC_NAS, QMI_SVC_UIM,
    QMI_SVC_VOICE, QMI_SVC_WDS, QMI_SVC_WMS, QmiError, VOICE_ALL_CALL_STATUS_IND,
    WMS_EVENT_REPORT_IND, WdsDataSession, decode_nas_signal_info, decode_qmi_message,
};
use crate::qrtr::{
    self, QRTR_NODE_APSS, QRTR_NODE_MODEM, QrtrHeaderV1, QrtrPacketType, QrtrServiceTable,
    decode_data_packet,
};
use crate::voice_sms::{
    CallState, SimSlot, SimSlotStatus, SmsMessage, VoiceCallManager,
    decode_voice_all_call_status_ind, decode_wms_event_report_ind,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError};
use kernel_net::nic::{NetDevice, NicOffloads};

/// Baseband identifier probed on Motorola Edge 70 Fusion (`SM7635`).
pub const MODEM_BASEBAND_ID: &str = "M7635";
/// Probed IPA MMIO physical address on SM7635.
pub const SM7635_IPA_PHYS_BASE: u64 = QCOM_IPA_PHYS_BASE;

/// Hardware IRQ status bits for interrupt-driven modem wakeup classification.
pub const MODEM_IRQ_DATA_RX: u32 = 1 << 0;
pub const MODEM_IRQ_INCOMING_CALL: u32 = 1 << 1;
pub const MODEM_IRQ_INCOMING_SMS: u32 = 1 << 2;
pub const MODEM_IRQ_SIGNAL_CHANGED: u32 = 1 << 3;

/// Interrupt-driven modem wakeup event classified from IPA/SMP2P IRQ lines or QRTR QMI indications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModemIrqEvent {
    IncomingCall { call_id: u8 },
    IncomingSms { txn_id: u32 },
    DataRxReady { mux_id: u8, pending_packets: u16 },
    SignalChanged { rsrp_dbm: i16, bars: u8 },
}

/// Classifies a hardware modem/IPA IRQ status bitmask into the highest-priority wakeup event
/// (Voice Call > SMS > Data RX > Signal Changed).
pub const fn classify_irq_bits(
    irq_status: u32,
    mux_id: u8,
    pending_packets: u16,
    call_id: u8,
    sms_txn_id: u32,
    rsrp_dbm: i16,
    bars: u8,
) -> Option<ModemIrqEvent> {
    if (irq_status & MODEM_IRQ_INCOMING_CALL) != 0 {
        Some(ModemIrqEvent::IncomingCall { call_id })
    } else if (irq_status & MODEM_IRQ_INCOMING_SMS) != 0 {
        Some(ModemIrqEvent::IncomingSms { txn_id: sms_txn_id })
    } else if (irq_status & MODEM_IRQ_DATA_RX) != 0 {
        Some(ModemIrqEvent::DataRxReady {
            mux_id,
            pending_packets,
        })
    } else if (irq_status & MODEM_IRQ_SIGNAL_CHANGED) != 0 {
        Some(ModemIrqEvent::SignalChanged { rsrp_dbm, bars })
    } else {
        None
    }
}

/// Hardware data-path leaf alias for Qualcomm SM7635 IPA v5 GSI DMA.
pub type QcomModemHw = IpaGsiDevice;

/// Unified Qualcomm SM7635 (`M7635`) cellular modem controller combining IPA (`NetDevice`),
/// QRTR service discovery, Dual-SIM/eSIM UIM state, 5G/LTE NAS state, WDS PDN sessions,
/// SMS inbox, and Voice calling state machine.
pub struct QcomModem {
    pub ipa: IpaGsiDevice,
    pub services: QrtrServiceTable,
    pub device_info: DmsDeviceInfo,
    pub sim_slots: [SimSlotStatus; 2],
    pub active_sim: SimSlot,
    pub network: NasServingInfo,
    pub data_sessions: [Option<WdsDataSession>; MAX_RMNET_MUX],
    pub voice: VoiceCallManager,
    pub last_received_sms: Option<SmsMessage>,
    next_txn_id: u16,
}

/// Engine alias for [`QcomModem`].
pub type QcomModemEngine = QcomModem;

impl DriverMeta for QcomModem {
    const NAME: &'static str = "qcom-modem-m7635";
    const KIND: DriverKind = DriverKind::Network;
}

impl QcomModem {
    /// Creates a detached `QcomModem` instance with Dual-SIM (Physical SIM 0 + eSIM 1) initialized.
    pub const fn new_detached(mac: [u8; 6]) -> Self {
        Self {
            ipa: IpaGsiDevice::new_detached(mac),
            services: QrtrServiceTable::new(),
            device_info: DmsDeviceInfo::new(),
            sim_slots: [
                SimSlotStatus::empty(SimSlot::PhysicalSim0, false),
                SimSlotStatus::empty(SimSlot::ESim1, true),
            ],
            active_sim: SimSlot::PhysicalSim0,
            network: NasServingInfo::new(),
            data_sessions: [None; MAX_RMNET_MUX],
            voice: VoiceCallManager::new(),
            last_received_sms: None,
            next_txn_id: 1,
        }
    }

    /// Creates a DMA-backed `QcomModem` with caller-provided IPA GSI ring memory.
    ///
    /// # Safety
    /// All DMA backing pointers in `backing` must remain valid for the lifetime of `QcomModem`.
    pub unsafe fn new_with_dma_backing(mac: [u8; 6], backing: IpaDmaBacking) -> Self {
        let mut modem = Self::new_detached(mac);
        modem.ipa = unsafe { IpaGsiDevice::new_with_dma_backing(mac, backing) };
        modem
    }

    /// Binds Qualcomm IPA (`0x03E0_0000`) at its mapped virtual address `mmio_virt`.
    pub fn bind_mmio<FA: FrameAllocator>(
        mmio_virt: u64,
        hhdm_offset: u64,
        alloc: &mut FA,
        mac: [u8; 6],
    ) -> Result<Self, HalError> {
        let mut modem = Self::new_detached(mac);
        modem.ipa = IpaGsiDevice::bind_mmio(mmio_virt, hhdm_offset, alloc, mac)?;
        Ok(modem)
    }

    /// Allocates the next non-zero QMI transaction ID.
    pub fn next_txn_id(&mut self) -> u16 {
        let id = self.next_txn_id;
        self.next_txn_id = self.next_txn_id.wrapping_add(1).max(1);
        id
    }

    /// Registers the active SIM/eSIM slot locally after `UIM_SWITCH_SLOT` succeeds.
    pub fn set_active_sim(&mut self, slot: SimSlot) {
        self.active_sim = slot;
        self.sim_slots[0].active = slot == SimSlot::PhysicalSim0;
        self.sim_slots[1].active = slot == SimSlot::ESim1;
    }

    /// Stores an established WDS 5G/LTE data session (`rmnet_data0..3`) and updates IPA IPv4 config.
    pub fn attach_data_session(&mut self, session: WdsDataSession) -> Result<(), QmiError> {
        let idx = (session.mux_id as usize).saturating_sub(1);
        if idx >= MAX_RMNET_MUX {
            return Err(QmiError::CapacityExceeded);
        }
        if let (Some(ip), Some(gw)) = (session.ipv4_addr, session.ipv4_gateway) {
            self.ipa.configure_ipv4(ip, gw);
        }
        self.ipa.set_default_mux_id(session.mux_id);
        self.data_sessions[idx] = Some(session);
        Ok(())
    }

    /// Tears down a WDS data session by packet data handle.
    pub fn detach_data_session(&mut self, packet_data_handle: u32) -> bool {
        for slot in self.data_sessions.iter_mut() {
            if let Some(s) = slot
                && s.packet_data_handle == packet_data_handle
            {
                *slot = None;
                return true;
            }
        }
        false
    }

    /// Builds a QRTR `NEW_LOOKUP` discovery packet for all 6 core QMI services (`WDS`, `DMS`,
    /// `NAS`, `WMS`, `VOICE`, `UIM`) into `out` for the requested service ID.
    pub fn build_service_lookup(
        &self,
        service_id: u8,
        client_port: u32,
        out: &mut [u8],
    ) -> Result<usize, qrtr::QrtrError> {
        QrtrServiceTable::build_lookup_frame(
            QRTR_NODE_APSS,
            client_port,
            service_id as u32,
            0,
            out,
        )
    }

    /// Processes an incoming QRTR frame from the M7635 modem (both control-plane service
    /// announcements and QMI DATA indications), updating internal modem state and returning any
    /// classified `ModemIrqEvent` wakeup.
    pub fn handle_incoming_qrtr_frame(&mut self, frame: &[u8]) -> Option<ModemIrqEvent> {
        let hdr = QrtrHeaderV1::decode(frame).ok()?;
        if hdr.pkt_type != QrtrPacketType::Data {
            let _ = self.services.handle_ctrl_frame(frame);
            return None;
        }
        let (_hdr, qmi_payload) = decode_data_packet(frame).ok()?;
        let (qmi_hdr, _tlvs) = decode_qmi_message(qmi_payload).ok()?;

        let src_svc = self.find_service_by_port(hdr.src_node_id, hdr.src_port_id);
        match (src_svc, qmi_hdr.msg_id) {
            (Some(QMI_SVC_VOICE), VOICE_ALL_CALL_STATUS_IND) | (None, VOICE_ALL_CALL_STATUS_IND) => {
                if let Ok(call) = decode_voice_all_call_status_ind(qmi_payload) {
                    let is_incoming = call.state == CallState::Incoming;
                    let call_id = call.call_id;
                    let _ = self.voice.apply_status_ind(call);
                    if is_incoming {
                        return Some(ModemIrqEvent::IncomingCall { call_id });
                    }
                }
            }
            (Some(QMI_SVC_WMS), WMS_EVENT_REPORT_IND) | (None, WMS_EVENT_REPORT_IND) => {
                if let Ok((txn_id, sms)) = decode_wms_event_report_ind(qmi_payload) {
                    self.last_received_sms = Some(sms);
                    return Some(ModemIrqEvent::IncomingSms { txn_id });
                }
            }
            (Some(QMI_SVC_NAS), NAS_SIG_INFO_IND) | (None, NAS_SIG_INFO_IND) => {
                if let Ok(sig) = decode_nas_signal_info(qmi_payload) {
                    self.network.signal = sig;
                    return Some(ModemIrqEvent::SignalChanged {
                        rsrp_dbm: sig.rsrp_dbm,
                        bars: sig.bars(),
                    });
                }
            }
            _ => {}
        }
        None
    }

    /// Reads & clears the IPA hardware IRQ status register and classifies any pending wakeup event.
    pub fn poll_irq_event(&self) -> Option<ModemIrqEvent> {
        let stts = self.ipa.ack_ipa_irq();
        classify_irq_bits(
            stts,
            self.ipa.default_mux_id(),
            1,
            0,
            0,
            self.network.signal.rsrp_dbm,
            self.network.signal.bars(),
        )
    }

    fn find_service_by_port(&self, node: u32, port: u32) -> Option<u8> {
        for svc in [
            QMI_SVC_WDS,
            QMI_SVC_DMS,
            QMI_SVC_NAS,
            QMI_SVC_WMS,
            QMI_SVC_VOICE,
            QMI_SVC_UIM,
        ] {
            if let Some(ep) = self.services.lookup(svc as u32)
                && ep.node == node
                && ep.port == port
            {
                return Some(svc);
            }
        }
        None
    }

    /// Wraps a QMI message inside a QRTR v1 `DATA` packet addressed to the discovered modem endpoint.
    pub fn wrap_qmi_in_qrtr(
        &self,
        service_id: u8,
        client_port: u32,
        qmi_bytes: &[u8],
        out: &mut [u8],
    ) -> Result<usize, qrtr::QrtrError> {
        let ep = self
            .services
            .lookup(service_id as u32)
            .ok_or(qrtr::QrtrError::ServiceNotFound)?;
        qrtr::encode_data_packet(
            QRTR_NODE_APSS,
            client_port,
            ep.node,
            ep.port,
            true,
            qmi_bytes,
            out,
        )
    }

    /// Registers default SM7635 `M7635` modem QRTR ports (convenience helper for bring-up/testing).
    pub fn register_default_m7635_endpoints(&mut self) {
        let defaults = [
            (QMI_SVC_WDS as u32, 0x1001),
            (QMI_SVC_DMS as u32, 0x1002),
            (QMI_SVC_NAS as u32, 0x1003),
            (QMI_SVC_WMS as u32, 0x1005),
            (QMI_SVC_VOICE as u32, 0x1009),
            (QMI_SVC_UIM as u32, 0x100B),
        ];
        for (svc, port) in defaults {
            let _ = self.services.register(qrtr::QrtrEndpoint {
                service: svc,
                instance: 1,
                node: QRTR_NODE_MODEM,
                port,
            });
        }
    }
}

impl NetDevice for QcomModem {
    fn mac_addr(&self) -> [u8; 6] {
        self.ipa.mac_addr()
    }

    fn offloads(&self) -> NicOffloads {
        self.ipa.offloads()
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        self.ipa.tx_frame(frame)
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        self.ipa.rx_poll(out)
    }
}
