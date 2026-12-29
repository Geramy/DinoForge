//! Qualcomm QMI Voice Calling (`VOICE 0x09`), SMS (`WMS 0x05` + 3GPP TS 23.040/23.038 PDU),
//! and Dual-SIM / eSIM (`UIM 0x0B`) state machines and TLV codecs.
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.


mod gsm7;
mod sim;
mod sms_pdu;
mod voice;
pub use gsm7::*;
pub use sim::*;
pub use sms_pdu::*;
pub use voice::*;

use crate::qmi::{
    FixedStr, QmiError, 
    
    
    
};

/// Maximum concurrent voice calls tracked (active + holding + call waiting).
pub const MAX_VOICE_CALLS: usize = 4;

/// Cellular voice call state machine (`Idle`, `Dialing`, `Alerting`, `Incoming`, `Active`, `Holding`).
pub struct VoiceCallManager {
    calls: [Option<VoiceCall>; MAX_VOICE_CALLS],
    next_call_id: u8,
}

impl VoiceCallManager {
    pub const fn new() -> Self {
        Self {
            calls: [None; MAX_VOICE_CALLS],
            next_call_id: 1,
        }
    }

    fn alloc_call_id(&mut self) -> u8 {
        let id = self.next_call_id;
        self.next_call_id = if self.next_call_id >= 7 {
            1
        } else {
            self.next_call_id + 1
        };
        id
    }

    pub fn get_call(&self, call_id: u8) -> Option<&VoiceCall> {
        self.calls
            .iter()
            .flatten()
            .find(|c| c.call_id == call_id)
    }

    fn get_call_mut(&mut self, call_id: u8) -> Option<&mut VoiceCall> {
        self.calls
            .iter_mut()
            .flatten()
            .find(|c| c.call_id == call_id)
    }

    /// Returns the state of `call_id`, or `CallState::Idle` if no such call exists.
    pub fn call_state(&self, call_id: u8) -> CallState {
        self.get_call(call_id)
            .map(|c| c.state)
            .unwrap_or(CallState::Idle)
    }

    /// Places an outgoing MO call (`Idle -> Dialing`).
    pub fn dial(&mut self, number: &str, call_type: CallType) -> Result<u8, QmiError> {
        let id = self.alloc_call_id();
        for slot in self.calls.iter_mut() {
            if slot.is_none() {
                *slot = Some(VoiceCall {
                    call_id: id,
                    state: CallState::Dialing,
                    direction: CallDirection::MobileOriginated,
                    call_type,
                    remote_number: FixedStr::from_str_trunc(number),
                    dtmf_sent: FixedStr::new(),
                });
                return Ok(id);
            }
        }
        Err(QmiError::CapacityExceeded)
    }

    /// Transitions an outgoing call `Dialing -> Alerting` (remote phone ringing).
    pub fn mark_alerting(&mut self, call_id: u8) -> Result<(), QmiError> {
        let call = self
            .get_call_mut(call_id)
            .ok_or(QmiError::InvalidCallState)?;
        if call.state != CallState::Dialing {
            return Err(QmiError::InvalidCallState);
        }
        call.state = CallState::Alerting;
        Ok(())
    }

    /// Registers an incoming MT call (`Idle -> Incoming`).
    pub fn register_incoming(
        &mut self,
        call_id: u8,
        remote_number: &str,
        call_type: CallType,
    ) -> Result<(), QmiError> {
        if let Some(existing) = self.get_call_mut(call_id) {
            existing.state = CallState::Incoming;
            existing.remote_number = FixedStr::from_str_trunc(remote_number);
            return Ok(());
        }
        for slot in self.calls.iter_mut() {
            if slot.is_none() {
                *slot = Some(VoiceCall {
                    call_id,
                    state: CallState::Incoming,
                    direction: CallDirection::MobileTerminated,
                    call_type,
                    remote_number: FixedStr::from_str_trunc(remote_number),
                    dtmf_sent: FixedStr::new(),
                });
                return Ok(());
            }
        }
        Err(QmiError::CapacityExceeded)
    }

    /// Answers an incoming call (`Incoming -> Active`) or connects an alerting MO call (`Alerting -> Active`).
    pub fn answer(&mut self, call_id: u8) -> Result<(), QmiError> {
        let call = self
            .get_call_mut(call_id)
            .ok_or(QmiError::InvalidCallState)?;
        if !matches!(
            call.state,
            CallState::Incoming | CallState::Alerting | CallState::Dialing
        ) {
            return Err(QmiError::InvalidCallState);
        }
        call.state = CallState::Active;
        Ok(())
    }

    /// Places an active call on hold (`Active -> Holding`).
    pub fn hold(&mut self, call_id: u8) -> Result<(), QmiError> {
        let call = self
            .get_call_mut(call_id)
            .ok_or(QmiError::InvalidCallState)?;
        if call.state != CallState::Active {
            return Err(QmiError::InvalidCallState);
        }
        call.state = CallState::Holding;
        Ok(())
    }

    /// Resumes a held call (`Holding -> Active`).
    pub fn resume(&mut self, call_id: u8) -> Result<(), QmiError> {
        let call = self
            .get_call_mut(call_id)
            .ok_or(QmiError::InvalidCallState)?;
        if call.state != CallState::Holding {
            return Err(QmiError::InvalidCallState);
        }
        call.state = CallState::Active;
        Ok(())
    }

    /// Records DTMF digits sent on an `Active` call.
    pub fn send_dtmf(&mut self, call_id: u8, digits: &str) -> Result<(), QmiError> {
        let call = self
            .get_call_mut(call_id)
            .ok_or(QmiError::InvalidCallState)?;
        if call.state != CallState::Active {
            return Err(QmiError::InvalidCallState);
        }
        for ch in digits.chars() {
            if !matches!(ch, '0'..='9' | '*' | '#' | 'A'..='D') {
                return Err(QmiError::InvalidHeader);
            }
            call.dtmf_sent.push_char(ch)?;
        }
        Ok(())
    }

    /// Ends a call (`* -> Idle`) and frees its slot.
    pub fn end_call(&mut self, call_id: u8) -> Result<(), QmiError> {
        for slot in self.calls.iter_mut() {
            if let Some(c) = slot
                && c.call_id == call_id
            {
                *slot = None;
                return Ok(());
            }
        }
        Err(QmiError::InvalidCallState)
    }

    /// Applies an incoming `VOICE_ALL_CALL_STATUS_IND` update from the baseband.
    pub fn apply_status_ind(&mut self, ind: VoiceCall) -> Result<(), QmiError> {
        if ind.state == CallState::Idle {
            let _ = self.end_call(ind.call_id);
            return Ok(());
        }
        if let Some(existing) = self.get_call_mut(ind.call_id) {
            existing.state = ind.state;
            existing.call_type = ind.call_type;
            if !ind.remote_number.is_empty() {
                existing.remote_number = ind.remote_number;
            }
            return Ok(());
        }
        for slot in self.calls.iter_mut() {
            if slot.is_none() {
                *slot = Some(ind);
                return Ok(());
            }
        }
        Err(QmiError::CapacityExceeded)
    }

    /// Returns the number of currently non-idle calls.
    pub fn active_count(&self) -> usize {
        self.calls.iter().flatten().count()
    }
}

impl Default for VoiceCallManager {
    fn default() -> Self {
        Self::new()
    }
}
