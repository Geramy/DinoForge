//! Shared, allocation-free decision contract for an eventual resident BPMP recovery monitor.
//!
//! This module does not perform MMIO, persist a log, or transfer control. Producers must publish
//! the commit word last, after the other words are visible to the BPMP. The monitor must use a
//! cache-coherent transport or explicit cache maintenance before calling `observe`.

pub const FRAME_MAGIC: u32 = 0x4452_4356; // "DRCV"
pub const FRAME_VERSION: u32 = 1;
pub const FRAME_WORDS: usize = 10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum BootPhase {
    Stage1Online = 1,
    KernelHandoff = 2,
    Failure = 3,
    InitEl0Syscall = 4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum FailureReason {
    None = 0,
    Silicon = 1,
    StageCore = 2,
    Panic = 3,
    Stage0Pmic = 4,
    Stage0Dram = 5,
    Stage0Sd = 6,
}

/// A fixed 40-byte little-endian wire frame. All fields are 32-bit for ARMv4T and AArch64.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct RecoveryFrame {
    pub magic: u32,
    pub version: u32,
    pub session: u32,
    pub sequence: u32,
    pub phase: u32,
    pub reason: u32,
    pub detail: u32,
    pub reserved: u32,
    pub checksum: u32,
    pub commit: u32,
}

impl RecoveryFrame {
    pub fn new(
        session: u32,
        sequence: u32,
        phase: BootPhase,
        reason: FailureReason,
        detail: u32,
    ) -> Self {
        let mut frame = Self {
            magic: FRAME_MAGIC,
            version: FRAME_VERSION,
            session,
            sequence,
            phase: phase as u32,
            reason: reason as u32,
            detail,
            reserved: 0,
            checksum: 0,
            commit: 0,
        };
        frame.checksum = checksum(&frame.words()[..8]);
        frame.commit = commit_for(frame.checksum);
        frame
    }

    pub const fn words(&self) -> [u32; FRAME_WORDS] {
        [
            self.magic,
            self.version,
            self.session,
            self.sequence,
            self.phase,
            self.reason,
            self.detail,
            self.reserved,
            self.checksum,
            self.commit,
        ]
    }

    pub const fn from_words(words: [u32; FRAME_WORDS]) -> Self {
        Self {
            magic: words[0],
            version: words[1],
            session: words[2],
            sequence: words[3],
            phase: words[4],
            reason: words[5],
            detail: words[6],
            reserved: words[7],
            checksum: words[8],
            commit: words[9],
        }
    }

    pub fn validate(&self, expected_session: u32, previous_sequence: u32) -> Option<BootPhase> {
        if expected_session == 0
            || self.magic != FRAME_MAGIC
            || self.version != FRAME_VERSION
            || self.session != expected_session
            || self.sequence <= previous_sequence
            || self.reserved != 0
            || self.commit != commit_for(self.checksum)
            || self.checksum != checksum(&self.words()[..8])
        {
            return None;
        }
        match (self.phase, self.reason) {
            (1, 0) => Some(BootPhase::Stage1Online),
            (2, 0) => Some(BootPhase::KernelHandoff),
            (3, 1..=6) => Some(BootPhase::Failure),
            (4, 0) => Some(BootPhase::InitEl0Syscall),
            _ => None,
        }
    }
}

const fn commit_for(checksum: u32) -> u32 {
    if checksum == u32::MAX { 1 } else { !checksum }
}

// Bitwise CRC32 keeps this protocol usable before alloc and hardware CRC are available.
fn checksum(words: &[u32]) -> u32 {
    let mut crc = !0u32;
    for word in words {
        for byte in word.to_le_bytes() {
            crc ^= byte as u32;
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1)));
            }
        }
    }
    !crc
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryAction {
    Continue,
    InitEl0Observed,
    TransferToVerifiedRecovery,
    SafeHalt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MonitorPhase {
    WaitingForStage1,
    WaitingForHandoff,
    WaitingForInitEl0,
    Completed,
    RecoveryRequested,
    Halted,
}

/// Monotonic microsecond deadlines must be smaller than half the 32-bit timer range.
pub struct RecoverySupervisor {
    session: u32,
    last_sequence: u32,
    last_progress_us: u32,
    stage1_timeout_us: u32,
    kernel_timeout_us: u32,
    phase: MonitorPhase,
    recovery_attempted: bool,
}

impl RecoverySupervisor {
    pub fn new(
        session: u32,
        now_us: u32,
        stage1_timeout_us: u32,
        kernel_timeout_us: u32,
    ) -> Option<Self> {
        if session == 0
            || stage1_timeout_us == 0
            || kernel_timeout_us == 0
            || stage1_timeout_us >= 0x8000_0000
            || kernel_timeout_us >= 0x8000_0000
        {
            return None;
        }
        Some(Self {
            session,
            last_sequence: 0,
            last_progress_us: now_us,
            stage1_timeout_us,
            kernel_timeout_us,
            phase: MonitorPhase::WaitingForStage1,
            recovery_attempted: false,
        })
    }

    pub fn observe(
        &mut self,
        frame: Option<&RecoveryFrame>,
        now_us: u32,
        recovery_image_verified: bool,
    ) -> RecoveryAction {
        match self.phase {
            MonitorPhase::Completed => return RecoveryAction::Continue,
            MonitorPhase::RecoveryRequested | MonitorPhase::Halted => {
                return RecoveryAction::SafeHalt;
            }
            MonitorPhase::WaitingForStage1
            | MonitorPhase::WaitingForHandoff
            | MonitorPhase::WaitingForInitEl0 => {}
        }
        if let Some(frame) = frame
            && let Some(phase) = frame.validate(self.session, self.last_sequence)
        {
            match (self.phase, phase) {
                (MonitorPhase::WaitingForStage1, BootPhase::Stage1Online) => {
                    self.last_sequence = frame.sequence;
                    self.last_progress_us = now_us;
                    self.phase = MonitorPhase::WaitingForHandoff;
                    return RecoveryAction::Continue;
                }
                // Stage-1 can publish online and handoff between BPMP polls.
                (MonitorPhase::WaitingForStage1, BootPhase::KernelHandoff)
                    if frame.sequence >= 2 =>
                {
                    self.last_sequence = frame.sequence;
                    self.last_progress_us = now_us;
                    self.phase = MonitorPhase::WaitingForInitEl0;
                    return RecoveryAction::Continue;
                }
                (MonitorPhase::WaitingForHandoff, BootPhase::KernelHandoff) => {
                    self.last_sequence = frame.sequence;
                    self.last_progress_us = now_us;
                    self.phase = MonitorPhase::WaitingForInitEl0;
                    return RecoveryAction::Continue;
                }
                // The kernel may publish its first PID-1 EL0 syscall before the next BPMP poll.
                (
                    MonitorPhase::WaitingForStage1
                    | MonitorPhase::WaitingForHandoff
                    | MonitorPhase::WaitingForInitEl0,
                    BootPhase::InitEl0Syscall,
                ) if frame.sequence >= 3 => {
                    self.last_sequence = frame.sequence;
                    self.phase = MonitorPhase::Completed;
                    return RecoveryAction::InitEl0Observed;
                }
                (_, BootPhase::Failure) => {
                    self.last_sequence = frame.sequence;
                    return self.failure_action(recovery_image_verified);
                }
                _ => {}
            }
        }
        let timeout = match self.phase {
            MonitorPhase::WaitingForStage1 => self.stage1_timeout_us,
            MonitorPhase::WaitingForHandoff | MonitorPhase::WaitingForInitEl0 => {
                self.kernel_timeout_us
            }
            MonitorPhase::Completed | MonitorPhase::RecoveryRequested | MonitorPhase::Halted => {
                return RecoveryAction::SafeHalt;
            }
        };
        if now_us.wrapping_sub(self.last_progress_us) >= timeout {
            return self.failure_action(recovery_image_verified);
        }
        RecoveryAction::Continue
    }

    fn failure_action(&mut self, recovery_image_verified: bool) -> RecoveryAction {
        if recovery_image_verified && !self.recovery_attempted {
            self.recovery_attempted = true;
            self.phase = MonitorPhase::RecoveryRequested;
            RecoveryAction::TransferToVerifiedRecovery
        } else {
            self.phase = MonitorPhase::Halted;
            RecoveryAction::SafeHalt
        }
    }
}
