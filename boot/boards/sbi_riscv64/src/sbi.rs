//! RISC-V OpenSBI v0.2/v2.0 `ecall` interface (Base, DBCN console, HSM, TIME, SRST)
//! with deterministic host mock transport (`SbiTransportMode::Mock`).

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
use core::arch::asm;

/// OpenSBI Extension IDs.
pub const SBI_EXT_LEGACY_PUTCHAR: usize = 0x01;
pub const SBI_EXT_BASE: usize = 0x10;
pub const SBI_EXT_TIME: usize = 0x5449_4D45;
pub const SBI_EXT_HSM: usize = 0x4853_4D;
pub const SBI_EXT_SRST: usize = 0x5352_5354;
pub const SBI_EXT_DBCN: usize = 0x4442_434E;

/// SBI error codes.
pub const SBI_SUCCESS: isize = 0;
pub const SBI_ERR_FAILED: isize = -1;
pub const SBI_ERR_NOT_SUPPORTED: isize = -2;
pub const SBI_ERR_INVALID_PARAM: isize = -3;
pub const SBI_ERR_DENIED: isize = -4;
pub const SBI_ERR_INVALID_ADDRESS: isize = -5;
pub const SBI_ERR_ALREADY_AVAILABLE: isize = -6;

/// SBI HSM hart status values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum HartStatus {
    Started = 0,
    Stopped = 1,
    StartPending = 2,
    StopPending = 3,
    Suspended = 4,
    SuspendPending = 5,
    ResumePending = 6,
}

impl HartStatus {
    pub const fn from_raw(v: isize) -> Option<Self> {
        match v {
            0 => Some(Self::Started),
            1 => Some(Self::Stopped),
            2 => Some(Self::StartPending),
            3 => Some(Self::StopPending),
            4 => Some(Self::Suspended),
            5 => Some(Self::SuspendPending),
            6 => Some(Self::ResumePending),
            _ => None,
        }
    }
}

/// SBI return pair `(error, value)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbiRet {
    pub error: isize,
    pub value: isize,
}

impl SbiRet {
    pub fn into_result(self) -> Result<usize, isize> {
        if self.error == SBI_SUCCESS {
            Ok(self.value as usize)
        } else {
            Err(self.error)
        }
    }
}

/// Recorded SBI call & console output for deterministic host unit tests.
#[derive(Debug, Clone)]
pub struct MockSbiState {
    pub spec_version: usize,
    pub impl_id: usize,
    pub dbcn_supported: bool,
    pub hsm_supported: bool,
    pub started_harts: u64,
    pub console_buf: [u8; 512],
    pub console_len: usize,
    pub last_timer_deadline: u64,
}

impl MockSbiState {
    pub const fn new() -> Self {
        Self {
            spec_version: 0x0200_0000, // SBI v2.0
            impl_id: 1,                // OpenSBI
            dbcn_supported: true,
            hsm_supported: true,
            started_harts: 1, // boot hart 0 started
            console_buf: [0; 512],
            console_len: 0,
            last_timer_deadline: 0,
        }
    }

    pub fn console_bytes(&self) -> &[u8] {
        &self.console_buf[..self.console_len]
    }

    fn push_console(&mut self, b: u8) {
        if self.console_len < self.console_buf.len() {
            self.console_buf[self.console_len] = b;
            self.console_len += 1;
        }
    }

    pub fn handle_ecall(&mut self, ext: usize, fid: usize, a0: usize, a1: usize, _a2: usize) -> SbiRet {
        match ext {
            SBI_EXT_BASE => match fid {
                0 => SbiRet {
                    error: SBI_SUCCESS,
                    value: self.spec_version as isize,
                },
                1 => SbiRet {
                    error: SBI_SUCCESS,
                    value: self.impl_id as isize,
                },
                3 => {
                    let avail = match a0 {
                        SBI_EXT_BASE | SBI_EXT_TIME | SBI_EXT_SRST => 1,
                        SBI_EXT_DBCN => isize::from(self.dbcn_supported),
                        SBI_EXT_HSM => isize::from(self.hsm_supported),
                        _ => 0,
                    };
                    SbiRet {
                        error: SBI_SUCCESS,
                        value: avail,
                    }
                }
                _ => SbiRet {
                    error: SBI_ERR_NOT_SUPPORTED,
                    value: 0,
                },
            },
            SBI_EXT_DBCN => {
                if !self.dbcn_supported {
                    return SbiRet {
                        error: SBI_ERR_NOT_SUPPORTED,
                        value: 0,
                    };
                }
                match fid {
                    2 => {
                        self.push_console((a0 & 0xFF) as u8);
                        SbiRet {
                            error: SBI_SUCCESS,
                            value: 0,
                        }
                    }
                    _ => SbiRet {
                        error: SBI_ERR_NOT_SUPPORTED,
                        value: 0,
                    },
                }
            }
            SBI_EXT_LEGACY_PUTCHAR => {
                self.push_console((a0 & 0xFF) as u8);
                SbiRet {
                    error: SBI_SUCCESS,
                    value: 0,
                }
            }
            SBI_EXT_HSM => {
                if !self.hsm_supported {
                    return SbiRet {
                        error: SBI_ERR_NOT_SUPPORTED,
                        value: 0,
                    };
                }
                match fid {
                    0 => {
                        // hart_start(hartid=a0, start_addr=a1, opaque=a2)
                        if a0 >= 64 || a1 == 0 {
                            return SbiRet {
                                error: SBI_ERR_INVALID_PARAM,
                                value: 0,
                            };
                        }
                        if (self.started_harts & (1u64 << a0)) != 0 {
                            return SbiRet {
                                error: SBI_ERR_ALREADY_AVAILABLE,
                                value: 0,
                            };
                        }
                        self.started_harts |= 1u64 << a0;
                        SbiRet {
                            error: SBI_SUCCESS,
                            value: 0,
                        }
                    }
                    1 => {
                        // hart_stop
                        self.started_harts &= !(1u64 << (a0 & 63));
                        SbiRet {
                            error: SBI_SUCCESS,
                            value: 0,
                        }
                    }
                    2 => {
                        // hart_get_status(hartid=a0)
                        if a0 >= 64 {
                            return SbiRet {
                                error: SBI_ERR_INVALID_PARAM,
                                value: 0,
                            };
                        }
                        let st = if (self.started_harts & (1u64 << a0)) != 0 {
                            HartStatus::Started as isize
                        } else {
                            HartStatus::Stopped as isize
                        };
                        SbiRet {
                            error: SBI_SUCCESS,
                            value: st,
                        }
                    }
                    _ => SbiRet {
                        error: SBI_ERR_NOT_SUPPORTED,
                        value: 0,
                    },
                }
            }
            SBI_EXT_TIME => {
                self.last_timer_deadline = a0 as u64;
                SbiRet {
                    error: SBI_SUCCESS,
                    value: 0,
                }
            }
            _ => SbiRet {
                error: SBI_ERR_NOT_SUPPORTED,
                value: 0,
            },
        }
    }
}

impl Default for MockSbiState {
    fn default() -> Self {
        Self::new()
    }
}

/// Raw SBI `ecall` (bare-metal `riscv64`) or `MockSbiState` dispatch in host tests.
#[inline]
pub fn sbi_ecall(
    ext: usize,
    fid: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    mock: Option<&mut MockSbiState>,
) -> SbiRet {
    if let Some(m) = mock {
        return m.handle_ecall(ext, fid, a0, a1, a2);
    }
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        let err: isize;
        let val: isize;
        unsafe {
            asm!(
                "ecall",
                in("a7") ext,
                in("a6") fid,
                inlateout("a0") a0 => err,
                inlateout("a1") a1 => val,
                in("a2") a2,
                options(nomem, nostack)
            );
        }
        SbiRet {
            error: err,
            value: val,
        }
    }
    #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
    {
        let _ = (ext, fid, a0, a1, a2);
        SbiRet {
            error: SBI_ERR_NOT_SUPPORTED,
            value: 0,
        }
    }
}

pub fn sbi_spec_version(mock: Option<&mut MockSbiState>) -> Result<usize, isize> {
    sbi_ecall(SBI_EXT_BASE, 0, 0, 0, 0, mock).into_result()
}

pub fn sbi_probe_extension(ext: usize, mock: Option<&mut MockSbiState>) -> bool {
    sbi_ecall(SBI_EXT_BASE, 3, ext, 0, 0, mock)
        .into_result()
        .is_ok_and(|v| v != 0)
}

pub fn sbi_console_write_byte(byte: u8, mut mock: Option<&mut MockSbiState>) {
    let ret = sbi_ecall(SBI_EXT_DBCN, 2, byte as usize, 0, 0, mock.as_deref_mut());
    if ret.error != SBI_SUCCESS {
        let _ = sbi_ecall(SBI_EXT_LEGACY_PUTCHAR, 0, byte as usize, 0, 0, mock);
    }
}

pub fn sbi_console_write_str(s: &str, mut mock: Option<&mut MockSbiState>) {
    for b in s.bytes() {
        if b == b'\n' {
            sbi_console_write_byte(b'\r', mock.as_deref_mut());
        }
        sbi_console_write_byte(b, mock.as_deref_mut());
    }
}

pub fn sbi_hart_start(
    hartid: usize,
    start_addr: u64,
    opaque: u64,
    mock: Option<&mut MockSbiState>,
) -> Result<(), isize> {
    sbi_ecall(
        SBI_EXT_HSM,
        0,
        hartid,
        start_addr as usize,
        opaque as usize,
        mock,
    )
    .into_result()
    .map(|_| ())
}

pub fn sbi_hart_status(
    hartid: usize,
    mock: Option<&mut MockSbiState>,
) -> Result<HartStatus, isize> {
    let raw = sbi_ecall(SBI_EXT_HSM, 2, hartid, 0, 0, mock).into_result()?;
    HartStatus::from_raw(raw as isize).ok_or(SBI_ERR_FAILED)
}

pub fn sbi_set_timer(stime_value: u64, mock: Option<&mut MockSbiState>) -> Result<(), isize> {
    sbi_ecall(SBI_EXT_TIME, 0, stime_value as usize, 0, 0, mock)
        .into_result()
        .map(|_| ())
}
