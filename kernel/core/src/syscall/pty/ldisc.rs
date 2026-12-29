//! PTY slot state, POSIX canonical/raw input line discipline, and `ISIG` handling.

use alloc::vec::Vec;
use runtime_abi::syscall::Errno;

use super::ring::PtyRing;
use super::types::{
    ECHO, ECHOCTL, ECHOK, ECHOKE, ECHONL, ICANON, ICRNL, IGNCR, INLCR, ISIG, IUTF8, NOFLSH,
    PTY_BUF_CAP, PtySignalEvent, PtyWriteResult, SIGINT, SIGQUIT, SIGTSTP, Termios, VEOF, VEOL,
    VERASE, VINTR, VKILL, VQUIT, VSUSP, Winsize, next_gen,
};

pub struct PtySlot {
    pub(super) in_use: bool,
    pub(super) gen_id: u16,
    pub(super) pts_index: u32,
    pub(super) locked: bool,
    pub(super) slave_ever_opened: bool,
    pub(super) master_refs: u16,
    pub(super) slave_refs: u16,
    pub(super) fg_pgid: u32,
    pub(super) session_pid: u32,
    pub(super) winch_seq: u64,
    pub(super) termios: Termios,
    pub(super) winsize: Winsize,
    pub(super) m2s: PtyRing,
    pub(super) s2m: PtyRing,
    pub(super) canon_line: Vec<u8>,
    pub(super) eof_pending: bool,
}

impl PtySlot {
    pub(super) const fn empty(idx: usize) -> Self {
        Self {
            in_use: false,
            gen_id: 1,
            pts_index: idx as u32,
            locked: true,
            slave_ever_opened: false,
            master_refs: 0,
            slave_refs: 0,
            fg_pgid: 0,
            session_pid: 0,
            winch_seq: 0,
            termios: Termios::default_pty(),
            winsize: Winsize::default_pty(),
            m2s: PtyRing::new(),
            s2m: PtyRing::new(),
            canon_line: Vec::new(),
            eof_pending: false,
        }
    }

    pub(super) fn reset(&mut self) {
        self.in_use = false;
        self.gen_id = next_gen(self.gen_id);
        self.locked = true;
        self.slave_ever_opened = false;
        self.master_refs = 0;
        self.slave_refs = 0;
        self.fg_pgid = 0;
        self.session_pid = 0;
        self.winch_seq = 0;
        self.termios = Termios::default_pty();
        self.winsize = Winsize::default_pty();
        self.m2s.reset_free();
        self.s2m.reset_free();
        self.canon_line = Vec::new();
        self.eof_pending = false;
    }

    pub(super) fn flush_canon_to_m2s(&mut self) -> bool {
        if self.canon_line.is_empty() {
            return false;
        }
        let pushed = self.m2s.push(&self.canon_line);
        if pushed > 0 {
            self.canon_line.drain(..pushed);
            true
        } else {
            false
        }
    }

    pub(super) fn process_master_input(&mut self, data: &[u8]) -> Result<PtyWriteResult, Errno> {
        if self.slave_ever_opened && self.slave_refs == 0 {
            return Err(Errno::NoEnt);
        }
        if data.is_empty() {
            return Ok(PtyWriteResult {
                written: 0,
                signal: None,
                changed: false,
            });
        }

        let iflag = self.termios.c_iflag;
        let lflag = self.termios.c_lflag;
        let is_canon = (lflag & ICANON) != 0;
        let is_sig = (lflag & ISIG) != 0;

        // Fast raw binary path when no input translations, no ISIG, no ICANON, and no ECHO are active.
        if !is_canon
            && !is_sig
            && (lflag & ECHO) == 0
            && (iflag & (ICRNL | INLCR | IGNCR)) == 0
        {
            let pushed = self.m2s.push(data);
            if pushed == 0 {
                return Err(Errno::Again);
            }
            return Ok(PtyWriteResult {
                written: pushed,
                signal: None,
                changed: true,
            });
        }

        let mut written = 0usize;
        let mut signal_out: Option<PtySignalEvent> = None;
        let mut changed = false;

        for &raw_b in data {
            let b = if raw_b == b'\r' {
                if (iflag & IGNCR) != 0 {
                    written += 1;
                    continue;
                }
                if (iflag & ICRNL) != 0 { b'\n' } else { b'\r' }
            } else if raw_b == b'\n' && (iflag & INLCR) != 0 {
                b'\r'
            } else {
                raw_b
            };

            if is_sig {
                let sig = if b == self.termios.c_cc[VINTR] && b != 0 {
                    Some(SIGINT)
                } else if b == self.termios.c_cc[VQUIT] && b != 0 {
                    Some(SIGQUIT)
                } else if b == self.termios.c_cc[VSUSP] && b != 0 {
                    Some(SIGTSTP)
                } else {
                    None
                };
                if let Some(signo) = sig {
                    written += 1;
                    if (lflag & NOFLSH) == 0 {
                        self.m2s.clear();
                        self.s2m.clear();
                        self.canon_line.clear();
                        self.eof_pending = false;
                    }
                    if (lflag & ECHO) != 0 {
                        if (lflag & ECHOCTL) != 0 {
                            let _ = self.s2m.push(&[b'^', b.wrapping_add(0x40)]);
                        }
                        if is_canon {
                            self.echo_newline();
                        }
                    }
                    if self.fg_pgid != 0 {
                        signal_out = Some(PtySignalEvent {
                            target_pid: self.fg_pgid,
                            signal: signo,
                        });
                    }
                    changed = true;
                    continue;
                }
            }

            if !is_canon {
                if self.m2s.free() == 0 {
                    if written == 0 && signal_out.is_none() {
                        return Err(Errno::Again);
                    }
                    break;
                }
                let _ = self.m2s.push_byte(b);
                self.echo_byte(b);
                written += 1;
                changed = true;
                continue;
            }

            // Canonical (`ICANON`) line editing
            let verase = self.termios.c_cc[VERASE];
            let vkill = self.termios.c_cc[VKILL];
            let veof = self.termios.c_cc[VEOF];
            let veol = self.termios.c_cc[VEOL];

            if (verase != 0 && b == verase) || b == 0x08 {
                if !self.canon_line.is_empty() {
                    // Pop whole UTF-8 codepoint if IUTF8 is set, else 1 byte.
                    if (iflag & IUTF8) != 0 {
                        while let Some(last) = self.canon_line.pop() {
                            if (last & 0xC0) != 0x80 {
                                break;
                            }
                        }
                    } else {
                        self.canon_line.pop();
                    }
                    self.echo_erase_one();
                    changed = true;
                }
                written += 1;
                continue;
            }

            if vkill != 0 && b == vkill {
                if !self.canon_line.is_empty() {
                    let count = if (lflag & ECHOKE) != 0 {
                        self.canon_line.len()
                    } else {
                        0
                    };
                    self.canon_line.clear();
                    if (lflag & ECHO) != 0 {
                        if (lflag & ECHOKE) != 0 {
                            for _ in 0..count {
                                let _ = self.s2m.push(b"\x08 \x08");
                            }
                        } else if (lflag & ECHOK) != 0 {
                            self.echo_newline();
                        }
                    }
                    changed = true;
                }
                written += 1;
                continue;
            }

            if veof != 0 && b == veof {
                if self.canon_line.is_empty() {
                    self.eof_pending = true;
                } else {
                    let _ = self.flush_canon_to_m2s();
                }
                written += 1;
                changed = true;
                continue;
            }

            if b == b'\n' || (veol != 0 && b == veol) {
                if self.canon_line.len() < PTY_BUF_CAP {
                    self.canon_line.push(b);
                }
                if (lflag & (ECHO | ECHONL)) != 0 {
                    if b == b'\n' {
                        self.echo_newline();
                    } else {
                        self.echo_byte(b);
                    }
                }
                if !self.flush_canon_to_m2s() && self.m2s.free() == 0 && written == 0 {
                    return Err(Errno::Again);
                }
                written += 1;
                changed = true;
                continue;
            }

            if self.canon_line.len() >= PTY_BUF_CAP {
                if written == 0 && signal_out.is_none() {
                    return Err(Errno::Again);
                }
                break;
            }
            self.canon_line.push(b);
            self.echo_byte(b);
            written += 1;
            changed = true;
        }

        Ok(PtyWriteResult {
            written,
            signal: signal_out,
            changed,
        })
    }
}
