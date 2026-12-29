//! PTY slave output translation, non-blocking read paths, echo helpers, and `epoll` readiness.

use runtime_abi::syscall::{EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, Errno};

use super::ldisc::PtySlot;
use super::types::{ECHO, ECHOCTL, ECHOE, ONLCR, ONLRET, OCRNL, OPOST, VERASE};

impl PtySlot {
    pub(super) fn echo_byte(&mut self, b: u8) {
        if (self.termios.c_lflag & ECHO) == 0 {
            return;
        }
        if b == b'\n' {
            self.echo_newline();
            return;
        }
        if b < 0x20 && b != b'\t' && (self.termios.c_lflag & ECHOCTL) != 0 {
            let _ = self.s2m.push(&[b'^', b + 0x40]);
            return;
        }
        let _ = self.s2m.push_byte(b);
    }

    pub(super) fn echo_newline(&mut self) {
        if (self.termios.c_oflag & (OPOST | ONLCR)) == (OPOST | ONLCR) {
            let _ = self.s2m.push(b"\r\n");
        } else {
            let _ = self.s2m.push_byte(b'\n');
        }
    }

    pub(super) fn echo_erase_one(&mut self) {
        if (self.termios.c_lflag & ECHO) == 0 {
            return;
        }
        if (self.termios.c_lflag & ECHOE) != 0 {
            let _ = self.s2m.push(b"\x08 \x08");
        } else {
            let _ = self.s2m.push_byte(self.termios.c_cc[VERASE]);
        }
    }

    pub(super) fn process_slave_output(&mut self, data: &[u8]) -> Result<usize, Errno> {
        if self.master_refs == 0 {
            return Err(Errno::NoEnt);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let oflag = self.termios.c_oflag;
        if (oflag & OPOST) == 0 || (oflag & (ONLCR | OCRNL | ONLRET)) == 0 {
            let n = self.s2m.push(data);
            if n == 0 {
                return Err(Errno::Again);
            }
            return Ok(n);
        }

        let mut written = 0usize;
        for &b in data {
            if b == b'\n' && (oflag & ONLCR) != 0 {
                if self.s2m.free() < 2 {
                    return if written > 0 {
                        Ok(written)
                    } else {
                        Err(Errno::Again)
                    };
                }
                let _ = self.s2m.push(b"\r\n");
                written += 1;
            } else if b == b'\r' && (oflag & OCRNL) != 0 {
                if !self.s2m.push_byte(b'\n') {
                    return if written > 0 {
                        Ok(written)
                    } else {
                        Err(Errno::Again)
                    };
                }
                written += 1;
            } else if b == b'\r' && (oflag & ONLRET) != 0 {
                written += 1;
            } else {
                if !self.s2m.push_byte(b) {
                    return if written > 0 {
                        Ok(written)
                    } else {
                        Err(Errno::Again)
                    };
                }
                written += 1;
            }
        }
        Ok(written)
    }

    pub(super) fn master_read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.s2m.len() > 0 {
            return Ok(self.s2m.pop(out));
        }
        if self.slave_ever_opened && self.slave_refs == 0 {
            return Ok(0);
        }
        Err(Errno::Again)
    }

    pub(super) fn slave_read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.m2s.len() > 0 {
            return Ok(self.m2s.pop(out));
        }
        if self.eof_pending {
            self.eof_pending = false;
            return Ok(0);
        }
        if self.master_refs == 0 {
            return Ok(0);
        }
        Err(Errno::Again)
    }

    pub(super) fn poll_events(&self, is_master: bool) -> u32 {
        if !self.in_use {
            return EPOLLERR | EPOLLHUP;
        }
        let mut ev = 0u32;
        if is_master {
            let slave_closed = self.slave_ever_opened && self.slave_refs == 0;
            if self.s2m.len() > 0 {
                ev |= EPOLLIN;
            }
            if slave_closed {
                ev |= EPOLLHUP;
            } else if self.m2s.free() > 0 {
                ev |= EPOLLOUT;
            }
        } else {
            let master_closed = self.master_refs == 0;
            if self.m2s.len() > 0 || self.eof_pending {
                ev |= EPOLLIN;
            }
            if master_closed {
                ev |= EPOLLHUP;
            } else if self.s2m.free() > 0 {
                ev |= EPOLLOUT;
            }
        }
        ev
    }
}
