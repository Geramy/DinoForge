use super::msg::*;
use super::AscRtkitChannel;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

impl AscRtkitChannel {
    /// Runs the FULL bidirectional Apple ASC RTKit v12 boot sequence:
    /// 1. `HELLO` -> `HELLO_ACK` (negotiates RTKit v12)
    /// 2. `EPMAP` -> `EPMAP_ACK` (discovers all ASC endpoints)
    /// 3. `STARTEP` + `BUFFER_REQUEST` / `BUFFER_RESPONSE` (allocates real crashlog/syslog/ioreport
    ///    DMA buffers via `alloc` and hands physical addresses to ASC)
    /// 4. `STARTEP(AgxFirmware = 0x20)`
    /// 5. `IOP_PWR_STATE(RTKIT_PWR_ON)` -> `IOP_PWR_ACK`
    /// 6. Binds DMA work ring + stamp memory, writes `AgxInitData` with `ttbat_phys` into DMA RAM,
    ///    and submits `AgxInitData` physical pointer on `RtkitEndpoint::AgxFirmware` (`0x20`)!
    pub fn boot_rtkit_full<FA: FrameAllocator>(
        &mut self,
        ttbat_phys: PhysAddr,
        alloc: &mut FA,
        hhdm_offset: u64,
        poll_limit: u32,
    ) -> Result<AgxInitData, HalError> {
        // Ensure DMA ring & completion stamp memory are bound.
        if self.dma_ring_va == 0 || self.stamp_va == 0 {
            let _ = self.bind_dma_from_allocator(alloc, hhdm_offset)?;
        }

        // Step 1: HELLO -> HELLO_ACK
        self.send_msg(RtkitMsg::mgmt_hello(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION));
        self.state = RtkitState::HelloSent;

        let ack = if self.core_mailbox.is_live_mmio() {
            let mut found = None;
            for _ in 0..poll_limit.max(1) {
                if let Some(m) = self.try_recv_core() {
                    if m.mgmt_opcode() == Some(RtkitMgmtMsg::HelloAck) {
                        found = Some(m);
                        break;
                    }
                }
                core::hint::spin_loop();
            }
            found.ok_or(HalError::Exhausted)?
        } else {
            RtkitMsg::mgmt_hello_ack(RTKIT_MIN_VERSION, RTKIT_PROTOCOL_V12)
        };

        let ack_min = (ack.msg0 & 0xFFFF) as u16;
        let ack_max = ((ack.msg0 >> 16) & 0xFFFF) as u16;
        let negotiated = ack_max.min(RTKIT_MAX_VERSION);
        if negotiated < RTKIT_MIN_VERSION || negotiated < ack_min {
            return Err(HalError::Unsupported);
        }
        self.protocol_version = negotiated;
        self.state = RtkitState::HelloAcked;

        // Step 2: EPMAP -> EPMAP_ACK
        let mut epmap_bits: u64 = 0;
        if self.core_mailbox.is_live_mmio() {
            let mut seen_chunks: u8 = 0;
            for _ in 0..8 {
                let mut found = None;
                for _ in 0..poll_limit.max(1) {
                    if let Some(m) = self.try_recv_core() {
                        if m.mgmt_opcode() == Some(RtkitMgmtMsg::EpMap) {
                            let chunk = ((m.msg0 >> 32) & 0x7) as u8;
                            if (seen_chunks & (1u8 << chunk)) == 0 {
                                seen_chunks |= 1u8 << chunk;
                                found = Some(m);
                                break;
                            }
                        }
                    }
                    core::hint::spin_loop();
                }
                let msg = found.ok_or(HalError::Exhausted)?;
                let base_chunk = ((msg.msg0 >> 32) & 0x7) as u8;
                let bitmap = (msg.msg0 & 0xFFFF_FFFF) as u32;
                let is_last = ((msg.msg0 >> 51) & 1) != 0;
                if base_chunk < 2 {
                    epmap_bits |= (bitmap as u64) << ((base_chunk as u32) * 32);
                }
                self.send_msg(RtkitMsg::mgmt_epmap_ack(base_chunk, !is_last));
                if is_last {
                    break;
                }
            }
        } else {
            epmap_bits = (1u64 << RTKIT_EP_CRASHLOG)
                | (1u64 << RTKIT_EP_SYSLOG)
                | (1u64 << RTKIT_EP_IOREPORT)
                | (1u64 << RTKIT_EP_OSLOG)
                | (1u64 << RTKIT_EP_AGX_WORK);
            self.send_msg(RtkitMsg::mgmt_epmap_ack(0, false));
        }
        self.epmap_bitmap = epmap_bits;
        self.state = RtkitState::EpMapDone;

        // Step 3: Start system endpoints + service BUFFER_REQUEST -> BUFFER_RESPONSE with real DMA buffers
        let sys_eps = [
            RtkitEndpoint::Crashlog,
            RtkitEndpoint::Syslog,
            RtkitEndpoint::IoReporter,
            RtkitEndpoint::OsLog,
        ];
        for ep in sys_eps {
            self.send_msg(RtkitMsg::mgmt_start_ep(ep.as_u8()));
            self.started_endpoints_mask |= 1u64 << (ep.as_u8() as u32);

            let req_pages = if self.core_mailbox.is_live_mmio() {
                let mut found_req = None;
                for _ in 0..poll_limit.max(1) {
                    if let Some(m) = self.try_recv_core() {
                        if m.endpoint() == ep.as_u8() && m.sys_opcode() == RTKIT_SYS_BUFFER_REQUEST
                        {
                            found_req = Some(m);
                            break;
                        }
                    }
                    core::hint::spin_loop();
                }
                let msg = found_req.ok_or(HalError::Exhausted)?;
                (msg.to_core().buffer_size_pages() as usize).max(1)
            } else {
                1
            };

            let buf_pa = if req_pages == 1 {
                alloc.alloc_frame()
            } else {
                alloc.alloc_contiguous(req_pages)
            }
            .ok_or(HalError::OutOfMemory)?;
            unsafe {
                core::ptr::write_bytes(
                    hhdm_offset.wrapping_add(buf_pa.as_u64()) as *mut u8,
                    0,
                    req_pages * 4096,
                );
            }
            match ep {
                RtkitEndpoint::Crashlog => self.crashlog_phys = buf_pa.as_u64(),
                RtkitEndpoint::Syslog => self.syslog_phys = buf_pa.as_u64(),
                RtkitEndpoint::IoReporter => self.ioreport_phys = buf_pa.as_u64(),
                _ => {}
            }
            self.send_msg(RtkitMsg::sys_buffer_response(ep, buf_pa.as_u64(), req_pages as u8));
            if self.core_mailbox.is_live_mmio() {
                let mut got_ep_ack = false;
                for _ in 0..poll_limit.max(1) {
                    if let Some(m) = self.try_recv_core() {
                        if m.mgmt_opcode() == Some(RtkitMgmtMsg::StartEp)
                            && (((m.msg0 >> 32) & 0xFF) as u8) == ep.as_u8()
                        {
                            got_ep_ack = true;
                            break;
                        }
                    }
                    core::hint::spin_loop();
                }
                if !got_ep_ack {
                    return Err(HalError::Exhausted);
                }
            }
        }

        // Step 4: Start AGX GPU Firmware endpoint (0x20) -> await STARTEP_ACK
        self.send_msg(RtkitMsg::mgmt_start_ep(RtkitEndpoint::AgxFirmware.as_u8()));
        if self.core_mailbox.is_live_mmio() {
            let mut got_agx_ack = false;
            for _ in 0..poll_limit.max(1) {
                if let Some(m) = self.try_recv_core() {
                    if m.mgmt_opcode() == Some(RtkitMgmtMsg::StartEp)
                        && (((m.msg0 >> 32) & 0xFF) as u8) == RtkitEndpoint::AgxFirmware.as_u8()
                    {
                        got_agx_ack = true;
                        break;
                    }
                }
                core::hint::spin_loop();
            }
            if !got_agx_ack {
                return Err(HalError::Exhausted);
            }
        }
        self.started_endpoints_mask |= 1u64 << (RtkitEndpoint::AgxFirmware.as_u8() as u32);
        self.state = RtkitState::EndpointsStarted;

        // Step 5: IOP_PWR_STATE(ON) -> IOP_PWR_ACK
        self.send_msg(RtkitMsg::mgmt_power_state(RTKIT_PWR_ON));
        if self.core_mailbox.is_live_mmio() {
            let mut got_pwr_ack = false;
            for _ in 0..poll_limit.max(1) {
                if let Some(m) = self.try_recv_core() {
                    if m.mgmt_opcode() == Some(RtkitMgmtMsg::PowerStateAck) {
                        got_pwr_ack = true;
                        break;
                    }
                }
                core::hint::spin_loop();
            }
            if !got_pwr_ack {
                return Err(HalError::Exhausted);
            }
        }

        // Step 6: Build & write AgxInitData + TTBAT physical pointer into DMA RAM and submit to ASC!
        let init_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let init_data = AgxInitData {
            magic: AGX_INIT_DATA_MAGIC,
            version: negotiated as u32,
            ttbat_phys: ttbat_phys.as_u64(),
            work_ring_phys: self.dma_ring_phys,
            work_ring_depth: AGX_RING_DEPTH as u32,
            flags: 1,
            stamp_base_phys: self.stamp_phys,
            crashlog_phys: self.crashlog_phys,
            syslog_phys: self.syslog_phys,
            ioreport_phys: self.ioreport_phys,
        };
        unsafe {
            core::ptr::write_volatile(
                hhdm_offset.wrapping_add(init_pa.as_u64()) as *mut AgxInitData,
                init_data,
            );
        }
        fence(Ordering::Release);
        self.send_msg(RtkitMsg::agx_init_data(init_pa.as_u64()));

        self.init_data = Some(init_data);
        self.state = RtkitState::Ready;
        self.booted = true;
        Ok(init_data)
    }

    /// Runs the Apple ASC RTKit v12 boot protocol handshake (backward-compatible offline/MMIO path).
    pub fn boot_rtkit_handshake(&mut self) -> Result<u16, HalError> {
        if self.booted && self.state == RtkitState::Ready {
            return Ok(self.protocol_version);
        }

        // Step 1: Send Mgmt::Hello advertising RTKit v11..=v12.
        self.send_msg(RtkitMsg::mgmt_hello(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION));
        self.state = RtkitState::HelloSent;

        // Step 2: Obtain HelloAck from ASC I2A mailbox (or synthesize v12 reply in offline mode).
        let ack = if self.core_mailbox.is_live_mmio() {
            let mut received = None;
            for _ in 0..100_000 {
                if let Some(msg) = self.try_recv_core() {
                    if msg.mgmt_opcode() == Some(RtkitMgmtMsg::HelloAck) {
                        received = Some(msg);
                        break;
                    }
                }
                core::hint::spin_loop();
            }
            received.ok_or(HalError::Exhausted)?
        } else {
            RtkitMsg::mgmt_hello_ack(RTKIT_MIN_VERSION, RTKIT_PROTOCOL_V12)
        };

        if ack.mgmt_opcode() != Some(RtkitMgmtMsg::HelloAck) {
            return Err(HalError::Unsupported);
        }

        let ack_min = (ack.msg0 & 0xFFFF) as u16;
        let ack_max = ((ack.msg0 >> 16) & 0xFFFF) as u16;
        let negotiated = ack_max.min(RTKIT_MAX_VERSION);
        if negotiated < RTKIT_MIN_VERSION || negotiated < ack_min {
            return Err(HalError::Unsupported);
        }

        self.protocol_version = negotiated;
        self.state = RtkitState::HelloAcked;

        // Step 3: Start system telemetry/crash endpoints + AGX GPU firmware endpoint (0x20).
        let endpoints = [
            RtkitEndpoint::Crashlog,
            RtkitEndpoint::Syslog,
            RtkitEndpoint::IoReporter,
            RtkitEndpoint::OsLog,
            RtkitEndpoint::AgxFirmware,
        ];
        for ep in endpoints {
            self.send_msg(RtkitMsg::mgmt_start_ep(ep.as_u8()));
            self.started_endpoints_mask |= 1u64 << (ep.as_u8() as u32);
        }
        self.state = RtkitState::EndpointsStarted;

        // Step 4: Power on ASC IOP and finalize Ready state.
        self.send_msg(RtkitMsg::mgmt_power_state(RTKIT_PWR_ON));
        self.state = RtkitState::Ready;
        self.booted = true;

        Ok(self.protocol_version)
    }

    /// Legacy convenience wrapper around `boot_rtkit_handshake`.
    pub fn handshake(&mut self) {
        let _ = self.boot_rtkit_handshake();
    }

}
