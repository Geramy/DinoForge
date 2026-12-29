pub mod registry;

pub use registry::{
    IRQ_WAKE_REGISTRY, IrqRegistration, IrqSourceKind, IrqWakeRegistry, MAX_IRQ_REGISTRATIONS,
};

use core::sync::atomic::{AtomicBool, Ordering};
use kernel_hal::{HalError, PlatformDevices};
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::sockets::{MAX_SOCKETS, POLLIN, SocketTable};

use super::{ActiveSyscallState, SCHEDULER, SYSCALL_STATE};

static PENDING_NIC_EPOLL_WAKE: AtomicBool = AtomicBool::new(false);
static SELF_IRQ_RESCHED_PENDING: [AtomicBool; crate::sched::MAX_CORES] =
    [const { AtomicBool::new(false) }; crate::sched::MAX_CORES];

#[inline]
pub(crate) fn take_self_irq_resched(cpu_id: u16) -> bool {
    let idx = (cpu_id as usize) % crate::sched::MAX_CORES;
    SELF_IRQ_RESCHED_PENDING[idx].swap(false, Ordering::AcqRel)
}

#[inline]
pub(super) fn take_pending_nic_epoll_wake() -> bool {
    PENDING_NIC_EPOLL_WAKE.swap(false, Ordering::AcqRel)
}

#[inline]
pub(crate) fn mark_pending_nic_epoll_wake() {
    PENDING_NIC_EPOLL_WAKE.store(true, Ordering::Release);
}

/// Telemetry returned by [`on_hardware_irq`] / [`on_hardware_irq_with_nic`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IrqDispatchReport {
    pub vector: u32,
    pub source: Option<IrqSourceKind>,
    pub irq_tasks_woken: usize,
    pub net_port_tasks_woken: usize,
    pub rx_frames_drained: u32,
}

pub(crate) struct PlatformNicAdapter<'a, P: PlatformDevices> {
    pub(crate) devs: &'a mut P,
    pub(crate) mac: [u8; 6],
    pub(crate) offloads: NicOffloads,
}

impl<P: PlatformDevices> NetDevice for PlatformNicAdapter<'_, P> {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn offloads(&self) -> NicOffloads {
        self.offloads
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        self.devs.net_tx_frame(frame)
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        self.devs.net_rx_poll(out)
    }
}

#[inline]
fn collect_rx_ports_before(sockets: &SocketTable) -> ([usize; MAX_SOCKETS], [bool; MAX_SOCKETS]) {
    let sc = sockets.slot_count().min(MAX_SOCKETS);
    let mut prev_rx = [0usize; MAX_SOCKETS];
    let mut prev_pollin = [false; MAX_SOCKETS];
    for i in 0..sc {
        if let Some(slot) = sockets.get(i) {
            prev_rx[i] = slot.rx_available();
            prev_pollin[i] = (sockets.poll_events(i) & POLLIN) != 0;
        }
    }
    (prev_rx, prev_pollin)
}

#[inline]
fn collect_rx_ports_after(
    sockets: &SocketTable,
    prev_rx: &[usize; MAX_SOCKETS],
    prev_pollin: &[bool; MAX_SOCKETS],
    ports_to_wake: &mut [u16; MAX_SOCKETS],
    port_count: &mut usize,
    overflow_wake_rx: &mut bool,
) {
    let sc = sockets.slot_count();
    for i in 0..sc {
        if let Some(slot) = sockets.get(i) {
            let (prx, ppollin) = if i < MAX_SOCKETS {
                (prev_rx[i], prev_pollin[i])
            } else {
                (0, false)
            };
            let now_rx = slot.rx_available();
            let now_pollin = (sockets.poll_events(i) & POLLIN) != 0;
            if now_rx > prx || (now_pollin && !ppollin) || now_rx > 0 {
                let port = slot.conn.local_port;
                if port != 0 {
                    if !ports_to_wake[..*port_count].contains(&port) {
                        if *port_count < MAX_SOCKETS {
                            ports_to_wake[*port_count] = port;
                            *port_count += 1;
                        } else {
                            *overflow_wake_rx = true;
                        }
                    }
                } else if i >= MAX_SOCKETS {
                    *overflow_wake_rx = true;
                }
            }
        }
    }
}

fn run_hardware_irq<F>(vector: u32, now_ns: u64, drive_fn: F) -> IrqDispatchReport
where
    F: FnOnce(Option<IrqSourceKind>, &mut [u16; MAX_SOCKETS], &mut usize, &mut bool, &mut u32),
{
    let source = IRQ_WAKE_REGISTRY
        .try_lock()
        .and_then(|mut reg| reg.record_fire(vector));
    let self_cpu = super::preempt::current_cpu_id_u16();
    let (irq_tasks_woken, sched_actions) = SCHEDULER
        .try_lock()
        .map(|mut sched| {
            sched.advance_clock_ns(now_ns);
            let woken = sched.wake_irq(vector);
            let act = sched.irq_wakeup_actions(self_cpu, now_ns);
            (woken, Some(act))
        })
        .unwrap_or((0, None));

    let mut ports_to_wake = [0u16; MAX_SOCKETS];
    let mut port_count = 0usize;
    let mut overflow_wake_rx = false;
    let mut rx_frames_drained = 0u32;
    drive_fn(
        source,
        &mut ports_to_wake,
        &mut port_count,
        &mut overflow_wake_rx,
        &mut rx_frames_drained,
    );

    let is_nic_irq = matches!(
        source,
        Some(IrqSourceKind::EthernetNic | IrqSourceKind::WifiNic)
    );
    let (net_port_tasks_woken, sched_actions) = wake_ports_on_irq(
        &ports_to_wake[..port_count],
        overflow_wake_rx,
        rx_frames_drained,
        self_cpu,
        now_ns,
        sched_actions,
    );
    finish_hardware_irq(
        is_nic_irq,
        irq_tasks_woken,
        net_port_tasks_woken,
        self_cpu,
        now_ns,
        sched_actions,
    );
    IrqDispatchReport {
        vector,
        source,
        irq_tasks_woken,
        net_port_tasks_woken,
        rx_frames_drained,
    }
}

/// Hardware-interrupt-driven wakeup dispatcher for a supplied [`NetDevice`].
pub fn on_hardware_irq_with_nic<N: NetDevice>(
    vector: u32,
    nic: Option<&mut N>,
    local_ip: [u8; 4],
    now_ns: u64,
) -> IrqDispatchReport {
    run_hardware_irq(
        vector,
        now_ns,
        |source, ports_to_wake, port_count, overflow_wake_rx, rx_frames_drained| {
            if matches!(
                source,
                Some(IrqSourceKind::EthernetNic | IrqSourceKind::WifiNic)
            ) && let Some(nic_dev) = nic
                && let Some(mut st) = SYSCALL_STATE.try_lock()
            {
                st.sync_net_slabs_from_sysconfig();
                let (prev_rx, prev_pollin) = collect_rx_ports_before(&st.sockets);
                let ActiveSyscallState {
                    ref mut sockets,
                    ref mut arp_table,
                    ..
                } = *st;
                let drive = sockets.drive_nic(nic_dev, local_ip, arp_table, now_ns);
                *rx_frames_drained = drive.rx_frames;
                collect_rx_ports_after(
                    sockets,
                    &prev_rx,
                    &prev_pollin,
                    ports_to_wake,
                    port_count,
                    overflow_wake_rx,
                );
            }
        },
    )
}

/// Platform-integrated hardware IRQ dispatcher for `PlatformDevices` (`net0` / bound NICs).
pub fn on_hardware_irq<P: PlatformDevices>(vector: u32, now_ns: u64) -> IrqDispatchReport {
    run_hardware_irq(
        vector,
        now_ns,
        |source, ports_to_wake, port_count, overflow_wake_rx, rx_frames_drained| {
            let is_nic = matches!(
                source,
                Some(IrqSourceKind::EthernetNic | IrqSourceKind::WifiNic)
            );
            if is_nic && let Some(mut st) = SYSCALL_STATE.try_lock() {
                st.sync_net_slabs_from_sysconfig();
                let dev_ptr = st.devices_ptr;
                let mac = st.net_status.mac;
                let local_ip = st.net_status.ipv4;
                let offloads = NicOffloads(st.net_status.offloads);
                if dev_ptr != 0 {
                    let (prev_rx, prev_pollin) = collect_rx_ports_before(&st.sockets);
                    let devs = unsafe { &mut *(dev_ptr as *mut P) };
                    let _ = devs.net_ack_irq();
                    let mut adapter = PlatformNicAdapter {
                        devs,
                        mac,
                        offloads,
                    };
                    let ActiveSyscallState {
                        ref mut sockets,
                        ref mut arp_table,
                        ..
                    } = *st;
                    let drive = sockets.drive_nic(&mut adapter, local_ip, arp_table, now_ns);
                    *rx_frames_drained = drive.rx_frames;
                    collect_rx_ports_after(
                        sockets,
                        &prev_rx,
                        &prev_pollin,
                        ports_to_wake,
                        port_count,
                        overflow_wake_rx,
                    );
                }
            } else if is_nic {
                mark_pending_nic_epoll_wake();
            }
        },
    )
}

fn wake_ports_on_irq(
    ports_to_wake: &[u16],
    overflow_wake_rx: bool,
    rx_frames_drained: u32,
    self_cpu: u16,
    now_ns: u64,
    prev_actions: Option<(bool, bool, Option<u64>)>,
) -> (usize, Option<(bool, bool, Option<u64>)>) {
    let mut woken = 0usize;
    let mut actions = prev_actions;
    if (!ports_to_wake.is_empty() || overflow_wake_rx || rx_frames_drained > 0)
        && let Some(mut sched) = SCHEDULER.try_lock()
    {
        sched.advance_clock_ns(now_ns);
        for &port in ports_to_wake {
            woken += sched.wake_net_port(port);
        }
        if rx_frames_drained > 0 || overflow_wake_rx {
            woken += sched.wake_net_rx(0);
        }
        actions = Some(sched.irq_wakeup_actions(self_cpu, now_ns));
    }
    (woken, actions)
}

fn finish_hardware_irq(
    is_nic_irq: bool,
    irq_tasks_woken: usize,
    net_port_tasks_woken: usize,
    self_cpu: u16,
    now_ns: u64,
    mut sched_actions: Option<(bool, bool, Option<u64>)>,
) {
    if is_nic_irq {
        if !SCHEDULER.is_locked() && !SYSCALL_STATE.is_locked() {
            // Invoked outside SYSCALL_STATE & SCHEDULER locks so `on_irq_targeted::<KernelZcIrqWakeSink>`,
            // `on_irq::<KernelIrqWakeSink>`, `poll_net_nonblocking`, and `notify_epoll_net_ready`
            // run with zero lock re-entrancy.
            crate::net_runtime::handle_nic_irq(0);
            if let Some(sched) = SCHEDULER.try_lock() {
                sched_actions = Some(sched.irq_wakeup_actions(self_cpu, now_ns));
            }
        } else {
            mark_pending_nic_epoll_wake();
        }
    }
    if let Some((self_resched, peer_resched, subtick_delta)) = sched_actions {
        if self_resched {
            SELF_IRQ_RESCHED_PENDING[(self_cpu as usize) % crate::sched::MAX_CORES]
                .store(true, Ordering::Release);
        }
        if let Some(delta) = subtick_delta {
            super::preempt::arm_subtick_timer_registered(delta);
        }
        if peer_resched {
            super::preempt::send_resched_ipi_registered();
        }
    } else if is_nic_irq || irq_tasks_woken > 0 || net_port_tasks_woken > 0 {
        super::preempt::send_resched_ipi_registered();
    }
}
