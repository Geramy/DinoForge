use kernel_core::sched::{CoreTopology, Scheduler, TaskState};
use kernel_hal::TaskContext;

#[derive(Debug, Default)]
struct MockCtx {
    _entry_arg: usize,
    _stack_top: u64,
}

impl TaskContext for MockCtx {
    fn empty() -> Self {
        Self::default()
    }
    fn new_kernel_thread(_entry: fn(usize) -> !, arg: usize, stack_top: u64) -> Self {
        Self {
            _entry_arg: arg,
            _stack_top: stack_top,
        }
    }
}

fn test_topology() -> CoreTopology {
    // 4 cores: core 0 = KernelHousekeeping, cores 1..=3 = SharedUser, exclusive pinning enabled.
    CoreTopology::new_for_cores(4, 0b0001, 0b1110, true)
}

#[test]
fn priority_scheduling_preempts_lower_priority() {
    let mut sched = Scheduler::<MockCtx>::new(test_topology());
    let p_low = sched.spawn_task(10, 4, 0xF, MockCtx::empty()).unwrap();
    let p_mid = sched.spawn_task(50, 4, 0xF, MockCtx::empty()).unwrap();

    let chosen = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(chosen).unwrap().pid, p_mid);

    // Spawn a higher-priority task -> must flag need_resched and preempt p_mid.
    let p_high = sched.spawn_task(200, 4, 0xF, MockCtx::empty()).unwrap();
    assert!(sched.need_resched(1));
    let chosen2 = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(chosen2).unwrap().pid, p_high);

    // Exit high, then mid -> low finally runs.
    sched.exit_current_on(1, 7);
    assert_eq!(sched.wait_pid(p_high), Some(7));
    let next_mid = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(next_mid).unwrap().pid, p_mid);
    sched.exit_current_on(1, 0);
    assert_eq!(sched.wait_pid(p_mid), Some(0));
    let next_low = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(next_low).unwrap().pid, p_low);
}

#[test]
fn round_robin_preemption_rotates_equal_priority_tasks() {
    let mut sched = Scheduler::<MockCtx>::new(test_topology());
    let p1 = sched.spawn_task(100, 2, 0b0010, MockCtx::empty()).unwrap();
    let p2 = sched.spawn_task(100, 2, 0b0010, MockCtx::empty()).unwrap();
    let p3 = sched.spawn_task(100, 2, 0b0010, MockCtx::empty()).unwrap();

    // First pick -> p1
    let s1 = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(s1).unwrap().pid, p1);

    // Tick 1: quantum 2 -> 1 (no resched yet)
    assert!(!sched.on_timer_tick(10_000_000));
    let still_p1 = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(still_p1).unwrap().pid, p1);

    // Tick 2: quantum 1 -> 0 (preempts to p2!)
    assert!(sched.on_timer_tick(20_000_000));
    let s2 = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(s2).unwrap().pid, p2);

    // Two more ticks -> preempts to p3
    assert!(!sched.on_timer_tick(30_000_000));
    assert!(sched.on_timer_tick(40_000_000));
    let s3 = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(s3).unwrap().pid, p3);

    // Voluntary yield rotates back to p1
    sched.yield_current_on(1);
    let s4 = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(s4).unwrap().pid, p1);
}

#[test]
fn exclusive_core_lease_isolates_core_from_unleased_tasks() {
    let mut sched = Scheduler::<MockCtx>::new(test_topology());
    let leased_pid = sched.spawn_task(50, 4, 0xF, MockCtx::empty()).unwrap();
    let high_unleased = sched.spawn_task(255, 4, 0xF, MockCtx::empty()).unwrap();

    let lease = sched.pin_task_exclusive(leased_pid, Some(2)).unwrap();
    assert_eq!(lease.core_id, 2);

    // Core 2 MUST run leased_pid even though high_unleased has priority 255!
    let c2 = sched.pick_next(2).unwrap();
    assert_eq!(sched.task(c2).unwrap().pid, leased_pid);

    // Put leased_pid to sleep -> Core 2 MUST stay idle (None), NEVER running high_unleased!
    sched.sleep_until_on(2, 1_000_000);
    assert!(
        sched.pick_next(2).is_none(),
        "unleased task must NEVER execute on an exclusively leased core"
    );

    // Meanwhile Core 1 (SharedUser) gladly runs high_unleased.
    let c1 = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(c1).unwrap().pid, high_unleased);

    // Releasing lease allows shared tasks back onto Core 2.
    sched.unpin_task(leased_pid, 0xF);
    sched.yield_current_on(1);
    let c2_after = sched.pick_next(2).unwrap();
    assert_eq!(sched.task(c2_after).unwrap().pid, high_unleased);
}

#[test]
fn sleep_until_and_timer_tick_wakeup() {
    let mut sched = Scheduler::<MockCtx>::new(test_topology());
    let sleeper = sched.spawn_task(100, 4, 0b0010, MockCtx::empty()).unwrap();
    let idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx).unwrap().pid, sleeper);

    sched.sleep_until_on(1, 50_000_000);
    assert_eq!(
        sched.task(idx).unwrap().state,
        TaskState::BlockedSleep { wake_ns: 50_000_000 }
    );
    assert!(sched.pick_next(1).is_none());

    // Before deadline: stays asleep.
    assert!(!sched.on_timer_tick(49_999_999));
    assert!(sched.pick_next(1).is_none());

    // At deadline: wakes up and gets scheduled.
    assert!(sched.on_timer_tick(50_000_000));
    let woken = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(woken).unwrap().pid, sleeper);
}

#[test]
fn real_futex_wait_and_fifo_wake() {
    let mut sched = Scheduler::<MockCtx>::new(test_topology());
    let p1 = sched.spawn_task(80, 4, 0xF, MockCtx::empty()).unwrap();
    let p2 = sched.spawn_task(80, 4, 0xF, MockCtx::empty()).unwrap();
    let p3 = sched.spawn_task(80, 4, 0xF, MockCtx::empty()).unwrap();
    let t1 = sched.task(sched.find_by_pid(p1).unwrap()).unwrap().tid;
    let t2 = sched.task(sched.find_by_pid(p2).unwrap()).unwrap().tid;
    let t3 = sched.task(sched.find_by_pid(p3).unwrap()).unwrap().tid;

    let addr = 0x1000_2000u64;

    // Value mismatch -> does NOT block (returns Ok(false)).
    assert_eq!(sched.futex_wait(t1, addr, 99, 0), Ok(false));
    assert_eq!(
        sched.task(sched.find_by_tid(t1).unwrap()).unwrap().state,
        TaskState::Ready
    );

    // Matching value -> blocks all 3 in FIFO order.
    assert_eq!(sched.futex_wait(t1, addr, 0, 0), Ok(true));
    assert_eq!(sched.futex_wait(t2, addr, 0, 0), Ok(true));
    assert_eq!(sched.futex_wait(t3, addr, 0, 0), Ok(true));

    assert!(sched.pick_next(1).is_none());

    // Wake on a different address wakes 0.
    assert_eq!(sched.futex_wake(addr + 4, 10), 0);

    // Wake 1 -> wakes t1 (oldest waiter) only.
    assert_eq!(sched.futex_wake(addr, 1), 1);
    assert_eq!(
        sched.task(sched.find_by_tid(t1).unwrap()).unwrap().state,
        TaskState::Ready
    );
    assert_eq!(
        sched.task(sched.find_by_tid(t2).unwrap()).unwrap().state,
        TaskState::BlockedFutex { addr }
    );

    // Wake up to 5 -> wakes remaining 2 (t2, t3) and returns exact count 2.
    assert_eq!(sched.futex_wake(addr, 5), 2);
    assert_eq!(
        sched.task(sched.find_by_tid(t2).unwrap()).unwrap().state,
        TaskState::Ready
    );
    assert_eq!(
        sched.task(sched.find_by_tid(t3).unwrap()).unwrap().state,
        TaskState::Ready
    );
}

#[test]
fn exit_and_wait_pid_reap_reuses_slots_and_releases_lease() {
    let mut sched = Scheduler::<MockCtx>::new(test_topology());
    let p = sched.spawn_task(100, 4, 0xF, MockCtx::empty()).unwrap();
    let _lease = sched.pin_task_exclusive(p, Some(3)).unwrap();
    assert_eq!(sched.topology().count_by_role(), (1, 2, 1));

    let idx = sched.pick_next(3).unwrap();
    assert_eq!(sched.task(idx).unwrap().pid, p);
    assert_eq!(sched.wait_pid(p), None);

    sched.exit_current_on(3, -42);
    // Lease must be released immediately on exit!
    assert_eq!(sched.topology().count_by_role(), (1, 3, 0));
    assert_eq!(sched.wait_pid(p), Some(-42));
    assert_eq!(sched.active_task_count(), 0);
    // Second wait_pid returns None (already reaped).
    assert_eq!(sched.wait_pid(p), None);
}

#[test]
fn hw_irq_wakeup_listening_tcp_udp_port_443() {
    let mut sched = Scheduler::<MockCtx>::new(test_topology());
    let p_https_1 = sched.spawn_task(120, 4, 0b0010, MockCtx::empty()).unwrap();
    let p_https_2 = sched.spawn_task(120, 4, 0b0010, MockCtx::empty()).unwrap();
    let p_dns = sched.spawn_task(120, 4, 0b0010, MockCtx::empty()).unwrap();

    let t1 = sched.task(sched.find_by_pid(p_https_1).unwrap()).unwrap().tid;
    let t2 = sched.task(sched.find_by_pid(p_https_2).unwrap()).unwrap().tid;
    let t_dns = sched.task(sched.find_by_pid(p_dns).unwrap()).unwrap().tid;

    // Pick t1 so it is actively running on CPU 1, then block on port 443.
    let running = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(running).unwrap().tid, t1);
    sched.block_on_net_port(t1, 443).unwrap();
    sched.block_on_net_port(t2, 443).unwrap();
    sched.block_on_net_port(t_dns, 53).unwrap();

    assert_eq!(
        sched.task(sched.find_by_tid(t1).unwrap()).unwrap().state,
        TaskState::BlockedNetPort { port: 443 }
    );
    assert!(sched.pick_next(1).is_none());

    // Packet on unrelated port 80 wakes nobody.
    assert_eq!(sched.wake_net_port(80), 0);
    assert!(!sched.need_resched(1));

    // NIC RX interrupt delivers packet to TCP/UDP port 443 -> wakes BOTH port-443 waiters!
    assert_eq!(sched.wake_net_port(443), 2);
    assert!(sched.need_resched(1));
    assert_eq!(
        sched.task(sched.find_by_tid(t1).unwrap()).unwrap().state,
        TaskState::Ready
    );
    assert_eq!(
        sched.task(sched.find_by_tid(t2).unwrap()).unwrap().state,
        TaskState::Ready
    );
    // Port 53 waiter stays blocked.
    assert_eq!(
        sched.task(sched.find_by_tid(t_dns).unwrap()).unwrap().state,
        TaskState::BlockedNetPort { port: 53 }
    );

    let next = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(next).unwrap().tid, t1);
}

#[test]
fn hw_irq_wakeup_wifi_rx_mlme_vector() {
    let mut sched = Scheduler::<MockCtx>::new(test_topology());
    let p_wifi = sched.spawn_task(180, 4, 0b0100, MockCtx::empty()).unwrap();
    let t_wifi = sched.task(sched.find_by_pid(p_wifi).unwrap()).unwrap().tid;

    const WIFI_RX_MLME_VEC: u32 = 0x45;
    let idx = sched.pick_next(2).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_wifi);

    sched.block_on_irq(t_wifi, WIFI_RX_MLME_VEC).unwrap();
    assert_eq!(
        sched.task(idx).unwrap().state,
        TaskState::BlockedIrq {
            irq_vector: WIFI_RX_MLME_VEC
        }
    );
    assert!(sched.pick_next(2).is_none());

    // Different IRQ vector does not wake Wi-Fi MLME task.
    assert_eq!(sched.wake_irq(WIFI_RX_MLME_VEC + 1), 0);
    assert!(!sched.need_resched(2));

    // Wi-Fi MSI-X RX/MLME vector fires -> immediately Ready + need_resched on CPU 2!
    assert_eq!(sched.wake_irq(WIFI_RX_MLME_VEC), 1);
    assert!(sched.need_resched(2));
    let woken = sched.pick_next(2).unwrap();
    assert_eq!(sched.task(woken).unwrap().tid, t_wifi);
}

#[test]
fn hw_irq_wakeup_usb4_tb5_nhi_hotplug_interrupt() {
    let mut sched = Scheduler::<MockCtx>::new(test_topology());
    let p_nhi = sched.spawn_task(200, 4, 0b0001, MockCtx::empty()).unwrap();
    let t_nhi = sched.task(sched.find_by_pid(p_nhi).unwrap()).unwrap().tid;

    const USB4_NHI_HOTPLUG_VEC: u32 = 0x50;
    let idx = sched.pick_next(0).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_nhi);

    sched.block_on_irq(t_nhi, USB4_NHI_HOTPLUG_VEC).unwrap();
    assert!(sched.pick_next(0).is_none());

    // USB4/TB5 NHI hotplug interrupt fires -> wakes connection manager on housekeeping core 0.
    assert_eq!(sched.wake_irq(USB4_NHI_HOTPLUG_VEC), 1);
    assert!(sched.need_resched(0));
    let woken = sched.pick_next(0).unwrap();
    assert_eq!(sched.task(woken).unwrap().tid, t_nhi);
}

#[test]
fn hw_irq_wakeup_pcie_over_usb4_tb5_tunneled_msix_interrupt() {
    let mut sched = Scheduler::<MockCtx>::new(test_topology());
    let p_egpu = sched.spawn_task(220, 4, 0b1000, MockCtx::empty()).unwrap();
    let t_egpu = sched.task(sched.find_by_pid(p_egpu).unwrap()).unwrap().tid;

    // Pin eGPU driver/runtime thread exclusively to core 3 and block on tunneled MSI-X vector.
    let _lease = sched.pin_task_exclusive(p_egpu, Some(3)).unwrap();
    let idx = sched.pick_next(3).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_egpu);

    const TUNNELED_EGPU_MSIX_VEC: u32 = 0x61;
    sched.block_on_irq(t_egpu, TUNNELED_EGPU_MSIX_VEC).unwrap();
    assert!(sched.pick_next(3).is_none());

    // PCIe-over-USB4/TB5 tunneled device MSI-X interrupt fires -> wakes pinned core 3 task!
    assert_eq!(sched.wake_irq(TUNNELED_EGPU_MSIX_VEC), 1);
    assert!(sched.need_resched(3));
    assert!(!sched.need_resched(1));
    let woken = sched.pick_next(3).unwrap();
    assert_eq!(sched.task(woken).unwrap().tid, t_egpu);
}
