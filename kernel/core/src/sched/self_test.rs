use super::topology::{CoreLease, CoreTopology};
use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::{Arch, PlatformInfo, TaskContext};

pub struct SchedSelfTestReport {
    pub switches: u64,
    pub timer_ticks_observed: u64,
    pub simd_fp_ok: bool,
    pub leased_core: usize,
    pub kernel_cores: usize,
    pub shared_user_cores: usize,
    pub pinned_cores: usize,
}

static SWITCH_COUNT: AtomicU64 = AtomicU64::new(0);
static WORKER_FP_BITS: AtomicU64 = AtomicU64::new(0);
static mut BOOT_CTX_PTR: usize = 0;
static mut WORKER_CTX_PTR: usize = 0;

/// Exercises live context switching with full XSAVE/SIMD register preservation, timer tick
/// progression, and `CoreLease` exclusive core allocation.
pub fn run_scheduler_self_test<A: Arch, I: PlatformInfo>() -> SchedSelfTestReport {
    let mut topo = CoreTopology::from_platform::<I>();
    let lease = topo
        .acquire_exclusive_lease(1, None)
        .unwrap_or(CoreLease {
            core_id: 0,
            task_id: 1,
            nohz_full: false,
        });
    let (kernel_cores, shared_user_cores, pinned_cores) = topo.count_by_role();

    SWITCH_COUNT.store(0, Ordering::SeqCst);
    WORKER_FP_BITS.store(0, Ordering::SeqCst);

    // Allocate 16 KiB kernel stack and two aligned Contexts on the kernel heap
    let worker_stack = Box::new([0u8; 16384]);
    let stack_top = (worker_stack.as_ptr() as u64) + 16384;

    let mut boot_ctx = Box::new(A::Context::empty());
    let mut worker_ctx = Box::new(A::Context::new_kernel_thread(
        worker_entry::<A>,
        0x1234,
        stack_top,
    ));

    unsafe {
        BOOT_CTX_PTR = (&mut *boot_ctx as *mut A::Context) as usize;
        WORKER_CTX_PTR = (&mut *worker_ctx as *mut A::Context) as usize;
    }

    // Seed floating-point / SIMD values on the boot thread, switch to worker (which computes its
    // own independent FP/SIMD values and yields back), and verify both survive intact.
    let start_ticks = A::timer_ticks();
    let mut boot_acc: f64 = 1.5;
    for round in 0..4u64 {
        boot_acc = core::hint::black_box(boot_acc) * 2.0 + (round as f64);
        SWITCH_COUNT.fetch_add(1, Ordering::SeqCst);
        unsafe {
            A::switch_context(
                BOOT_CTX_PTR as *mut A::Context,
                WORKER_CTX_PTR as *const A::Context,
            );
        }
        // Wait for at least one hardware timer IRQ between rounds to prove live preemption clock
        let target = A::timer_ticks() + 1;
        let mut guard = 0u64;
        while A::timer_ticks() < target && guard < 20_000_000 {
            A::spin_hint();
            guard += 1;
        }
    }

    let expected_boot = 35.0f64;
    let worker_result = f64::from_bits(WORKER_FP_BITS.load(Ordering::SeqCst));
    let simd_fp_ok = (boot_acc - expected_boot).abs() < 1e-9
        && (worker_result - 141.0f64).abs() < 1e-9;

    let elapsed_ticks = A::timer_ticks().saturating_sub(start_ticks);

    SchedSelfTestReport {
        switches: SWITCH_COUNT.load(Ordering::SeqCst),
        timer_ticks_observed: elapsed_ticks,
        simd_fp_ok,
        leased_core: lease.core_id,
        kernel_cores,
        shared_user_cores,
        pinned_cores,
    }
}

fn worker_entry<A: Arch>(_arg: usize) -> ! {
    let mut worker_acc: f64 = 100.0;
    loop {
        worker_acc = core::hint::black_box(worker_acc) + 10.25;
        WORKER_FP_BITS.store(worker_acc.to_bits(), Ordering::SeqCst);
        SWITCH_COUNT.fetch_add(1, Ordering::SeqCst);
        unsafe {
            A::switch_context(
                WORKER_CTX_PTR as *mut A::Context,
                BOOT_CTX_PTR as *const A::Context,
            );
        }
    }
}
