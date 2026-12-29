use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use kernel_core::sync::{IrqPolicy, IrqSpinLock, SpinLock};

#[test]
fn spinlock_basic_and_try_lock() {
    let lock = SpinLock::new(41u32);
    {
        let mut g = lock.lock();
        assert!(lock.is_locked());
        assert!(lock.try_lock().is_none());
        *g += 1;
    }
    assert!(!lock.is_locked());
    assert_eq!(*lock.try_lock().unwrap(), 42);
}

#[test]
fn irq_spinlock_saves_disables_and_restores_in_strict_order() {
    let irqs_enabled = AtomicBool::new(true);
    let lock = IrqSpinLock::new(10u64);

    // Acquire when IRQs are enabled -> must disable while held, then re-enable AFTER unlock.
    {
        let mut g = lock.lock_irqsave(
            || {
                assert!(!lock.is_locked(), "IRQs must be disabled BEFORE lock acquisition");
                irqs_enabled.swap(false, Ordering::SeqCst)
            },
            |prev| {
                assert!(!lock.is_locked(), "lock must be released BEFORE restoring IRQs");
                irqs_enabled.store(prev, Ordering::SeqCst);
            },
        );
        assert!(!irqs_enabled.load(Ordering::SeqCst));
        assert!(lock.is_locked());
        *g += 5;

        // Contended try_lock_irqsave must restore IRQ state immediately (still false here).
        let nested = lock.try_lock_irqsave(
            || irqs_enabled.swap(false, Ordering::SeqCst),
            |prev| irqs_enabled.store(prev, Ordering::SeqCst),
        );
        assert!(nested.is_none());
        assert!(!irqs_enabled.load(Ordering::SeqCst));
    }

    assert!(!lock.is_locked());
    assert!(irqs_enabled.load(Ordering::SeqCst));

    // Nested acquisition when IRQs were ALREADY disabled must keep IRQs disabled on drop.
    irqs_enabled.store(false, Ordering::SeqCst);
    {
        let g = lock.lock_irqsave(
            || irqs_enabled.swap(false, Ordering::SeqCst),
            |prev| irqs_enabled.store(prev, Ordering::SeqCst),
        );
        assert_eq!(*g, 15);
        assert!(!irqs_enabled.load(Ordering::SeqCst));
    }
    assert!(
        !irqs_enabled.load(Ordering::SeqCst),
        "nested lock must not spuriously re-enable previously disabled IRQs"
    );
}

static MOCK_IRQ_ENABLED: AtomicBool = AtomicBool::new(true);
static MOCK_DISABLE_COUNT: AtomicUsize = AtomicUsize::new(0);
static MOCK_RESTORE_COUNT: AtomicUsize = AtomicUsize::new(0);

struct MockIrqPolicy;
impl IrqPolicy for MockIrqPolicy {
    type SavedState = bool;
    fn save_and_disable() -> bool {
        MOCK_DISABLE_COUNT.fetch_add(1, Ordering::SeqCst);
        MOCK_IRQ_ENABLED.swap(false, Ordering::SeqCst)
    }
    fn restore(state: bool) {
        MOCK_RESTORE_COUNT.fetch_add(1, Ordering::SeqCst);
        MOCK_IRQ_ENABLED.store(state, Ordering::SeqCst);
    }
}

#[test]
fn irq_spinlock_static_policy_works() {
    MOCK_IRQ_ENABLED.store(true, Ordering::SeqCst);
    MOCK_DISABLE_COUNT.store(0, Ordering::SeqCst);
    MOCK_RESTORE_COUNT.store(0, Ordering::SeqCst);

    let lock = IrqSpinLock::new(99usize);
    {
        let mut g = lock.lock_with_policy::<MockIrqPolicy>();
        assert!(!MOCK_IRQ_ENABLED.load(Ordering::SeqCst));
        *g = 123;
    }
    assert!(MOCK_IRQ_ENABLED.load(Ordering::SeqCst));
    assert_eq!(MOCK_DISABLE_COUNT.load(Ordering::SeqCst), 1);
    assert_eq!(MOCK_RESTORE_COUNT.load(Ordering::SeqCst), 1);
    assert_eq!(*lock.lock_with_policy::<MockIrqPolicy>(), 123);
}
