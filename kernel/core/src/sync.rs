use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// Minimal test-and-test-and-set spinlock for early kernel / allocator synchronization.
pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(val),
        }
    }

    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return SpinLockGuard { lock: self };
            }
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }

    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(SpinLockGuard { lock: self })
        } else {
            None
        }
    }

    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Relaxed)
    }
}

pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

/// Architecture-neutral interrupt state save/disable/restore hook for [`IrqSpinLock`].
///
/// Concrete architecture crates (`kernel/arch/*`) implement this using ISA-specific
/// interrupt flags (e.g. RFLAGS.IF, DAIF, sstatus.SIE) with zero `#[cfg(target_arch)]`
/// inside `kernel/core`.
pub trait IrqPolicy {
    type SavedState: Copy;

    /// Saves current interrupt-enable state and disables local CPU interrupts.
    fn save_and_disable() -> Self::SavedState;

    /// Restores the previously saved local CPU interrupt-enable state.
    fn restore(state: Self::SavedState);
}

/// IRQ-safe spinlock that masks local CPU interrupts BEFORE acquiring the underlying
/// spinlock and restores the saved interrupt state AFTER releasing it, preventing
/// single-CPU IRQ handler deadlocks.
pub struct IrqSpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

impl<T> IrqSpinLock<T> {
    pub const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(val),
        }
    }

    /// Disables IRQs using `disable_fn`, acquires the lock, and returns a guard that
    /// unlocks and invokes `restore_fn(saved)` on drop.
    pub fn lock_irqsave<S, FDisable, FRestore>(
        &self,
        disable_fn: FDisable,
        restore_fn: FRestore,
    ) -> IrqSpinLockGuard<'_, T, S, FRestore>
    where
        FDisable: FnOnce() -> S,
        FRestore: FnOnce(S),
    {
        let saved = disable_fn();
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return IrqSpinLockGuard {
                    lock: self,
                    saved: Some(saved),
                    restore_fn: Some(restore_fn),
                };
            }
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }

    /// Non-blocking IRQ-safe lock attempt. If already locked, immediately restores the
    /// saved IRQ state and returns `None`.
    pub fn try_lock_irqsave<S, FDisable, FRestore>(
        &self,
        disable_fn: FDisable,
        restore_fn: FRestore,
    ) -> Option<IrqSpinLockGuard<'_, T, S, FRestore>>
    where
        FDisable: FnOnce() -> S,
        FRestore: FnOnce(S),
    {
        let saved = disable_fn();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(IrqSpinLockGuard {
                lock: self,
                saved: Some(saved),
                restore_fn: Some(restore_fn),
            })
        } else {
            restore_fn(saved);
            None
        }
    }

    /// Static-dispatch variant using a zero-sized [`IrqPolicy`] implementation.
    pub fn lock_with_policy<P: IrqPolicy>(&self) -> IrqPolicyGuard<'_, T, P> {
        let saved = P::save_and_disable();
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return IrqPolicyGuard {
                    lock: self,
                    saved,
                    _policy: PhantomData,
                };
            }
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }

    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Relaxed)
    }
}

pub struct IrqSpinLockGuard<'a, T, S, FRestore: FnOnce(S)> {
    lock: &'a IrqSpinLock<T>,
    saved: Option<S>,
    restore_fn: Option<FRestore>,
}

impl<T, S, FRestore: FnOnce(S)> Deref for IrqSpinLockGuard<'_, T, S, FRestore> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T, S, FRestore: FnOnce(S)> DerefMut for IrqSpinLockGuard<'_, T, S, FRestore> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T, S, FRestore: FnOnce(S)> Drop for IrqSpinLockGuard<'_, T, S, FRestore> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        if let (Some(state), Some(restore)) = (self.saved.take(), self.restore_fn.take()) {
            restore(state);
        }
    }
}

pub struct IrqPolicyGuard<'a, T, P: IrqPolicy> {
    lock: &'a IrqSpinLock<T>,
    saved: P::SavedState,
    _policy: PhantomData<P>,
}

impl<T, P: IrqPolicy> Deref for IrqPolicyGuard<'_, T, P> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T, P: IrqPolicy> DerefMut for IrqPolicyGuard<'_, T, P> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T, P: IrqPolicy> Drop for IrqPolicyGuard<'_, T, P> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        P::restore(self.saved);
    }
}
