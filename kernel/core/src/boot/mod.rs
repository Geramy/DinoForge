//! Architecture-independent kernel boot sequence (`boot_main`), PCI/driver bring-up, and panic halt.

mod boot_log;
mod heap_simd;
mod init;
mod init_launch;
mod net_init;
mod pcie;
mod pcie_bind;
mod pcie_net_usb;
mod security_fs;
mod trap;
mod trap_prefault;

pub use boot_log::{
    BootLogPersistReport, DINOFS_BOOT_LOG_PATH, DINOFS_BOOT_LOG_PREV_PATH,
    persist_boot_log_on_mount,
};
pub use heap_simd::compute_kernel_heap_bytes;
pub use init::{boot_main, panic_halt};
pub use trap::{
    KERNEL_AP_IDLE_SENTINEL, KERNEL_FAULT_SENTINEL, KERNEL_IRQ_SENTINEL,
    KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL, KERNEL_THREAD_LAUNCH_SENTINEL, UserFaultTrampolineOut,
    kernel_trap_and_syscall_entry, prefault_syscall_args,
};
