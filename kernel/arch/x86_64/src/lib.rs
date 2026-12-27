#![no_std]

//! x86_64 architecture backend for DinoForgeOS.

pub mod apic;
pub mod arch;
pub mod context;
pub mod cpu;
pub mod gdt;
pub mod idt;
pub mod paging;
pub mod simd_mem;
pub mod smp;
pub mod syscall;

pub use arch::{X86_64Arch, X86_64DmaCoherency, X86PortIoBus};
pub use cpu::enable_simd_and_xsave;
