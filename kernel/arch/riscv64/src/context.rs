//! RISC-V 64-bit callee-saved GPR + FPU (`fs0..fs11`) context switch.

#[cfg(target_arch = "riscv64")]
use core::arch::global_asm;
use kernel_hal::TaskContext;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Riscv64Context {
    pub ra: u64,
    pub sp: u64,
    pub s: [u64; 12],
    pub fs: [u64; 12],
}

impl TaskContext for Riscv64Context {
    fn empty() -> Self {
        Self {
            ra: 0,
            sp: 0,
            s: [0; 12],
            fs: [0; 12],
        }
    }

    fn new_kernel_thread(entry: fn(usize) -> !, arg: usize, stack_top: u64) -> Self {
        let mut ctx = Self::empty();
        #[cfg(target_arch = "riscv64")]
        {
            ctx.ra = dinoforge_riscv64_trampoline as *const () as u64;
        }
        ctx.sp = stack_top & !15;
        ctx.s[0] = entry as usize as u64;
        ctx.s[1] = arg as u64;
        ctx
    }
}

#[cfg(target_arch = "riscv64")]
global_asm!(
    r#"
.global dinoforge_riscv64_switch
dinoforge_riscv64_switch:
    // a0 = old *mut Riscv64Context, a1 = new *const Riscv64Context
    sd ra,  0(a0)
    sd sp,  8(a0)
    sd s0,  16(a0)
    sd s1,  24(a0)
    sd s2,  32(a0)
    sd s3,  40(a0)
    sd s4,  48(a0)
    sd s5,  56(a0)
    sd s6,  64(a0)
    sd s7,  72(a0)
    sd s8,  80(a0)
    sd s9,  88(a0)
    sd s10, 96(a0)
    sd s11, 104(a0)
    fsd fs0,  112(a0)
    fsd fs1,  120(a0)
    fsd fs2,  128(a0)
    fsd fs3,  136(a0)
    fsd fs4,  144(a0)
    fsd fs5,  152(a0)
    fsd fs6,  160(a0)
    fsd fs7,  168(a0)
    fsd fs8,  176(a0)
    fsd fs9,  184(a0)
    fsd fs10, 192(a0)
    fsd fs11, 200(a0)

    ld ra,  0(a1)
    ld sp,  8(a1)
    ld s0,  16(a1)
    ld s1,  24(a1)
    ld s2,  32(a1)
    ld s3,  40(a1)
    ld s4,  48(a1)
    ld s5,  56(a1)
    ld s6,  64(a1)
    ld s7,  72(a1)
    ld s8,  80(a1)
    ld s9,  88(a1)
    ld s10, 96(a1)
    ld s11, 104(a1)
    fld fs0,  112(a1)
    fld fs1,  120(a1)
    fld fs2,  128(a1)
    fld fs3,  136(a1)
    fld fs4,  144(a1)
    fld fs5,  152(a1)
    fld fs6,  160(a1)
    fld fs7,  168(a1)
    fld fs8,  176(a1)
    fld fs9,  184(a1)
    fld fs10, 192(a1)
    fld fs11, 200(a1)
    ret

.global dinoforge_riscv64_trampoline
dinoforge_riscv64_trampoline:
    mv a0, s1
    jr s0
"#
);

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    pub fn dinoforge_riscv64_switch(old: *mut Riscv64Context, new: *const Riscv64Context);
    fn dinoforge_riscv64_trampoline();
}

#[cfg(not(target_arch = "riscv64"))]
pub unsafe fn dinoforge_riscv64_switch(_old: *mut Riscv64Context, _new: *const Riscv64Context) {}
