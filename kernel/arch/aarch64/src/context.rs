use core::arch::global_asm;
use kernel_hal::TaskContext;

/// ARM64 callee-saved GPRs (`x19..x30`, `sp`) + FP/NEON registers (`d8..d15`) + lazy SIMD flag.
#[repr(C, align(16))]
pub struct Aarch64Context {
    pub x19: u64,
    pub x20: u64,
    pub x21: u64,
    pub x22: u64,
    pub x23: u64,
    pub x24: u64,
    pub x25: u64,
    pub x26: u64,
    pub x27: u64,
    pub x28: u64,
    pub x29: u64, // fp
    pub x30: u64, // lr
    pub sp: u64,
    pub daif: u64,
    pub d: [u64; 8], // d8..d15 (offset 112..176)
    pub fpcr: u64,   // offset 176
    pub fpsr: u64,   // offset 184
    pub simd_dirty: u64, // offset 192
    pub _pad: u64,       // offset 200 (keeps 208B % 16 == 0)
}

global_asm!(
    r#"
.global dinoforge_aarch64_switch
dinoforge_aarch64_switch:
    // x0 = old: *mut Aarch64Context, x1 = new: *const Aarch64Context
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x9, sp
    str x9, [x0, #96]
    mrs x9, daif
    str x9, [x0, #104]
    stp d8,  d9,  [x0, #112]
    stp d10, d11, [x0, #128]
    stp d12, d13, [x0, #144]
    stp d14, d15, [x0, #160]
    mrs x9, fpcr
    mrs x10, fpsr
    stp x9,  x10, [x0, #176]

    ldp x9,  x10, [x1, #176]
    msr fpcr, x9
    msr fpsr, x10
    ldp d8,  d9,  [x1, #112]
    ldp d10, d11, [x1, #128]
    ldp d12, d13, [x1, #144]
    ldp d14, d15, [x1, #160]
    ldr x9, [x1, #104]
    msr daif, x9
    ldr x9, [x1, #96]
    mov sp, x9
    ldp x19, x20, [x1, #0]
    ldp x21, x22, [x1, #16]
    ldp x23, x24, [x1, #32]
    ldp x25, x26, [x1, #48]
    ldp x27, x28, [x1, #64]
    ldp x29, x30, [x1, #80]
    ret

.global dinoforge_aarch64_switch_gpr_only
dinoforge_aarch64_switch_gpr_only:
    // Minimal-frame cooperative switch: x19..x30, sp, daif ONLY (skips d8..d15 NEON bank!)
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x9, sp
    str x9, [x0, #96]
    mrs x9, daif
    str x9, [x0, #104]

    ldr x9, [x1, #104]
    msr daif, x9
    ldr x9, [x1, #96]
    mov sp, x9
    ldp x19, x20, [x1, #0]
    ldp x21, x22, [x1, #16]
    ldp x23, x24, [x1, #32]
    ldp x25, x26, [x1, #48]
    ldp x27, x28, [x1, #64]
    ldp x29, x30, [x1, #80]
    ret

.global dinoforge_aarch64_save_simd
dinoforge_aarch64_save_simd:
    stp d8,  d9,  [x0, #112]
    stp d10, d11, [x0, #128]
    stp d12, d13, [x0, #144]
    stp d14, d15, [x0, #160]
    mrs x9, fpcr
    mrs x10, fpsr
    stp x9,  x10, [x0, #176]
    ret

.global dinoforge_aarch64_restore_simd
dinoforge_aarch64_restore_simd:
    ldp x9,  x10, [x0, #176]
    msr fpcr, x9
    msr fpsr, x10
    ldp d8,  d9,  [x0, #112]
    ldp d10, d11, [x0, #128]
    ldp d12, d13, [x0, #144]
    ldp d14, d15, [x0, #160]
    ret

.global dinoforge_aarch64_trampoline
dinoforge_aarch64_trampoline:
    // x19 = entry fn(usize) -> !, x20 = arg
    mov x0, x20
    blr x19
    2: wfi
    b 2b
"#
);

unsafe extern "C" {
    pub fn dinoforge_aarch64_switch(old: *mut Aarch64Context, new: *const Aarch64Context);
    pub fn dinoforge_aarch64_switch_gpr_only(
        old: *mut Aarch64Context,
        new: *const Aarch64Context,
    );
    pub fn dinoforge_aarch64_save_simd(ctx: *mut Aarch64Context);
    pub fn dinoforge_aarch64_restore_simd(ctx: *const Aarch64Context);
    fn dinoforge_aarch64_trampoline();
}

impl TaskContext for Aarch64Context {
    fn empty() -> Self {
        Self {
            x19: 0,
            x20: 0,
            x21: 0,
            x22: 0,
            x23: 0,
            x24: 0,
            x25: 0,
            x26: 0,
            x27: 0,
            x28: 0,
            x29: 0,
            x30: 0,
            sp: 0,
            daif: 0x3c0,
            d: [0; 8],
            fpcr: 0,
            fpsr: 0,
            simd_dirty: 0,
            _pad: 0,
        }
    }

    fn new_kernel_thread(entry: fn(usize) -> !, arg: usize, stack_top: u64) -> Self {
        let mut ctx = Self::empty();
        ctx.x19 = entry as usize as u64;
        ctx.x20 = arg as u64;
        ctx.x30 = dinoforge_aarch64_trampoline as *const () as u64;
        ctx.sp = stack_top & !15;
        ctx
    }

    #[inline]
    fn simd_dirty(&self) -> bool {
        self.simd_dirty != 0
    }

    #[inline]
    fn set_simd_dirty(&mut self, dirty: bool) {
        self.simd_dirty = dirty as u64;
    }
}
