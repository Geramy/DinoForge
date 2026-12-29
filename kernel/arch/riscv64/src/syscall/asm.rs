//! Low-level RISC-V `stvec` assembly trampoline and U-mode entry/exit return stubs.

#[cfg(target_arch = "riscv64")]
use core::arch::global_asm;

#[cfg(target_arch = "riscv64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct UModeReturn {
    kernel_sp: u64,
    kernel_ra: u64,
}

#[cfg(target_arch = "riscv64")]
static mut UMODE_RETURN: UModeReturn = UModeReturn {
    kernel_sp: 0,
    kernel_ra: 0,
};

#[cfg(target_arch = "riscv64")]
global_asm!(
    r#"
.balign 4
.global dinoforge_riscv64_trap
dinoforge_riscv64_trap:
    // Swap sp with sscratch:
    //   - From U-mode: sscratch holds kernel_sp (non-zero) -> sp = kernel_sp, sscratch = user_sp
    //   - From S-mode: sscratch is 0 -> sp = 0, sscratch = kernel_sp
    csrrw sp, sscratch, sp
    bnez sp, 1f

    // Entered from S-mode: restore kernel sp and leave sscratch = 0
    csrrw sp, sscratch, sp
    addi sp, sp, -544
    sd zero, 264(sp)
    j 2f

1:
    // Entered from U-mode: save user_sp into frame[264] and clear sscratch = 0 for nested S-mode safety
    addi sp, sp, -544
    sd t0, 24(sp)
    csrrw t0, sscratch, zero
    sd t0, 264(sp)
    ld t0, 24(sp)

2:
    sd ra,   0(sp)
    sd gp,   8(sp)
    sd tp,   16(sp)
    sd t0,   24(sp)
    sd t1,   32(sp)
    sd t2,   40(sp)
    sd s0,   48(sp)
    sd s1,   56(sp)
    sd a0,   64(sp)
    sd a1,   72(sp)
    sd a2,   80(sp)
    sd a3,   88(sp)
    sd a4,   96(sp)
    sd a5,   104(sp)
    sd a6,   112(sp)
    sd a7,   120(sp)
    sd s2,   128(sp)
    sd s3,   136(sp)
    sd s4,   144(sp)
    sd s5,   152(sp)
    sd s6,   160(sp)
    sd s7,   168(sp)
    sd s8,   176(sp)
    sd s9,   184(sp)
    sd s10,  192(sp)
    sd s11,  200(sp)
    sd t3,   208(sp)
    sd t4,   216(sp)
    sd t5,   224(sp)
    sd t6,   232(sp)

    csrr t0, sepc
    csrr t1, sstatus
    csrr t2, scause
    csrr t3, stval
    sd t0,   240(sp)
    sd t1,   248(sp)
    sd t2,   256(sp)
    sd t3,   272(sp)

    // Save FPU state (f0..f31 + fcsr) if sstatus.FS (bits 14:13) != Off (0)
    srli t0, t1, 13
    andi t0, t0, 3
    beqz t0, 3f
    fsd f0,   280(sp)
    fsd f1,   288(sp)
    fsd f2,   296(sp)
    fsd f3,   304(sp)
    fsd f4,   312(sp)
    fsd f5,   320(sp)
    fsd f6,   328(sp)
    fsd f7,   336(sp)
    fsd f8,   344(sp)
    fsd f9,   352(sp)
    fsd f10,  360(sp)
    fsd f11,  368(sp)
    fsd f12,  376(sp)
    fsd f13,  384(sp)
    fsd f14,  392(sp)
    fsd f15,  400(sp)
    fsd f16,  408(sp)
    fsd f17,  416(sp)
    fsd f18,  424(sp)
    fsd f19,  432(sp)
    fsd f20,  440(sp)
    fsd f21,  448(sp)
    fsd f22,  456(sp)
    fsd f23,  464(sp)
    fsd f24,  472(sp)
    fsd f25,  480(sp)
    fsd f26,  488(sp)
    fsd f27,  496(sp)
    fsd f28,  504(sp)
    fsd f29,  512(sp)
    fsd f30,  520(sp)
    fsd f31,  528(sp)
    frcsr t0
    sd t0,    536(sp)
3:
    // Pass trap frame pointer in a0 to Rust trap dispatcher
    mv a0, sp
    call dinoforge_riscv64_trap_rust

    // Restore FPU state if saved sstatus.FS != 0
    ld t1,   248(sp)
    srli t0, t1, 13
    andi t0, t0, 3
    beqz t0, 4f
    ld t0,   536(sp)
    fscsr t0
    fld f0,   280(sp)
    fld f1,   288(sp)
    fld f2,   296(sp)
    fld f3,   304(sp)
    fld f4,   312(sp)
    fld f5,   320(sp)
    fld f6,   328(sp)
    fld f7,   336(sp)
    fld f8,   344(sp)
    fld f9,   352(sp)
    fld f10,  360(sp)
    fld f11,  368(sp)
    fld f12,  376(sp)
    fld f13,  384(sp)
    fld f14,  392(sp)
    fld f15,  400(sp)
    fld f16,  408(sp)
    fld f17,  416(sp)
    fld f18,  424(sp)
    fld f19,  432(sp)
    fld f20,  440(sp)
    fld f21,  448(sp)
    fld f22,  456(sp)
    fld f23,  464(sp)
    fld f24,  472(sp)
    fld f25,  480(sp)
    fld f26,  488(sp)
    fld f27,  496(sp)
    fld f28,  504(sp)
    fld f29,  512(sp)
    fld f30,  520(sp)
    fld f31,  528(sp)
4:
    ld t0,   240(sp)
    ld t1,   248(sp)
    csrw sepc, t0
    csrw sstatus, t1

    // Inspect sstatus.SPP (bit 8):
    //   SPP == 1 -> returning to S-mode (keep kernel sp intact, keep sscratch = 0!)
    //   SPP == 0 -> returning to U-mode (reload sscratch = user_sp, then swap sp <-> sscratch)
    andi t0, t1, (1 << 8)
    bnez t0, 5f

    // U-mode return path (SPP == 0)
    ld t0,   264(sp)
    csrw sscratch, t0
    ld ra,   0(sp)
    ld gp,   8(sp)
    ld tp,   16(sp)
    ld t0,   24(sp)
    ld t1,   32(sp)
    ld t2,   40(sp)
    ld s0,   48(sp)
    ld s1,   56(sp)
    ld a0,   64(sp)
    ld a1,   72(sp)
    ld a2,   80(sp)
    ld a3,   88(sp)
    ld a4,   96(sp)
    ld a5,   104(sp)
    ld a6,   112(sp)
    ld a7,   120(sp)
    ld s2,   128(sp)
    ld s3,   136(sp)
    ld s4,   144(sp)
    ld s5,   152(sp)
    ld s6,   160(sp)
    ld s7,   168(sp)
    ld s8,   176(sp)
    ld s9,   184(sp)
    ld s10,  192(sp)
    ld s11,  200(sp)
    ld t3,   208(sp)
    ld t4,   216(sp)
    ld t5,   224(sp)
    ld t6,   232(sp)
    addi sp, sp, 544
    csrrw sp, sscratch, sp
    sret

5:
    // S-mode return path (SPP == 1): do NOT touch sscratch (remains 0), keep kernel sp intact!
    ld ra,   0(sp)
    ld gp,   8(sp)
    ld tp,   16(sp)
    ld t0,   24(sp)
    ld t1,   32(sp)
    ld t2,   40(sp)
    ld s0,   48(sp)
    ld s1,   56(sp)
    ld a0,   64(sp)
    ld a1,   72(sp)
    ld a2,   80(sp)
    ld a3,   88(sp)
    ld a4,   96(sp)
    ld a5,   104(sp)
    ld a6,   112(sp)
    ld a7,   120(sp)
    ld s2,   128(sp)
    ld s3,   136(sp)
    ld s4,   144(sp)
    ld s5,   152(sp)
    ld s6,   160(sp)
    ld s7,   168(sp)
    ld s8,   176(sp)
    ld s9,   184(sp)
    ld s10,  192(sp)
    ld s11,  200(sp)
    ld t3,   208(sp)
    ld t4,   216(sp)
    ld t5,   224(sp)
    ld t6,   232(sp)
    addi sp, sp, 544
    sret

.global dinoforge_riscv64_enter_umode
dinoforge_riscv64_enter_umode:
    // a0 = entry_va, a1 = user_sp, a2 = &mut UMODE_RETURN
    addi sp, sp, -112
    sd ra,  0(sp)
    sd s0,  8(sp)
    sd s1,  16(sp)
    sd s2,  24(sp)
    sd s3,  32(sp)
    sd s4,  40(sp)
    sd s5,  48(sp)
    sd s6,  56(sp)
    sd s7,  64(sp)
    sd s8,  72(sp)
    sd s9,  80(sp)
    sd s10, 88(sp)
    sd s11, 96(sp)

    sd sp, 0(a2)
    la t0, dinoforge_riscv64_umode_return
    sd t0, 8(a2)

    csrw sscratch, sp
    csrw sepc, a0
    // Clear SPP (bit 8 -> U-mode), set SPIE (bit 5 -> interrupts enabled in U-mode)
    li t0, 1 << 8
    csrc sstatus, t0
    li t0, 1 << 5
    csrs sstatus, t0
    andi sp, a1, -16
    sret

.global dinoforge_riscv64_umode_return
dinoforge_riscv64_umode_return:
    ld ra,  0(sp)
    ld s0,  8(sp)
    ld s1,  16(sp)
    ld s2,  24(sp)
    ld s3,  32(sp)
    ld s4,  40(sp)
    ld s5,  48(sp)
    ld s6,  56(sp)
    ld s7,  64(sp)
    ld s8,  72(sp)
    ld s9,  80(sp)
    ld s10, 88(sp)
    ld s11, 96(sp)
    addi sp, sp, 112
    ret

.global dinoforge_riscv64_exit_umode
dinoforge_riscv64_exit_umode:
    // a0 = exit_code, a1 = &UMODE_RETURN
    ld sp, 0(a1)
    ld t0, 8(a1)
    csrw sscratch, zero
    jr t0
"#
);

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    fn dinoforge_riscv64_trap();
    fn dinoforge_riscv64_enter_umode(entry_va: u64, user_sp: u64, ret: *mut UModeReturn) -> isize;
    fn dinoforge_riscv64_exit_umode(exit_code: isize, ret: *const UModeReturn) -> !;
}

#[cfg(target_arch = "riscv64")]
pub(super) fn trap_vector_ptr() -> u64 {
    dinoforge_riscv64_trap as *const () as u64
}

#[cfg(target_arch = "riscv64")]
pub(super) unsafe fn enter_umode_raw(entry_va: u64, user_sp: u64) -> isize {
    unsafe {
        let saved = UMODE_RETURN;
        let code = dinoforge_riscv64_enter_umode(entry_va, user_sp, &raw mut UMODE_RETURN);
        UMODE_RETURN = saved;
        code
    }
}

#[cfg(target_arch = "riscv64")]
pub(super) unsafe fn exit_umode_raw(exit_code: isize) -> ! {
    unsafe { dinoforge_riscv64_exit_umode(exit_code, &raw const UMODE_RETURN) }
}
