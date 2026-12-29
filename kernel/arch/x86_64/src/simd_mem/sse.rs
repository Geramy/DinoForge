//! Baseline SSE2 (16B) `global_asm!` memory copy, zeroing, and LZ4/zram kernels.

#[cfg(target_arch = "x86_64")]
use core::arch::global_asm;

#[cfg(target_arch = "x86_64")]
global_asm!(
    r#"
    .section .text

    // void df_copy_sse2(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    .global df_copy_sse2
    df_copy_sse2:
    1:
        cmp rdx, 16
        jb  2f
        movdqu xmm0, [rsi]
        movdqu [rdi], xmm0
        add rsi, 16
        add rdi, 16
        sub rdx, 16
        jmp 1b
    2:
        mov rcx, rdx
        rep movsb
        ret

    // void df_zero_sse2(uint8_t* dst=%rdi, size_t len=%rsi)
    .global df_zero_sse2
    df_zero_sse2:
        pxor xmm0, xmm0
    1:
        cmp rsi, 16
        jb  2f
        movdqu [rdi], xmm0
        add rdi, 16
        sub rsi, 16
        jmp 1b
    2:
        xor eax, eax
        mov rcx, rsi
        rep stosb
        ret

    // void df_move_back_sse2(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    .global df_move_back_sse2
    df_move_back_sse2:
    1:
        cmp rdx, 16
        jb  2f
        sub rdx, 16
        movdqu xmm0, [rsi + rdx]
        movdqu [rdi + rdx], xmm0
        jmp 1b
    2:
        test rdx, rdx
        jz  3f
        dec rdx
        mov al, [rsi + rdx]
        mov [rdi + rdx], al
        jmp 2b
    3:
        ret

    // uint64_t df_is_zero_4k_sse2(const uint8_t* page=%rdi)
    .global df_is_zero_4k_sse2
    df_is_zero_4k_sse2:
        pxor xmm0, xmm0
        mov rcx, 64
    1:
        movdqu xmm1, [rdi]
        movdqu xmm2, [rdi + 16]
        movdqu xmm3, [rdi + 32]
        movdqu xmm4, [rdi + 48]
        por xmm1, xmm2
        por xmm3, xmm4
        por xmm1, xmm3
        pcmpeqb xmm1, xmm0
        pmovmskb eax, xmm1
        cmp eax, 0xFFFF
        jne 2f
        add rdi, 64
        dec rcx
        jnz 1b
        mov eax, 1
        ret
    2:
        xor eax, eax
        ret

    // size_t df_common_prefix_len_sse2(const uint8_t* a=%rdi, const uint8_t* b=%rsi, size_t max_len=%rdx)
    .global df_common_prefix_len_sse2
    df_common_prefix_len_sse2:
        xor eax, eax
    1:
        cmp rdx, 16
        jb  3f
        movdqu xmm0, [rdi + rax]
        movdqu xmm1, [rsi + rax]
        pcmpeqb xmm0, xmm1
        pmovmskb ecx, xmm0
        xor ecx, 0xFFFF
        jnz 2f
        add rax, 16
        sub rdx, 16
        jmp 1b
    2:
        bsf ecx, ecx
        add rax, rcx
        ret
    3:
        cmp rdx, 8
        jb  5f
        mov r8, [rdi + rax]
        xor r8, [rsi + rax]
        jnz 4f
        add rax, 8
        sub rdx, 8
        jmp 3b
    4:
        bsf rcx, r8
        shr rcx, 3
        add rax, rcx
        ret
    5:
        test rdx, rdx
        jz  6f
        mov cl, [rdi + rax]
        cmp cl, [rsi + rax]
        jne 6f
        inc rax
        dec rdx
        jmp 5b
    6:
        ret
    "#
);
