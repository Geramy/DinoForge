//! AVX-512F (64B) and AVX2 (32B) `global_asm!` memory copy, streaming, zeroing, and LZ4/zram kernels.

#[cfg(target_arch = "x86_64")]
use core::arch::global_asm;

#[cfg(target_arch = "x86_64")]
global_asm!(
    r#"
    .section .text

    // void df_copy_avx512(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    // Smart Prologue-Align: aligns dst to 64B boundary using 1 overlapping unaligned head vector,
    // then blasts aligned 512-bit ZMM stores (zero wasted padding required on caller buffers!).
    .global df_copy_avx512
    df_copy_avx512:
        cmp rdx, 128
        jb  3f
        test rdi, 63
        jz  1f
        // Overlapping 64B head vector to reach next 64B dst alignment boundary
        vmovdqu64 zmm0, [rsi]
        vmovdqu64 [rdi], zmm0
        mov rax, rdi
        and rax, 63
        mov rcx, 64
        sub rcx, rax
        add rdi, rcx
        add rsi, rcx
        sub rdx, rcx
    1:  // dst is now guaranteed 64B-aligned! 256B (4 x 512-bit ZMM) unrolled loop
        cmp rdx, 256
        jb  2f
        vmovdqu64 zmm0, [rsi]
        vmovdqu64 zmm1, [rsi + 64]
        vmovdqu64 zmm2, [rsi + 128]
        vmovdqu64 zmm3, [rsi + 192]
        vmovdqa64 [rdi], zmm0
        vmovdqa64 [rdi + 64], zmm1
        vmovdqa64 [rdi + 128], zmm2
        vmovdqa64 [rdi + 192], zmm3
        add rsi, 256
        add rdi, 256
        sub rdx, 256
        jmp 1b
    2:  // 64B-aligned dst 512-bit loop
        cmp rdx, 64
        jb  4f
        vmovdqu64 zmm0, [rsi]
        vmovdqa64 [rdi], zmm0
        add rsi, 64
        add rdi, 64
        sub rdx, 64
        jmp 2b
    3:  // Small (<128B) unaligned 512-bit loop
        cmp rdx, 64
        jb  4f
        vmovdqu64 zmm0, [rsi]
        vmovdqu64 [rdi], zmm0
        add rsi, 64
        add rdi, 64
        sub rdx, 64
        jmp 3b
    4:
        vzeroupper
        mov rcx, rdx
        rep movsb
        ret

    // void df_stream_copy_avx512(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    // Smart Prologue-Align -> 64B-aligned non-temporal vmovntdq streaming stores for ANY dst!
    .global df_stream_copy_avx512
    df_stream_copy_avx512:
        cmp rdx, 128
        jb  df_copy_avx512
        test rdi, 63
        jz  1f
        vmovdqu64 zmm0, [rsi]
        vmovdqu64 [rdi], zmm0
        mov rax, rdi
        and rax, 63
        mov rcx, 64
        sub rcx, rax
        add rdi, rcx
        add rsi, rcx
        sub rdx, rcx
    1:
        cmp rdx, 64
        jb  2f
        vmovdqu64 zmm0, [rsi]
        vmovntdq  [rdi], zmm0
        add rsi, 64
        add rdi, 64
        sub rdx, 64
        jmp 1b
    2:
        sfence
        vzeroupper
        mov rcx, rdx
        rep movsb
        ret

    // void df_zero_avx512(uint8_t* dst=%rdi, size_t len=%rsi)
    .global df_zero_avx512
    df_zero_avx512:
        vpxord zmm0, zmm0, zmm0
        cmp rsi, 128
        jb  2f
        test rdi, 63
        jz  1f
        vmovdqu64 [rdi], zmm0
        mov rax, rdi
        and rax, 63
        mov rcx, 64
        sub rcx, rax
        add rdi, rcx
        sub rsi, rcx
    1:
        cmp rsi, 64
        jb  3f
        vmovdqa64 [rdi], zmm0
        add rdi, 64
        sub rsi, 64
        jmp 1b
    2:
        cmp rsi, 64
        jb  3f
        vmovdqu64 [rdi], zmm0
        add rdi, 64
        sub rsi, 64
        jmp 2b
    3:
        vzeroupper
        xor eax, eax
        mov rcx, rsi
        rep stosb
        ret

    // void df_move_back_avx512(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    .global df_move_back_avx512
    df_move_back_avx512:
    1:
        cmp rdx, 64
        jb  2f
        sub rdx, 64
        vmovdqu64 zmm0, [rsi + rdx]
        vmovdqu64 [rdi + rdx], zmm0
        jmp 1b
    2:
        vzeroupper
    3:
        test rdx, rdx
        jz  4f
        dec rdx
        mov al, [rsi + rdx]
        mov [rdi + rdx], al
        jmp 3b
    4:
        ret

    // void df_copy_avx2(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    // Smart Prologue-Align: aligns dst to 32B boundary, then blasts 128B (4 x 256-bit YMM) aligned stores!
    .global df_copy_avx2
    df_copy_avx2:
        cmp rdx, 64
        jb  2f
        test rdi, 31
        jz  1f
        vmovdqu ymm0, [rsi]
        vmovdqu [rdi], ymm0
        mov rax, rdi
        and rax, 31
        mov rcx, 32
        sub rcx, rax
        add rdi, rcx
        add rsi, rcx
        sub rdx, rcx
    1:  // dst is guaranteed 32B-aligned! 128B unrolled aligned AVX2 loop
        cmp rdx, 128
        jb  11f
        vmovdqu ymm0, [rsi]
        vmovdqu ymm1, [rsi + 32]
        vmovdqu ymm2, [rsi + 64]
        vmovdqu ymm3, [rsi + 96]
        vmovdqa [rdi], ymm0
        vmovdqa [rdi + 32], ymm1
        vmovdqa [rdi + 64], ymm2
        vmovdqa [rdi + 96], ymm3
        add rsi, 128
        add rdi, 128
        sub rdx, 128
        jmp 1b
    11:
        cmp rdx, 32
        jb  3f
        vmovdqu ymm0, [rsi]
        vmovdqa [rdi], ymm0
        add rsi, 32
        add rdi, 32
        sub rdx, 32
        jmp 11b
    2:
        cmp rdx, 32
        jb  3f
        vmovdqu ymm0, [rsi]
        vmovdqu [rdi], ymm0
        add rsi, 32
        add rdi, 32
        sub rdx, 32
        jmp 2b
    3:
        vzeroupper
        mov rcx, rdx
        rep movsb
        ret

    // void df_stream_copy_avx2(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    // Smart Prologue-Align -> 32B-aligned non-temporal vmovntdq streaming stores for ANY dst!
    .global df_stream_copy_avx2
    df_stream_copy_avx2:
        cmp rdx, 64
        jb  df_copy_avx2
        test rdi, 31
        jz  1f
        vmovdqu ymm0, [rsi]
        vmovdqu [rdi], ymm0
        mov rax, rdi
        and rax, 31
        mov rcx, 32
        sub rcx, rax
        add rdi, rcx
        add rsi, rcx
        sub rdx, rcx
    1:
        cmp rdx, 32
        jb  2f
        vmovdqu ymm0, [rsi]
        vmovntdq [rdi], ymm0
        add rsi, 32
        add rdi, 32
        sub rdx, 32
        jmp 1b
    2:
        sfence
        vzeroupper
        mov rcx, rdx
        rep movsb
        ret

    // void df_zero_avx2(uint8_t* dst=%rdi, size_t len=%rsi)
    .global df_zero_avx2
    df_zero_avx2:
        vpxor ymm0, ymm0, ymm0
    1:
        cmp rsi, 32
        jb  2f
        vmovdqu [rdi], ymm0
        add rdi, 32
        sub rsi, 32
        jmp 1b
    2:
        vzeroupper
        xor eax, eax
        mov rcx, rsi
        rep stosb
        ret

    // void df_move_back_avx2(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    .global df_move_back_avx2
    df_move_back_avx2:
    1:
        cmp rdx, 32
        jb  2f
        sub rdx, 32
        vmovdqu ymm0, [rsi + rdx]
        vmovdqu [rdi + rdx], ymm0
        jmp 1b
    2:
        vzeroupper
    3:
        test rdx, rdx
        jz  4f
        dec rdx
        mov al, [rsi + rdx]
        mov [rdi + rdx], al
        jmp 3b
    4:
        ret

    // uint64_t df_is_zero_4k_avx2(const uint8_t* page=%rdi)
    .global df_is_zero_4k_avx2
    df_is_zero_4k_avx2:
        mov rcx, 64
    1:
        vmovdqu ymm0, [rdi]
        vpor ymm0, ymm0, [rdi + 32]
        vptest ymm0, ymm0
        jnz 2f
        add rdi, 64
        dec rcx
        jnz 1b
        vzeroupper
        mov eax, 1
        ret
    2:
        vzeroupper
        xor eax, eax
        ret

    // size_t df_common_prefix_len_avx2(const uint8_t* a=%rdi, const uint8_t* b=%rsi, size_t max_len=%rdx)
    .global df_common_prefix_len_avx2
    df_common_prefix_len_avx2:
        xor eax, eax
    1:
        cmp rdx, 32
        jb  2f
        vmovdqu ymm0, [rdi + rax]
        vpcmpeqb ymm0, ymm0, [rsi + rax]
        vpmovmskb ecx, ymm0
        not ecx
        test ecx, ecx
        jnz 4f
        add rax, 32
        sub rdx, 32
        jmp 1b
    4:
        bsf ecx, ecx
        vzeroupper
        add rax, rcx
        ret
    2:
        vzeroupper
    3:
        cmp rdx, 8
        jb  5f
        mov r8, [rdi + rax]
        xor r8, [rsi + rax]
        jnz 6f
        add rax, 8
        sub rdx, 8
        jmp 3b
    6:
        bsf rcx, r8
        shr rcx, 3
        add rax, rcx
        ret
    5:
        test rdx, rdx
        jz  7f
        mov cl, [rdi + rax]
        cmp cl, [rsi + rax]
        jne 7f
        inc rax
        dec rdx
        jmp 5b
    7:
        ret
    "#
);
