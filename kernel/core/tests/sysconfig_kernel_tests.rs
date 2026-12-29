//! Kernel integration tests for `SyscallNr::SysConfigApply` (`130`), `SyscallNr::SysConfigQuery` (`131`),
//! hardware `R--` mapping, atomic RCU epoch swap, reboot-only detection, `PendingConsentQueue` gating,
//! Ed25519 + SHA-256 verification, and A/B `sysconfig.lkg` boot fallback.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use kernel_core::approve_sysconfig_consent;
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sandbox::{ConsentPolicy, SandboxContext};
use kernel_core::sched::{CoreTopology, KernelSchedCtx};
use kernel_core::state::{
    SCHEDULER, clear_runtime_test_pointers, configure_runtime_for_test,
};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::ipc::test_set_active_pid;
use kernel_core::syscall::sec_perm::{issue_consent_approval_token, test_set_sandbox};
use kernel_core::syscall::sysconfig::query_vmo_cap_rights;
use kernel_core::syscall::syscall_dispatch;
use kernel_core::sysconfig_rt::{
    self, KERNEL_SYSCONFIG_RO_VA_BASE, SYSCONFIG_LIVE, SYSCONFIG_MAX_DIRTY_BOOTS,
    SYSCONFIG_PKI_ATTACHED_MAGIC, SYSCONFIG_PKI_SCHEMA, SysConfigPkiTrustConfig,
    SysConfigPkiTrustState, SysConfigVerifyError, ed25519_verify_strict,
    parse_sysconfig_with_pki_trailer, read_active_blob, select_boot_sysconfig_from_bytes,
    set_root_verifying_key, set_system_ram_bytes, signing_transcript,
    verify_attached_sysconfig_container, verify_candidate_pki_tier1,
};
use kernel_crypto_pki::{
    OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_4, PkiTier, PkiVerifier,
    ValidityClock, X509Certificate,
};
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::sysconfig::{SYSCONFIG_FLAG_SIGNED, SysConfigBlob};
use runtime_abi::syscall::{
    CapId, CapRights, Errno, PERM_KIND_SYSCONFIG, PendingConsentAbi,
    SYSCONFIG_APPLY_REBOOT_REQUIRED, SYSCONFIG_STATUS_HW_RO_MAPPED,
    SYSCONFIG_STATUS_REBOOT_REQUIRED, SYSCONFIG_STATUS_SIGNED_VERIFIED, SysConfigQueryInfo,
    SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: SpinLock<()> = SpinLock::new(());
static MAP_LOG: SpinLock<Vec<(u64, u64, PageFlags)>> = SpinLock::new(Vec::new());

struct MockCtx;
impl TaskContext for MockCtx {
    fn empty() -> Self {
        Self
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
        Self
    }
}

struct MockPt;
impl PageTable for MockPt {
    const LEVELS: usize = 4;
    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        MAP_LOG.lock().push((va.as_u64(), pa.as_u64(), flags));
        Ok(())
    }
    fn unmap(&mut self, _va: VirtAddr) -> Result<PhysAddr, HalError> {
        Err(HalError::NotMapped)
    }
    fn translate(&self, _va: VirtAddr) -> Option<PhysAddr> {
        None
    }
    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self)
    }
    fn activate(&self) {}
    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
}

struct MockArch;
impl Arch for MockArch {
    const NAME: &'static str = "x86_64";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;
    type PageTable = MockPt;
    type Context = MockCtx;

    fn early_init() {}
    fn vm_regions() -> VmRegions {
        VmRegions {
            hhdm_base: 0,
            vmalloc_base: 0,
            mmio_base: 0,
            kernel_base: Self::KERNEL_BASE,
        }
    }
    fn active_page_table() -> Self::PageTable {
        MockPt
    }
    fn clear_lower_half(_pt: &mut Self::PageTable) {}
    fn init_traps_and_timer(_tick_hz: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "mock",
            timer_name: "mock",
            tick_hz: 100,
            ticks_per_ms: 1,
        }
    }
    fn init_syscalls(_handler: SyscallHandler) {}
    unsafe fn enter_userspace(_entry_va: u64, _user_sp: u64) -> isize {
        0
    }
    fn exit_userspace(_exit_code: isize) -> ! {
        loop {}
    }
    fn timer_ticks() -> u64 {
        1
    }
    fn allocate_msi(_target: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0xFEE0_0000,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(_old: *mut Self::Context, _new: *const Self::Context) {}
    fn cpu_id() -> CpuId {
        CpuId(0)
    }
    fn disable_irqs() {}
    fn enable_irqs() {}
    fn halt_once() {}
    fn halt_loop() -> ! {
        loop {}
    }
    fn spin_hint() {}
}

struct MockInfo;
impl PlatformInfo for MockInfo {
    const MACHINE_ID: &'static str = "test-machine";
    const TARGET_CPU: &'static str = "test-cpu";
    const NUM_CORES: usize = 1;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 1;
    const USER_CORES_MASK: u64 = 1;
    const ALLOW_EXCLUSIVE_PINNING: bool = false;
    const REBAR_SPARSE_APERTURE: bool = false;
    const VIRTUAL_MMIO_BRIDGE: bool = false;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct MemBlk;
impl BlockDevice for MemBlk {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        64
    }
    fn read_sector(&mut self, _lba: u64, _buf: &mut [u8]) -> Result<(), HalError> {
        Ok(())
    }
    fn write_sector(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), HalError> {
        Ok(())
    }
}

struct MockPlatform(MemBlk);
impl PlatformDevices for MockPlatform {
    type Info = MockInfo;
    type BootBlock = MemBlk;
    fn init(_boot_info: &BootInfo) -> Self {
        Self(MemBlk)
    }
    fn write_console(&mut self, _s: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.0)
    }
}

// ---------------------------------------------------------------------------
// Test-only RFC 8032 Ed25519 signer (using RFC 8032 vector 1 seed -> deterministic test root key)
// ---------------------------------------------------------------------------

mod test_ed25519_signer {
    type Fe = [i64; 16];
    const GF0: Fe = [0; 16];
    const GF1: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const D2_CONST: Fe = [
        0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2,
        0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
    ];
    const X_BASE: Fe = [
        0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231,
        0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
    ];
    const Y_BASE: Fe = [
        0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    ];
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    const K512: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];

    fn fe_add(a: &Fe, b: &Fe) -> Fe {
        let mut o = [0i64; 16];
        for i in 0..16 {
            o[i] = a[i] + b[i];
        }
        o
    }
    fn fe_sub(a: &Fe, b: &Fe) -> Fe {
        let mut o = [0i64; 16];
        for i in 0..16 {
            o[i] = a[i] - b[i];
        }
        o
    }
    fn fe_carry(o: &mut Fe) {
        for i in 0..16 {
            o[i] += 1i64 << 16;
            let c = o[i] >> 16;
            if i < 15 {
                o[i + 1] += c - 1;
            } else {
                o[0] += (c - 1) * 38;
            }
            o[i] -= c << 16;
        }
    }
    fn fe_mul(a: &Fe, b: &Fe) -> Fe {
        let mut t = [0i64; 31];
        for i in 0..16 {
            for j in 0..16 {
                t[i + j] += a[i] * b[j];
            }
        }
        for i in 0..15 {
            t[i] += 38 * t[i + 16];
        }
        let mut o = [0i64; 16];
        o.copy_from_slice(&t[..16]);
        fe_carry(&mut o);
        fe_carry(&mut o);
        o
    }
    fn fe_sq(a: &Fe) -> Fe {
        fe_mul(a, a)
    }
    fn fe_cswap(p: &mut Fe, q: &mut Fe, b: i64) {
        let c = !(b - 1);
        for i in 0..16 {
            let t = c & (p[i] ^ q[i]);
            p[i] ^= t;
            q[i] ^= t;
        }
    }
    fn fe_pack(o: &mut [u8; 32], n: &Fe) {
        let mut t = *n;
        fe_carry(&mut t);
        fe_carry(&mut t);
        fe_carry(&mut t);
        let mut m = [0i64; 16];
        for _ in 0..2 {
            m[0] = t[0] - 0xffed;
            for i in 1..15 {
                m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                m[i - 1] &= 0xffff;
            }
            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            let b = (m[15] >> 16) & 1;
            m[14] &= 0xffff;
            fe_cswap(&mut t, &mut m, 1 - b);
        }
        for i in 0..16 {
            o[2 * i] = (t[i] & 0xff) as u8;
            o[2 * i + 1] = (t[i] >> 8) as u8;
        }
    }
    fn fe_inv(i: &Fe) -> Fe {
        let mut c = *i;
        for a in (0..=253).rev() {
            c = fe_sq(&c);
            if a != 2 && a != 4 {
                c = fe_mul(&c, i);
            }
        }
        c
    }
    fn pt_add(p: &mut [Fe; 4], q: &[Fe; 4]) {
        let a = fe_mul(&fe_sub(&p[1], &p[0]), &fe_sub(&q[1], &q[0]));
        let b = fe_mul(&fe_add(&p[1], &p[0]), &fe_add(&q[1], &q[0]));
        let c = fe_mul(&fe_mul(&p[3], &q[3]), &D2_CONST);
        let d = fe_mul(
            &fe_mul(&p[2], &q[2]),
            &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        let e = fe_sub(&b, &a);
        let f = fe_sub(&d, &c);
        let g = fe_add(&d, &c);
        let h = fe_add(&b, &a);
        p[0] = fe_mul(&e, &f);
        p[1] = fe_mul(&h, &g);
        p[2] = fe_mul(&g, &f);
        p[3] = fe_mul(&e, &h);
    }
    fn pt_cswap(p: &mut [Fe; 4], q: &mut [Fe; 4], b: i64) {
        for i in 0..4 {
            fe_cswap(&mut p[i], &mut q[i], b);
        }
    }
    fn scalar_base(p: &mut [Fe; 4], s: &[u8; 32]) {
        let mut q = [X_BASE, Y_BASE, GF1, fe_mul(&X_BASE, &Y_BASE)];
        *p = [GF0, GF1, GF1, GF0];
        for i in (0..=255).rev() {
            let b = ((s[i / 8] >> (i & 7)) & 1) as i64;
            pt_cswap(p, &mut q, b);
            pt_add(&mut q, p);
            let pc = *p;
            pt_add(p, &pc);
            pt_cswap(p, &mut q, b);
        }
    }
    fn pack_pt(r: &mut [u8; 32], p: &[Fe; 4]) {
        let zi = fe_inv(&p[2]);
        let tx = fe_mul(&p[0], &zi);
        let ty = fe_mul(&p[1], &zi);
        fe_pack(r, &ty);
        let mut xb = [0u8; 32];
        fe_pack(&mut xb, &tx);
        r[31] ^= (xb[0] & 1) << 7;
    }
    fn mod_l(r: &mut [u8], x_in: &[i64; 64]) {
        let mut x = *x_in;
        for i in (32..=63).rev() {
            let mut carry = 0i64;
            for j in (i - 32)..(i - 12) {
                x[j] += carry - 16 * x[i] * (L_LE[j - (i - 32)] as i64);
                carry = (x[j] + 128) >> 8;
                x[j] -= carry << 8;
            }
            x[i - 12] += carry;
            x[i] = 0;
        }
        let mut carry = 0i64;
        for j in 0..32 {
            x[j] += carry - (x[31] >> 4) * (L_LE[j] as i64);
            carry = x[j] >> 8;
            x[j] &= 255;
        }
        for j in 0..32 {
            x[j] -= carry * (L_LE[j] as i64);
        }
        for i in 0..32 {
            if i < 31 {
                x[i + 1] += x[i] >> 8;
            }
            r[i] = (x[i] & 255) as u8;
        }
    }
    fn reduce(r: &mut [u8; 64]) {
        let mut x = [0i64; 64];
        for i in 0..64 {
            x[i] = r[i] as i64;
            r[i] = 0;
        }
        mod_l(r, &x);
    }
    fn sha512(parts: &[&[u8]]) -> [u8; 64] {
        let mut st: [u64; 8] = [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ];
        let mut blk = [0u8; 128];
        let mut fill = 0usize;
        let mut total = 0u128;
        for sl in parts {
            total += sl.len() as u128;
            let mut off = 0usize;
            while off < sl.len() {
                let take = (128 - fill).min(sl.len() - off);
                blk[fill..fill + take].copy_from_slice(&sl[off..off + take]);
                fill += take;
                off += take;
                if fill == 128 {
                    compress(&mut st, &blk);
                    fill = 0;
                }
            }
        }
        blk[fill] = 0x80;
        fill += 1;
        if fill > 112 {
            for z in &mut blk[fill..128] {
                *z = 0;
            }
            compress(&mut st, &blk);
            fill = 0;
        }
        for z in &mut blk[fill..112] {
            *z = 0;
        }
        blk[112..128].copy_from_slice(&(total * 8).to_be_bytes());
        compress(&mut st, &blk);
        let mut out = [0u8; 64];
        for (i, w) in st.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
    fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            let o = i * 8;
            w[i] = u64::from_be_bytes([
                block[o], block[o + 1], block[o + 2], block[o + 3], block[o + 4], block[o + 5],
                block[o + 6], block[o + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K512[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    pub fn pk_from_seed(seed: &[u8; 32]) -> [u8; 32] {
        let mut d = sha512(&[seed]);
        d[0] &= 248;
        d[31] &= 127;
        d[31] |= 64;
        let mut s = [0u8; 32];
        s.copy_from_slice(&d[0..32]);
        let mut p = [GF0; 4];
        scalar_base(&mut p, &s);
        let mut pk = [0u8; 32];
        pack_pt(&mut pk, &p);
        pk
    }

    pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        let mut d = sha512(&[seed]);
        d[0] &= 248;
        d[31] &= 127;
        d[31] |= 64;
        let mut p = [GF0; 4];
        let mut s_clamped = [0u8; 32];
        s_clamped.copy_from_slice(&d[0..32]);
        scalar_base(&mut p, &s_clamped);
        let mut pk = [0u8; 32];
        pack_pt(&mut pk, &p);

        let mut r_hash = sha512(&[&d[32..64], msg]);
        reduce(&mut r_hash);
        let mut r_sc = [0u8; 32];
        r_sc.copy_from_slice(&r_hash[0..32]);
        let mut r_pt = [GF0; 4];
        scalar_base(&mut r_pt, &r_sc);
        let mut r_bytes = [0u8; 32];
        pack_pt(&mut r_bytes, &r_pt);

        let mut k_hash = sha512(&[&r_bytes, &pk, msg]);
        reduce(&mut k_hash);
        let mut x = [0i64; 64];
        for i in 0..32 {
            x[i] = r_hash[i] as i64;
        }
        for i in 0..32 {
            for j in 0..32 {
                x[i + j] += (k_hash[i] as i64) * (d[j] as i64);
            }
        }
        let mut s_bytes = [0u8; 32];
        mod_l(&mut s_bytes, &x);

        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(&r_bytes);
        sig[32..64].copy_from_slice(&s_bytes);
        sig
    }
}

const TEST_SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

fn sign_blob_with_test_key(blob: &mut SysConfigBlob) {
    blob.header.flags |= SYSCONFIG_FLAG_SIGNED;
    blob.seal_payload_sha256();
    let msg = signing_transcript(blob);
    blob.header.ed25519_sig = test_ed25519_signer::sign(&TEST_SEED, &msg);
}

struct TestHarness {
    _arena: Box<[u8]>,
    _alloc: Box<BitmapFrameAllocator>,
    _plat: Box<MockPlatform>,
    pk: [u8; 32],
}

fn setup_kernel_test_env() -> TestHarness {
    let arena = vec![0u8; 64 * 4096].into_boxed_slice();
    let hhdm = (arena.as_ptr() as u64 + 4095) & !4095;
    let region = MemoryRegion {
        base: 4096,
        len: 48 * 4096,
        kind: MemoryKind::Usable,
        _pad: 0,
    };
    let mut alloc = Box::new(unsafe { BitmapFrameAllocator::init(&[region], hhdm, 4096) }.unwrap());
    let mut plat = Box::new(MockPlatform(MemBlk));

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        let _ = sched.spawn_task(100, 4, 1, KernelSchedCtx::empty_const());
        let _ = sched.pick_next(0);
    }

    sysconfig_rt::reset_for_test();
    MAP_LOG.lock().clear();
    let pk = test_ed25519_signer::pk_from_seed(&TEST_SEED);
    set_root_verifying_key(Some(pk));
    set_system_ram_bytes(2 * 1024 * 1024 * 1024);

    clear_runtime_test_pointers();
    configure_runtime_for_test(
        (&mut *plat as *mut MockPlatform) as usize,
        (&mut *alloc as *mut BitmapFrameAllocator) as usize,
        hhdm,
        None,
    );
    test_set_active_pid(0);
    test_set_sandbox(SandboxContext::unrestricted_root(), "sysconfig-admin");
    TestHarness {
        _arena: arena,
        _alloc: alloc,
        _plat: plat,
        pk,
    }
}

#[test]
fn kernel_ed25519_matches_rfc8032_and_rejects_forgery_and_downgrades() {
    let _g = TEST_LOCK.lock();
    let h = setup_kernel_test_env();
    let pk = h.pk;

    let sig_empty = test_ed25519_signer::sign(&TEST_SEED, b"");
    assert!(ed25519_verify_strict(&pk, b"", &sig_empty));
    assert!(!ed25519_verify_strict(&pk, b"forged", &sig_empty));

    // Unsigned blob rejected
    let mut unsigned = SysConfigBlob::baseline_2g();
    unsigned.header.generation = 2;
    unsigned.seal_payload_sha256();
    let rc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&unsigned as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, Errno::Perm as isize);

    // Tampered payload SHA-256 rejected (tcp_ecn_enabled doesn't alter estimated_ram_bytes)
    let mut tampered = SysConfigBlob::baseline_2g();
    tampered.header.generation = 2;
    sign_blob_with_test_key(&mut tampered);
    tampered.net.tcp_ecn_enabled = 0;
    let rc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&tampered as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, Errno::Perm as isize);

    // Tampered max_sockets without updating header.estimated_ram_bytes triggers HeaderRamMismatch
    let mut ram_mismatch = SysConfigBlob::baseline_2g();
    ram_mismatch.header.generation = 2;
    sign_blob_with_test_key(&mut ram_mismatch);
    ram_mismatch.net.max_sockets = 256;
    let rc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&ram_mismatch as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, Errno::Inval as isize);

    // Forged Ed25519 signature rejected
    let mut bad_sig = SysConfigBlob::baseline_2g();
    bad_sig.header.generation = 2;
    sign_blob_with_test_key(&mut bad_sig);
    bad_sig.header.ed25519_sig[0] ^= 0x55;
    let rc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&bad_sig as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, Errno::Perm as isize);

    // Security downgrade rejected even when signed
    let mut downgrade = SysConfigBlob::baseline_2g();
    downgrade.header.generation = 2;
    downgrade.security.enforce_wx = 0;
    sign_blob_with_test_key(&mut downgrade);
    let rc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&downgrade as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, Errno::Perm as isize);

    // RAM oversubscription rejected
    let mut ram_over = SysConfigBlob::baseline_2g();
    ram_over.header.generation = 2;
    ram_over.fs.page_cache_mb = 1536;
    ram_over.seal_payload_sha256();
    ram_over.header.min_ram_bytes = ram_over.header.estimated_ram_bytes;
    sign_blob_with_test_key(&mut ram_over);
    let rc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&ram_over as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, Errno::NoMem as isize);

    // Out-of-bounds field rejected
    let mut oob = SysConfigBlob::baseline_2g();
    oob.header.generation = 2;
    oob.net.max_sockets = 4;
    sign_blob_with_test_key(&mut oob);
    let rc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&oob as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, Errno::Inval as isize);

    clear_runtime_test_pointers();
}

#[test]
fn consent_gate_never_auto_approves_then_rcu_swaps_and_maps_hw_ro() {
    let _g = TEST_LOCK.lock();
    let _h = setup_kernel_test_env();

    // Non-unrestricted / non-root sandbox must be denied
    let mut non_admin = SandboxContext::for_service(9, "untrusted", 0, false);
    non_admin.uid = 1000;
    non_admin.consent_policy = ConsentPolicy::InteractivePromptRequired;
    test_set_sandbox(non_admin, "untrusted-app");

    let mut gen2 = SysConfigBlob::baseline_2g();
    gen2.header.generation = 2;
    gen2.net.max_sockets = 256;
    gen2.net.vpp_enabled = 0;
    gen2.sched.timeslice_us = 8000;
    sign_blob_with_test_key(&mut gen2);

    let rc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&gen2 as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, Errno::Perm as isize);

    // Admin with InteractivePromptRequired -> NEVER silently auto-approves; returns Errno::Again
    let mut admin = SandboxContext::unrestricted_root();
    admin.consent_policy = ConsentPolicy::InteractivePromptRequired;
    test_set_sandbox(admin, "dinoctl");

    let mut info = SysConfigQueryInfo::empty();
    let rc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&gen2 as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        (&mut info as *mut SysConfigQueryInfo) as u64,
        0,
        0,
        0,
    );
    assert_eq!(rc, Errno::Again as isize);
    assert_eq!(read_active_blob().header.generation, 1);

    // Poll pending consent prompt from trusted shell
    let mut pending = PendingConsentAbi::empty();
    let polled = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::PermPollPending as u64,
        (&mut pending as *mut PendingConsentAbi) as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(polled, 1);
    assert_eq!(pending.perm_kind, PERM_KIND_SYSCONFIG);
    assert_eq!(pending.arg0, 2);

    // Explicitly approve the queued request, then retry SysConfigApply
    let approved = approve_sysconfig_consent::<MockPlatform>(pending.req_id).unwrap();
    assert_eq!(approved.arg0, 2);

    let rc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&gen2 as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        (&mut info as *mut SysConfigQueryInfo) as u64,
        0,
        0,
        0,
    );
    assert_eq!(rc, 0, "live-only swap must not require reboot");
    assert_eq!(info.generation, 2);
    assert_eq!(info.rcu_epoch, 2);
    assert_ne!(info.vmo_cap_id, 0);
    assert_ne!(info.user_ro_va, 0);
    assert!(info.kernel_ro_va >= KERNEL_SYSCONFIG_RO_VA_BASE);
    assert_ne!(info.flags & SYSCONFIG_STATUS_SIGNED_VERIFIED, 0);
    assert_ne!(info.flags & SYSCONFIG_STATUS_HW_RO_MAPPED, 0);
    assert_eq!(info.flags & SYSCONFIG_STATUS_REBOOT_REQUIRED, 0);

    // Verify lock-free RCU reader + static-key live hooks updated
    let live_blob = read_active_blob();
    assert_eq!(live_blob.net.max_sockets, 256);
    assert_eq!(SYSCONFIG_LIVE.max_sockets.load(Ordering::Relaxed), 256);
    assert!(!SYSCONFIG_LIVE.vpp_enabled.load(Ordering::Relaxed));
    assert_eq!(SYSCONFIG_LIVE.timeslice_us.load(Ordering::Relaxed), 8000);
    assert_eq!(SYSCONFIG_LIVE.epoch.load(Ordering::Relaxed), 2);

    // Verify hardware R-- PTE flags (zero W, zero X) for both kernel_ro_va and user_ro_va
    let logs = MAP_LOG.lock().clone();
    let kernel_map = logs
        .iter()
        .find(|(va, _, _)| *va == info.kernel_ro_va)
        .expect("kernel R-- mapping recorded");
    assert!(kernel_map.2.readable);
    assert!(!kernel_map.2.writable);
    assert!(!kernel_map.2.executable);
    assert!(!kernel_map.2.user);

    let user_map = logs
        .iter()
        .find(|(va, _, _)| *va == info.user_ro_va)
        .expect("user R-- mapping recorded");
    assert!(user_map.2.readable);
    assert!(!user_map.2.writable);
    assert!(!user_map.2.executable);
    assert!(user_map.2.user);

    // Verify VMO capability is strictly READ | MAP (no WRITE, no DMA)
    let rights = query_vmo_cap_rights(info.vmo_cap_id).expect("VMO cap must exist");
    assert!(rights.contains(CapRights(CapRights::READ.0 | CapRights::MAP.0)));
    assert!(!rights.contains(CapRights::WRITE));
    assert!(!rights.contains(CapRights::DMA));
    let _ = CapId(info.vmo_cap_id);

    // Gen 3 with reboot-only field (`sched.max_threads`) approved via single-use approval token
    let mut gen3 = gen2;
    gen3.header.generation = 3;
    gen3.sched.max_threads = 512;
    gen3.net.max_sockets = 320;
    sign_blob_with_test_key(&mut gen3);

    let tok = issue_consent_approval_token("dinoctl", PERM_KIND_SYSCONFIG, 3, "sysconfig").unwrap();
    let mut info3 = SysConfigQueryInfo::empty();
    let rc3 = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&gen3 as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        (&mut info3 as *mut SysConfigQueryInfo) as u64,
        tok,
        0,
        0,
    );
    assert_eq!(rc3, SYSCONFIG_APPLY_REBOOT_REQUIRED as isize);
    assert_ne!(info3.flags & SYSCONFIG_STATUS_REBOOT_REQUIRED, 0);
    assert_eq!(info3.rcu_epoch, 3);
    assert_eq!(SYSCONFIG_LIVE.max_sockets.load(Ordering::Relaxed), 320);

    // SysConfigQuery (131) returns fresh R-- VMO handle and latest epoch
    let mut qinfo = SysConfigQueryInfo::empty();
    let qrc = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigQuery as u64,
        (&mut qinfo as *mut SysConfigQueryInfo) as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(qrc, 0);
    assert_eq!(qinfo.generation, 3);
    assert_eq!(qinfo.rcu_epoch, 3);
    assert_ne!(qinfo.vmo_cap_id, 0);

    // Anti-rollback: re-applying gen 2 must fail with Errno::Perm
    let rc_rollback = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&gen2 as *const SysConfigBlob) as u64,
        core::mem::size_of::<SysConfigBlob>() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc_rollback, Errno::Perm as isize);

    clear_runtime_test_pointers();
}

#[test]
fn kernel_ab_boot_fallback_recovers_lkg_on_corrupt_or_dirty_watchdog() {
    let pk = test_ed25519_signer::pk_from_seed(&TEST_SEED);
    let ram = 2 * 1024 * 1024 * 1024u64;

    let mut pri = SysConfigBlob::baseline_2g();
    pri.header.generation = 5;
    pri.net.max_sockets = 224;
    sign_blob_with_test_key(&mut pri);

    let mut lkg = SysConfigBlob::baseline_2g();
    lkg.header.generation = 4;
    lkg.net.max_sockets = 128;
    sign_blob_with_test_key(&mut lkg);

    // Healthy primary
    let r = select_boot_sysconfig_from_bytes(
        Some(pri.as_bytes()),
        Some(lkg.as_bytes()),
        Some(&pk),
        ram,
        0,
        true,
    )
    .unwrap();
    assert!(!r.fallback_to_lkg);
    assert!(r.signed_verified);
    assert_eq!(r.blob.header.generation, 5);

    // Corrupt primary -> falls back to verified LKG
    let mut bad_pri = *pri.as_bytes();
    bad_pri[220] ^= 0x01;
    let r = select_boot_sysconfig_from_bytes(
        Some(&bad_pri),
        Some(lkg.as_bytes()),
        Some(&pk),
        ram,
        0,
        true,
    )
    .unwrap();
    assert!(r.fallback_to_lkg);
    assert!(r.signed_verified);
    assert_eq!(r.blob.header.generation, 4);

    // Dirty-boot watchdog tripped -> forces LKG
    let r = select_boot_sysconfig_from_bytes(
        Some(pri.as_bytes()),
        Some(lkg.as_bytes()),
        Some(&pk),
        ram,
        SYSCONFIG_MAX_DIRTY_BOOTS,
        true,
    )
    .unwrap();
    assert!(r.fallback_to_lkg);
    assert_eq!(r.blob.header.generation, 4);

    // Both invalid -> Err
    assert_eq!(
        select_boot_sysconfig_from_bytes(
            Some(&bad_pri),
            Some(&bad_pri),
            Some(&pk),
            ram,
            0,
            true,
        ),
        Err(SysConfigVerifyError::BootFallbackExhausted)
    );
}

fn openssl_exec(args: &[&str], cwd: &std::path::Path) {
    let out = std::process::Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI required");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn issue_p384(
    dir: &std::path::Path,
    name: &str,
    cn: &str,
    ext: &str,
    ca_crt: Option<&str>,
    ca_key: Option<&str>,
    serial: &str,
) {
    openssl_exec(
        &[
            "ecparam",
            "-name",
            "secp384r1",
            "-genkey",
            "-noout",
            "-out",
            &format!("{name}.key"),
        ],
        dir,
    );
    std::fs::write(dir.join(format!("{name}.ext")), ext).unwrap();
    openssl_exec(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            &format!("{name}.key"),
            "-subj",
            &format!("/O=DinoForgeOS/CN={cn}"),
            "-out",
            &format!("{name}.csr"),
        ],
        dir,
    );
    match (ca_crt, ca_key) {
        (None, None) => openssl_exec(
            &[
                "x509",
                "-req",
                "-sha384",
                "-in",
                &format!("{name}.csr"),
                "-signkey",
                &format!("{name}.key"),
                "-set_serial",
                serial,
                "-days",
                "365",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &format!("{name}.crt"),
            ],
            dir,
        ),
        (Some(cc), Some(ck)) => openssl_exec(
            &[
                "x509",
                "-req",
                "-sha384",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                cc,
                "-CAkey",
                ck,
                "-set_serial",
                serial,
                "-days",
                "365",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &format!("{name}.crt"),
            ],
            dir,
        ),
        _ => unreachable!(),
    }
}

fn b64_encode(bytes: &[u8]) -> std::string::String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = std::string::String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        out.push(TBL[b0 >> 2] as char);
        out.push(TBL[((b0 & 3) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TBL[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TBL[b2 & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn json_escape(s: &str) -> std::string::String {
    let mut out = std::string::String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn build_attached_container(
    blob: &SysConfigBlob,
    tier_claimed: u8,
    oid_claimed: &str,
    sig_der: &[u8],
    chain_pem: &str,
) -> Vec<u8> {
    let sig_b64 = b64_encode(sig_der);
    let json = alloc::format!(
        "{{\"schema\":\"{SYSCONFIG_PKI_SCHEMA}\",\"tier\":{tier_claimed},\"policy_oid\":\"{oid_claimed}\",\"blob_sha384\":\"{}\",\"signature_der_b64\":\"{sig_b64}\",\"cert_chain_pem\":\"{}\"}}",
        "0".repeat(96),
        json_escape(chain_pem),
    );
    let json_bytes = json.as_bytes();
    let mut out = Vec::with_capacity(core::mem::size_of::<SysConfigBlob>() + 16 + json_bytes.len());
    out.extend_from_slice(blob.as_bytes());
    out.extend_from_slice(&SYSCONFIG_PKI_ATTACHED_MAGIC);
    out.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(json_bytes);
    out
}

#[test]
fn kernel_tier1_p384_x509_verification_crl_and_tamper_rejection() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("kernel_sysconfig_pki_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();

    issue_p384(
        &dir,
        "root",
        "DinoForgeOS Root CA",
        "basicConstraints = critical, CA:TRUE, pathlen:1\nkeyUsage = critical, keyCertSign, cRLSign\n",
        None,
        None,
        "0x01",
    );
    issue_p384(
        &dir,
        "t1ca",
        "DinoForgeOS Tier 1 Driver CA",
        &alloc::format!(
            "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nextendedKeyUsage = codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_1}\n"
        ),
        Some("root.crt"),
        Some("root.key"),
        "0x11",
    );
    issue_p384(
        &dir,
        "t1leaf",
        "DinoSysConfig Tier-1 Signer",
        &alloc::format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_1}\n"
        ),
        Some("t1ca.crt"),
        Some("t1ca.key"),
        "0x101",
    );

    let root_pem = std::fs::read(dir.join("root.crt")).unwrap();
    let t1_chain = alloc::format!(
        "{}{}",
        std::fs::read_to_string(dir.join("t1leaf.crt")).unwrap(),
        std::fs::read_to_string(dir.join("t1ca.crt")).unwrap()
    );

    let pk = test_ed25519_signer::pk_from_seed(&TEST_SEED);
    let ram = 4 * 1024 * 1024 * 1024u64;
    let mut blob = SysConfigBlob::baseline_2g();
    blob.header.generation = 7;
    blob.net.max_sockets = 256;
    sign_blob_with_test_key(&mut blob);

    std::fs::write(dir.join("blob.bin"), blob.as_bytes()).unwrap();
    openssl_exec(
        &[
            "dgst",
            "-sha384",
            "-sign",
            "t1leaf.key",
            "-out",
            "blob.sig",
            "blob.bin",
        ],
        &dir,
    );
    let sig_der = std::fs::read(dir.join("blob.sig")).unwrap();
    let container = build_attached_container(&blob, 1, OID_DINOFORGE_TIER_1, &sig_der, &t1_chain);

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let clock = ValidityClock::UnixTime(now_unix);

    // 1. Valid Tier-1 P-384 container -> Verified(Tier1Driver)
    let cfg_enforcing = SysConfigPkiTrustConfig::custom_root(&root_pem, clock, true);
    let (parsed_blob, ed_ok, trust) = verify_attached_sysconfig_container(
        &container,
        None,
        ram,
        true,
        Some(&pk),
        &cfg_enforcing,
    )
    .unwrap();
    assert_eq!(parsed_blob, blob);
    assert!(ed_ok);
    assert!(matches!(
        trust,
        SysConfigPkiTrustState::Verified {
            tier: PkiTier::Tier1Driver,
            ..
        }
    ));

    // 2. Unsigned blob rejected in enforcing mode; returns honest UnlockedDev in dev mode (never Verified!)
    assert_eq!(
        verify_candidate_pki_tier1(&blob, None, &cfg_enforcing),
        Err(SysConfigVerifyError::SignatureMissing)
    );
    let cfg_dev = SysConfigPkiTrustConfig::custom_root(&root_pem, clock, false);
    let dev_state = verify_candidate_pki_tier1(&blob, None, &cfg_dev).unwrap();
    assert!(matches!(dev_state, SysConfigPkiTrustState::UnlockedDev { .. }));

    // 3. 1-bit flip in P-384 DER signature -> rejected
    let mut bad_sig = sig_der.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    let (_, bad_trailer) = parse_sysconfig_with_pki_trailer(&build_attached_container(
        &blob,
        1,
        OID_DINOFORGE_TIER_1,
        &bad_sig,
        &t1_chain,
    ))
    .unwrap();
    assert_eq!(
        verify_candidate_pki_tier1(&blob, bad_trailer.as_ref(), &cfg_enforcing),
        Err(SysConfigVerifyError::SignatureInvalid)
    );

    // 4. 1-bit tamper in blob bytes (resigned Ed25519 or raw) -> P-384 signature check rejects
    let mut tampered_blob = blob;
    tampered_blob.net.max_sockets = 512;
    tampered_blob.seal_payload_sha256();
    let (_, orig_trailer) = parse_sysconfig_with_pki_trailer(&container).unwrap();
    assert_eq!(
        verify_candidate_pki_tier1(&tampered_blob, orig_trailer.as_ref(), &cfg_enforcing),
        Err(SysConfigVerifyError::SignatureInvalid)
    );

    // 5. Revoked Tier-1 cert via CRL -> rejected with PkiRevoked
    let ca_db = dir.join("ca_db");
    std::fs::create_dir_all(&ca_db).unwrap();
    std::fs::write(ca_db.join("index.txt"), "").unwrap();
    std::fs::write(ca_db.join("crlnumber"), "01\n").unwrap();
    std::fs::write(
        dir.join("crl.cnf"),
        alloc::format!(
            "[ ca ]\ndefault_ca = t\n[ t ]\ndatabase = {}/index.txt\ncrlnumber = {}/crlnumber\ndefault_md = sha384\ndefault_crl_days = 30\n",
            ca_db.display(),
            ca_db.display()
        ),
    )
    .unwrap();
    openssl_exec(
        &[
            "ca",
            "-config",
            "crl.cnf",
            "-revoke",
            "t1leaf.crt",
            "-cert",
            "t1ca.crt",
            "-keyfile",
            "t1ca.key",
        ],
        &dir,
    );
    openssl_exec(
        &[
            "ca",
            "-config",
            "crl.cnf",
            "-gencrl",
            "-cert",
            "t1ca.crt",
            "-keyfile",
            "t1ca.key",
            "-out",
            "t1.crl",
        ],
        &dir,
    );
    let crl_pem = std::fs::read(dir.join("t1.crl")).unwrap();
    let crl_slice = [crl_pem.as_slice()];
    let mut cfg_rev = SysConfigPkiTrustConfig::custom_root(&root_pem, clock, true);
    cfg_rev.crls_pem_or_der = &crl_slice;
    assert_eq!(
        verify_candidate_pki_tier1(&blob, orig_trailer.as_ref(), &cfg_rev),
        Err(SysConfigVerifyError::PkiRevoked)
    );

    // 6. Wrong-tier certs (Tier-2 system, Tier-4 TLS) rejected with PkiPolicyViolation
    for (tag, oid, eku, serial) in [
        ("t2", OID_DINOFORGE_TIER_2, "codeSigning", "0x21"),
        ("t4", OID_DINOFORGE_TIER_4, "serverAuth", "0x41"),
    ] {
        issue_p384(
            &dir,
            &alloc::format!("{tag}ca"),
            &alloc::format!("{tag} CA"),
            &alloc::format!(
                "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nextendedKeyUsage = {eku}\ncertificatePolicies = {oid}\n"
            ),
            Some("root.crt"),
            Some("root.key"),
            serial,
        );
        issue_p384(
            &dir,
            &alloc::format!("{tag}leaf"),
            &alloc::format!("{tag} Leaf"),
            &alloc::format!(
                "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = {eku}\ncertificatePolicies = {oid}\n"
            ),
            Some(&alloc::format!("{tag}ca.crt")),
            Some(&alloc::format!("{tag}ca.key")),
            &alloc::format!("{serial}0"),
        );
        openssl_exec(
            &[
                "dgst",
                "-sha384",
                "-sign",
                &alloc::format!("{tag}leaf.key"),
                "-out",
                &alloc::format!("{tag}.sig"),
                "blob.bin",
            ],
            &dir,
        );
        let wrong_sig = std::fs::read(dir.join(format!("{tag}.sig"))).unwrap();
        let wrong_chain = alloc::format!(
            "{}{}",
            std::fs::read_to_string(dir.join(format!("{tag}leaf.crt"))).unwrap(),
            std::fs::read_to_string(dir.join(format!("{tag}ca.crt"))).unwrap()
        );
        let (_, wrong_trailer) = parse_sysconfig_with_pki_trailer(&build_attached_container(
            &blob,
            1,
            OID_DINOFORGE_TIER_1,
            &wrong_sig,
            &wrong_chain,
        ))
        .unwrap();
        assert_eq!(
            verify_candidate_pki_tier1(&blob, wrong_trailer.as_ref(), &cfg_enforcing),
            Err(SysConfigVerifyError::PkiPolicyViolation),
            "wrong tier {tag} MUST be rejected"
        );
    }

    // 7. Pinned repo Root CA + Tier-1 Driver CA acceptance check
    let repo_certs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../config/certs");
    let repo_t1 = X509Certificate::from_pem_or_der(
        &std::fs::read(repo_certs.join("dinoforge-tier1-driver-ca.crt")).unwrap(),
    )
    .unwrap();
    let repo_clock = ValidityClock::UnixTime(now_unix.max(repo_t1.not_before + 60));
    let mut verifier = PkiVerifier::with_pinned_root(repo_clock).unwrap();
    verifier
        .add_tier_ca(PkiTier::Tier1Driver, repo_t1, repo_clock)
        .unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn boot_handoff_fallback_4g_scales_scheduler_task_limit_to_max_threads() {
    let _g = TEST_LOCK.lock();
    let h = setup_kernel_test_env();
    let hhdm = (h._arena.as_ptr() as u64 + 4095) & !4095;
    let alloc_ptr = (&*h._alloc as *const BitmapFrameAllocator) as usize;
    let four_gib = 4u64 * 1024 * 1024 * 1024;

    let rep = sysconfig_rt::init_from_boot_handoff::<MockArch>(None, alloc_ptr, hhdm, four_gib);
    assert!(!rep.handoff_present);
    assert_eq!(rep.usable_ram_bytes, four_gib);

    let blob = read_active_blob();
    assert_eq!(blob.sched.max_tasks, 1024);
    assert_eq!(blob.sched.max_threads, 2048);
    assert_eq!(SYSCONFIG_LIVE.max_tasks.load(Ordering::Acquire), 1024);
    assert_eq!(SYSCONFIG_LIVE.max_threads.load(Ordering::Acquire), 2048);

    {
        let mut sched = SCHEDULER.lock();
        sched.sync_from_sysconfig();
        assert_eq!(sched.task_capacity(), 2048);
    }

    sysconfig_rt::reset_for_test();
    clear_runtime_test_pointers();
}
