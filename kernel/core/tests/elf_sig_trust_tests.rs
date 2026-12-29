//! Integration tests for `dinoforgeos-jv4.4` Part A + `jv4.2` handoff:
//! - ELF64 `.dinoforge.sig` P-384 verification (`kernel-crypto-pki` + SHA-384 streaming)
//! - Tier-2 OS broker capability binding (`PermDecide`, `SysConfigApply`, `SecUnlockUser`/`SecLockVault`)
//! - Tier-3 verified app strict sandbox, zero OS broker privilege, and same-publisher `AF_UNIX` IPC binding
//! - Developer Mode (`UnlockedDevSandbox`) confinement vs `Enforcing` mode unsigned rejection
//! - Hard rejection of Tier-4 TLS certs, CRL-revoked certs, 1-bit ELF / signature tampering, and malformed sections
//! - Honest `BootVerifyHandoff` -> `SecStatus` / `SecAttest` reporting (never spoofing Verified Boot)

extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use kernel_core::elf_audit::{
    EXEC_MONOTONIC_FLOOR_UNIX, Sha384Hasher, compute_publisher_spki_sha256,
    pinned_exec_pki_verifier, verify_elf64_signature_bytes, verify_elf64_signature_streaming,
};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sandbox::SandboxContext;
use kernel_core::sched::{CoreTopology, Scheduler};
use kernel_core::state::{
    BootVerifyState, CHANNELS, PIPES, SCHEDULER, boot_verify_state, clear_exec_pki_verifier,
    clear_runtime_test_pointers, configure_runtime_for_test, elf_verify_policy,
    init_boot_verify_from_boot_info, register_preempt_ops, set_elf_verify_policy,
    set_exec_pki_verifier, test_sandbox_for, test_seed_fs_file, test_seed_mock_security_engine,
};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::ipc::{clear_ipc_tables_for_test, test_set_active_pid};
use kernel_core::syscall::sec_perm::test_set_sandbox;
use kernel_core::syscall::syscall_dispatch;
use kernel_crypto_pki::{
    OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3, OID_DINOFORGE_TIER_4, PkiTier, PkiVerifier,
    ValidityClock, X509Certificate, X509Crl,
};
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::elf_sig::{
    AT_DINO_BOOT_STATUS, AT_DINO_TRUST_TIER, AT_DINO_VERIFY_POLICY, BOOT_VERIFY_HANDOFF_MAGIC,
    BootVerifyHandoff, BootVerifyStatus, DINO_SIG_FLAG_DIGEST_SHA384,
    DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE, DINOFORGE_SIG_SECTION_NAME, ElfSigLocation,
    ElfVerifyPolicy, TrustTier, encode_envelope_into, required_envelope_len,
    visit_elf64_covered_payload,
};
use runtime_abi::syscall::{
    AF_UNIX, Errno, FS_OPEN_CREATE, FS_OPEN_READ, FS_OPEN_WRITE, PendingConsentAbi,
    SEC_ATTEST_FLAG_BOOT_ENFORCING, SEC_ATTEST_FLAG_BOOT_SIG_PRESENT,
    SEC_ATTEST_FLAG_DEV_MODE_ACTIVE, SEC_ATTEST_FLAG_VERIFIED_BOOT,
    SEC_STATUS_FLAG_BOOT_ENFORCING, SEC_STATUS_FLAG_DEV_MODE_ACTIVE, SEC_STATUS_FLAG_VERIFIED_BOOT,
    SOCK_STREAM, STDIO_CAP_CLOSED, SecAttestReport, SecStatusInfo, SpawnExDesc, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

fn zeroed_boot_info() -> BootInfo {
    unsafe { core::mem::zeroed() }
}

fn switch_caller(pid: u32) {
    test_set_active_pid(pid);
    test_set_sandbox(test_sandbox_for(pid), "");
}

fn switch_caller_root() {
    test_set_active_pid(1);
    test_set_sandbox(SandboxContext::unrestricted_root(), "");
}

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static MOCK_TICKS: AtomicU64 = AtomicU64::new(1_000);
static LAST_PT_PAGES: SpinLock<BTreeMap<u64, u64>> = SpinLock::new(BTreeMap::new());
static MOCK_HHDM: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct TestCtx {
    _sp: u64,
}
impl TaskContext for TestCtx {
    fn empty() -> Self {
        Self { _sp: 0 }
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, sp: u64) -> Self {
        Self { _sp: sp }
    }
}

#[derive(Default)]
struct TestPt {
    mappings: BTreeMap<u64, PhysAddr>,
}
impl PageTable for TestPt {
    const LEVELS: usize = 4;
    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        _: PageFlags,
        _: PageSize,
        _: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        self.mappings.insert(va.as_u64(), pa);
        LAST_PT_PAGES.lock().insert(va.as_u64(), pa.as_u64());
        Ok(())
    }
    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        LAST_PT_PAGES.lock().remove(&va.as_u64());
        Ok(self.mappings.remove(&va.as_u64()).unwrap_or(PhysAddr::new(0)))
    }
    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let base = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        self.mappings
            .get(&base)
            .map(|pa| PhysAddr::new(pa.as_u64() + off))
    }
    fn clone_kernel_half(&self, _: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self::default())
    }
    fn activate(&self) {}
    fn flush_page_local(_: VirtAddr) {}
    fn flush_all_local() {}
}

struct TestArch;
impl Arch for TestArch {
    type PageTable = TestPt;
    type Context = TestCtx;
    const NAME: &'static str = "x86_64";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;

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
        TestPt::default()
    }
    fn clear_lower_half(_: &mut Self::PageTable) {}
    fn init_traps_and_timer(_: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "mock",
            timer_name: "mock",
            tick_hz: 100,
            ticks_per_ms: 1,
        }
    }
    fn init_syscalls(_: SyscallHandler) {}
    unsafe fn enter_userspace(_: u64, _: u64) -> isize {
        0
    }
    fn exit_userspace(_: isize) -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn timer_ticks() -> u64 {
        MOCK_TICKS.fetch_add(1, Ordering::Relaxed)
    }
    fn flush_icache_range(_: u64, _: usize) {}
    fn allocate_msi(_: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0xFEE0_0000,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(_: *mut Self::Context, _: *const Self::Context) {}
    fn cpu_id() -> CpuId {
        CpuId(0)
    }
    fn set_user_tls(_: u64) {}
    fn get_user_tls() -> u64 {
        0
    }
    fn disable_irqs() {}
    fn enable_irqs() {}
    fn halt_once() {}
    fn halt_loop() -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn spin_hint() {}
}

struct TestInfo;
impl PlatformInfo for TestInfo {
    const MACHINE_ID: &'static str = "test-elf-sig";
    const TARGET_CPU: &'static str = "test-cpu";
    const NUM_CORES: usize = 2;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 0b01;
    const USER_CORES_MASK: u64 = 0b11;
    const ALLOW_EXCLUSIVE_PINNING: bool = true;
    const REBAR_SPARSE_APERTURE: bool = true;
    const VIRTUAL_MMIO_BRIDGE: bool = true;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct MemBlk {
    sectors: Vec<[u8; 512]>,
}
impl MemBlk {
    fn new(sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; sectors],
        }
    }
}
impl BlockDevice for MemBlk {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        self.sectors.len() as u64
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        buf[..512].copy_from_slice(&self.sectors[idx]);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        self.sectors[idx].copy_from_slice(&buf[..512]);
        Ok(())
    }
}

struct TestPlatform {
    blk: MemBlk,
}
impl TestPlatform {
    fn new(sectors: usize) -> Self {
        Self {
            blk: MemBlk::new(sectors),
        }
    }
}
impl PlatformDevices for TestPlatform {
    type Info = TestInfo;
    type BootBlock = MemBlk;
    fn init(_: &BootInfo) -> Self {
        Self::new(8192)
    }
    fn write_console(&mut self, _s: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.blk)
    }
}

struct Arena {
    _data: Box<[u8]>,
}
impl Arena {
    fn new_aligned(pages: usize) -> (Self, u64) {
        let total = (pages + 2) * 4096;
        let _data = vec![0u8; total].into_boxed_slice();
        let raw = _data.as_ptr() as u64;
        let aligned = (raw + 4095) & !4095;
        (Self { _data }, aligned)
    }
}

struct Harness {
    _arena: Arena,
    _alloc: Box<BitmapFrameAllocator>,
    _plat: Box<TestPlatform>,
}

impl Harness {
    fn new() -> Self {
        LAST_PT_PAGES.lock().clear();
        clear_exec_pki_verifier();
        clear_runtime_test_pointers();
        clear_ipc_tables_for_test();
        *PIPES.lock() = kernel_core::pipe::PipeTable::new();
        *CHANNELS.lock() = kernel_core::cap::ChannelTable::new();
        let topo = CoreTopology::new_for_cores(2, 0b01, 0b11, true);
        *SCHEDULER.lock() = Scheduler::new(topo);

        let (_arena, hhdm) = Arena::new_aligned(512);
        MOCK_HHDM.store(hhdm, Ordering::Release);
        let regions = [MemoryRegion {
            base: 4096,
            len: 512 * 4096,
            kind: MemoryKind::Usable,
            _pad: 0,
        }];
        let mut _alloc =
            Box::new(unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() });
        let mut _plat = Box::new(TestPlatform::new(8192));
        let fs = DinoFs::format(&mut _plat.blk, 2).unwrap();

        let dev_ptr = (&mut *_plat as *mut TestPlatform) as usize;
        let alloc_ptr = (&mut *_alloc as *mut BitmapFrameAllocator) as usize;
        configure_runtime_for_test(dev_ptr, alloc_ptr, hhdm, Some(fs));
        test_set_active_pid(1);
        test_set_sandbox(SandboxContext::unrestricted_root(), "");
        register_preempt_ops::<TestArch>();
        SCHEDULER.lock().set_preemptive_mode(true);
        Self {
            _arena,
            _alloc,
            _plat,
        }
    }

    fn write_fs_file(&mut self, path: &str, data: &[u8]) {
        test_seed_fs_file(&mut self._plat.blk, path, data).expect("test_seed_fs_file");
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        SCHEDULER.lock().set_preemptive_mode(false);
        LAST_PT_PAGES.lock().clear();
        clear_exec_pki_verifier();
        clear_ipc_tables_for_test();
        clear_runtime_test_pointers();
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("elf_sig_trust_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_openssl(args: &[&str], cwd: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI required for test fixtures");
    assert!(
        out.status.success(),
        "openssl {:?} failed:\n{}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn issue_p384_cert(
    dir: &Path,
    name: &str,
    cn: &str,
    ext_cfg: &str,
    ca_cert: Option<&str>,
    ca_key: Option<&str>,
    serial_hex: &str,
) {
    run_openssl(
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
    fs::write(dir.join(format!("{name}.ext")), ext_cfg).unwrap();
    run_openssl(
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
    match (ca_cert, ca_key) {
        (None, None) => run_openssl(
            &[
                "x509",
                "-req",
                "-sha384",
                "-in",
                &format!("{name}.csr"),
                "-signkey",
                &format!("{name}.key"),
                "-set_serial",
                serial_hex,
                "-days",
                "365",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &format!("{name}.crt"),
            ],
            dir,
        ),
        (Some(cc), Some(ck)) => run_openssl(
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
                serial_hex,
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

struct EphemeralTestPki {
    dir: PathBuf,
    verifier: PkiVerifier,
    clock: ValidityClock,
    t2_cert_der: Vec<u8>,
    t3_alpha_der: Vec<u8>,
    t3_beta_der: Vec<u8>,
    t3_revoked_der: Vec<u8>,
    t4_tls_der: Vec<u8>,
}

impl EphemeralTestPki {
    fn create(tag: &str) -> Self {
        let dir = temp_dir(tag);
        issue_p384_cert(
            &dir,
            "root-ca",
            "DinoForgeOS Root CA",
            "basicConstraints = critical, CA:TRUE, pathlen:1\nkeyUsage = critical, keyCertSign, cRLSign\n",
            None,
            None,
            "0x01",
        );

        for (n, oid) in [(2, OID_DINOFORGE_TIER_2), (3, OID_DINOFORGE_TIER_3)] {
            issue_p384_cert(
                &dir,
                &format!("tier{n}"),
                &format!("Tier {n} CA"),
                &format!(
                    "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {oid}\n"
                ),
                Some("root-ca.crt"),
                Some("root-ca.key"),
                &format!("0x1{n}"),
            );
        }

        issue_p384_cert(
            &dir,
            "leaf2",
            "DinoForge System Builder",
            &format!(
                "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_2}\n"
            ),
            Some("tier2.crt"),
            Some("tier2.key"),
            "0x22",
        );

        issue_p384_cert(
            &dir,
            "leaf3_alpha",
            "Publisher Alpha",
            &format!(
                "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_3}\n"
            ),
            Some("tier3.crt"),
            Some("tier3.key"),
            "0x31",
        );
        issue_p384_cert(
            &dir,
            "leaf3_beta",
            "Publisher Beta",
            &format!(
                "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_3}\n"
            ),
            Some("tier3.crt"),
            Some("tier3.key"),
            "0x32",
        );
        issue_p384_cert(
            &dir,
            "leaf3_revoked",
            "Revoked App Publisher",
            &format!(
                "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_3}\n"
            ),
            Some("tier3.crt"),
            Some("tier3.key"),
            "0x3377",
        );

        // Tier-4 TLS CA + leaf (NO codeSigning)
        issue_p384_cert(
            &dir,
            "tier4",
            "Tier 4 TLS CA",
            &format!(
                "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nextendedKeyUsage = critical, serverAuth, clientAuth\ncertificatePolicies = {OID_DINOFORGE_TIER_4}\n"
            ),
            Some("root-ca.crt"),
            Some("root-ca.key"),
            "0x14",
        );
        issue_p384_cert(
            &dir,
            "leaf4",
            "hub.dinoforge.org",
            &format!(
                "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = critical, serverAuth, clientAuth\ncertificatePolicies = {OID_DINOFORGE_TIER_4}\n"
            ),
            Some("tier4.crt"),
            Some("tier4.key"),
            "0x24",
        );

        // OpenSSL CRL revoking leaf3_revoked.
        fs::create_dir_all(dir.join("crl_db")).unwrap();
        fs::write(dir.join("crl_db/index.txt"), "").unwrap();
        fs::write(dir.join("crl_db/crlnumber"), "01\n").unwrap();
        fs::write(
            dir.join("ca.cnf"),
            format!(
                "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndatabase = {db}/index.txt\ncrlnumber = {db}/crlnumber\ndefault_md = sha384\ndefault_crl_days = 30\n",
                db = dir.join("crl_db").display()
            ),
        )
        .unwrap();
        run_openssl(
            &[
                "ca",
                "-config",
                "ca.cnf",
                "-revoke",
                "leaf3_revoked.crt",
                "-cert",
                "tier3.crt",
                "-keyfile",
                "tier3.key",
            ],
            &dir,
        );
        run_openssl(
            &[
                "ca",
                "-config",
                "ca.cnf",
                "-gencrl",
                "-cert",
                "tier3.crt",
                "-keyfile",
                "tier3.key",
                "-out",
                "tier3.crl",
            ],
            &dir,
        );

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let clock = ValidityClock::UnixTime(now);
        let root_cert =
            X509Certificate::from_pem_or_der(&fs::read(dir.join("root-ca.crt")).unwrap()).unwrap();
        let t2_ca =
            X509Certificate::from_pem_or_der(&fs::read(dir.join("tier2.crt")).unwrap()).unwrap();
        let t3_ca =
            X509Certificate::from_pem_or_der(&fs::read(dir.join("tier3.crt")).unwrap()).unwrap();
        let t4_ca =
            X509Certificate::from_pem_or_der(&fs::read(dir.join("tier4.crt")).unwrap()).unwrap();
        let crl = X509Crl::from_pem_or_der(&fs::read(dir.join("tier3.crl")).unwrap()).unwrap();

        let mut verifier = PkiVerifier::with_custom_root(root_cert, clock).unwrap();
        verifier.add_tier_ca(PkiTier::Tier2System, t2_ca, clock).unwrap();
        verifier.add_tier_ca(PkiTier::Tier3App, t3_ca, clock).unwrap();
        verifier.add_tier_ca(PkiTier::Tier4Tls, t4_ca, clock).unwrap();
        verifier.add_verified_crl(crl).unwrap();

        Self {
            t2_cert_der: X509Certificate::from_pem_or_der(&fs::read(dir.join("leaf2.crt")).unwrap())
                .unwrap()
                .raw_der,
            t3_alpha_der: X509Certificate::from_pem_or_der(
                &fs::read(dir.join("leaf3_alpha.crt")).unwrap(),
            )
            .unwrap()
            .raw_der,
            t3_beta_der: X509Certificate::from_pem_or_der(
                &fs::read(dir.join("leaf3_beta.crt")).unwrap(),
            )
            .unwrap()
            .raw_der,
            t3_revoked_der: X509Certificate::from_pem_or_der(
                &fs::read(dir.join("leaf3_revoked.crt")).unwrap(),
            )
            .unwrap()
            .raw_der,
            t4_tls_der: X509Certificate::from_pem_or_der(&fs::read(dir.join("leaf4.crt")).unwrap())
                .unwrap()
                .raw_der,
            dir,
            verifier,
            clock,
        }
    }

    fn sign_elf(
        &self,
        elf: &[u8],
        tier: u32,
        key_name: &str,
        cert_der: &[u8],
        digest_mode: bool,
    ) -> Vec<u8> {
        let flags = DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE
            | if digest_mode {
                DINO_SIG_FLAG_DIGEST_SHA384
            } else {
                0
            };

        let mut canonical = Vec::new();
        let payload_len = visit_elf64_covered_payload(
            elf,
            ElfSigLocation::AttachedTrailer {
                offset: elf.len(),
                size: 0,
            },
            flags,
            |chunk| canonical.extend_from_slice(chunk),
        )
        .expect("canonical PT_LOAD payload");

        let digest_buf: [u8; 48];
        let to_sign: &[u8] = if digest_mode {
            let mut hasher = Sha384Hasher::new();
            hasher.update(&canonical);
            digest_buf = hasher.finalize();
            &digest_buf
        } else {
            &canonical
        };

        let msg_path = self.dir.join("to_sign.bin");
        let sig_path = self.dir.join("to_sign.sig");
        fs::write(&msg_path, to_sign).unwrap();
        run_openssl(
            &[
                "dgst",
                "-sha384",
                "-sign",
                key_name,
                "-out",
                sig_path.to_str().unwrap(),
                msg_path.to_str().unwrap(),
            ],
            &self.dir,
        );
        let sig_der = fs::read(&sig_path).unwrap();
        append_dinoforge_sig_section(elf, tier, payload_len, flags, cert_der, &sig_der)
    }
}

impl Drop for EphemeralTestPki {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Build a valid ELF64 binary with 1 RX PT_LOAD segment whose code starts at offset 0x1000.
fn build_minimal_elf64(machine: u16, entry_va: u64, code: &[u8]) -> Vec<u8> {
    let seg_off = 0x1000usize;
    let seg_len = code.len().max(16);
    let mut elf = vec![0u8; seg_off + seg_len];

    // Elf64_Ehdr
    elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&machine.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&entry_va.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
    elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize

    // Elf64_Phdr (PT_LOAD RX)
    let p = 64usize;
    elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[p + 8..p + 16].copy_from_slice(&(seg_off as u64).to_le_bytes()); // p_offset
    elf[p + 16..p + 24].copy_from_slice(&(entry_va & !0xFFF).to_le_bytes()); // p_vaddr
    elf[p + 24..p + 32].copy_from_slice(&(entry_va & !0xFFF).to_le_bytes()); // p_paddr
    elf[p + 32..p + 40].copy_from_slice(&(seg_len as u64).to_le_bytes()); // p_filesz
    elf[p + 40..p + 48].copy_from_slice(&(seg_len as u64).to_le_bytes()); // p_memsz
    elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    elf[seg_off..seg_off + code.len()].copy_from_slice(code);
    elf
}

/// Append `.dinoforge.sig` + `.shstrtab` + section header table (`SHT_PROGBITS` + `DFSIG01\0` footer)
/// after an existing section-free ELF64 image.
fn append_dinoforge_sig_section(
    base_elf: &[u8],
    tier: u32,
    payload_len: u64,
    flags: u32,
    cert_der: &[u8],
    sig_der: &[u8],
) -> Vec<u8> {
    let mut out = base_elf.to_vec();
    let sig_sec_off = out.len();
    let env_len = required_envelope_len(cert_der.len(), 0, sig_der.len()).unwrap();
    let mut env = vec![0u8; env_len];
    let written = encode_envelope_into(tier, payload_len, cert_der, &[], sig_der, flags, &mut env)
        .unwrap();
    assert_eq!(written, env_len);
    out.extend_from_slice(&env);

    // Build `.shstrtab` with `\0.shstrtab\0.dinoforge.sig\0`.
    let shstrtab_off = out.len();
    let mut shstrtab = Vec::new();
    shstrtab.push(0);
    let shstr_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");
    let sig_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(DINOFORGE_SIG_SECTION_NAME.as_bytes());
    shstrtab.push(0);
    out.extend_from_slice(&shstrtab);

    while out.len() % 8 != 0 {
        out.push(0);
    }
    let shoff = out.len() as u64;

    // shdr[0]: SHT_NULL
    out.extend_from_slice(&[0u8; 64]);
    // shdr[1]: .dinoforge.sig (SHT_PROGBITS = 1)
    let mut sh1 = [0u8; 64];
    sh1[0..4].copy_from_slice(&sig_name_off.to_le_bytes());
    sh1[4..8].copy_from_slice(&1u32.to_le_bytes());
    sh1[24..32].copy_from_slice(&(sig_sec_off as u64).to_le_bytes());
    sh1[32..40].copy_from_slice(&(env_len as u64).to_le_bytes());
    out.extend_from_slice(&sh1);
    // shdr[2]: .shstrtab (SHT_STRTAB = 3)
    let mut sh2 = [0u8; 64];
    sh2[0..4].copy_from_slice(&shstr_name_off.to_le_bytes());
    sh2[4..8].copy_from_slice(&3u32.to_le_bytes());
    sh2[24..32].copy_from_slice(&(shstrtab_off as u64).to_le_bytes());
    sh2[32..40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
    out.extend_from_slice(&sh2);

    // Patch e_shoff, e_shentsize, e_shnum, e_shstrndx.
    out[40..48].copy_from_slice(&shoff.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&3u16.to_le_bytes());
    out[62..64].copy_from_slice(&2u16.to_le_bytes());
    out
}

fn spawn_ex(path: &str) -> isize {
    switch_caller_root();
    LAST_PT_PAGES.lock().clear();
    let desc = SpawnExDesc {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: STDIO_CAP_CLOSED,
        stdout_h: STDIO_CAP_CLOSED,
        stderr_h: STDIO_CAP_CLOSED,
    };
    syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::TaskSpawnEx as u64,
        (&desc as *const SpawnExDesc) as u64,
        0,
        0,
        0,
        0,
        0,
    )
}

fn read_child_auxv(pid: u32) -> BTreeMap<u64, u64> {
    let sp = {
        let sched = SCHEDULER.lock();
        let idx = sched
            .find_by_pid(kernel_core::sched::Pid(pid))
            .expect("child task exists");
        sched.task(idx).expect("child TCB").user_stack_top
    };
    let hhdm = MOCK_HHDM.load(Ordering::Acquire);
    let pt_map = LAST_PT_PAGES.lock().clone();
    let read_u64 = |va: u64| -> u64 {
        let base = va & !0xFFF;
        let off = (va & 0xFFF) as usize;
        let pa = *pt_map.get(&base).expect("stack page mapped");
        let ptr = (hhdm + pa + off as u64) as *const u64;
        unsafe { core::ptr::read_unaligned(ptr) }
    };
    let argc = read_u64(sp);
    let mut cur = sp + 8 + (argc + 1) * 8;
    while read_u64(cur) != 0 {
        cur += 8;
    }
    cur += 8;
    let mut aux = BTreeMap::new();
    loop {
        let k = read_u64(cur);
        let v = read_u64(cur + 8);
        cur += 16;
        if k == 0 {
            break;
        }
        aux.insert(k, v);
    }
    aux
}

#[test]
fn test_tier2_system_binary_and_os_broker_privileges() {
    let _g = TEST_LOCK.lock().unwrap();
    let pki = EphemeralTestPki::create("t2");
    let mut h = Harness::new();
    set_exec_pki_verifier(pki.verifier.clone(), pki.clock);
    set_elf_verify_policy(ElfVerifyPolicy::Enforcing);

    let mut boot_info = zeroed_boot_info();
    boot_info._pad0[0] = BootVerifyStatus::Verified as u8;
    boot_info._pad0[1] = 1;
    boot_info._pad0[2] = ElfVerifyPolicy::Enforcing as u8;
    let handoff = BootVerifyHandoff {
        magic: BOOT_VERIFY_HANDOFF_MAGIC,
        version: 1,
        status: BootVerifyStatus::Verified as u8,
        policy: ElfVerifyPolicy::Enforcing as u8,
        tier: TrustTier::Tier0Kernel as u8,
        signature_present: 1,
        payload_len: 1024,
        _reserved: [0; 40],
    };
    let _ = init_boot_verify_from_boot_info(
        &boot_info,
        Some((&handoff as *const BootVerifyHandoff) as u64),
    );

    let base_elf = build_minimal_elf64(62, 0x401000, &[0x90; 64]);
    let signed_t2 = pki.sign_elf(&base_elf, 2, "leaf2.key", &pki.t2_cert_der, true);
    h.write_fs_file("/services/sessiond", &signed_t2);

    let pid = spawn_ex("/services/sessiond");
    assert!(pid > 0, "Tier-2 signed service must spawn, got {pid}");
    let pid_u32 = pid as u32;

    let auxv = read_child_auxv(pid_u32);
    assert_eq!(
        auxv.get(&AT_DINO_TRUST_TIER).copied(),
        Some(TrustTier::Tier2System as u64)
    );
    assert_eq!(
        auxv.get(&AT_DINO_VERIFY_POLICY).copied(),
        Some(ElfVerifyPolicy::Enforcing as u64)
    );
    assert_eq!(
        auxv.get(&AT_DINO_BOOT_STATUS).copied(),
        Some(BootVerifyStatus::Verified as u64)
    );

    switch_caller(pid_u32);
    let sb = test_sandbox_for(pid_u32);
    assert_eq!(sb.trust_tier, TrustTier::Tier2System);
    assert_eq!(sb.publisher_cn_str(), "DinoForge System Builder");
    let t2_parsed = X509Certificate::from_pem_or_der(&pki.t2_cert_der).unwrap();
    assert_eq!(
        sb.publisher_spki_sha256,
        compute_publisher_spki_sha256(&t2_parsed)
    );

    let mut pending = [PendingConsentAbi::empty(); 4];
    let rc_poll = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::PermPollPending as u64,
        pending.as_mut_ptr() as u64,
        4,
        0,
        0,
        0,
        0,
    );
    assert!(
        rc_poll >= 0,
        "Tier-2 must be allowed PermPollPending, got {rc_poll}"
    );

    let cfg_blob: runtime_abi::sysconfig::SysConfigBlob = unsafe { core::mem::zeroed() };
    let rc_cfg = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::SysConfigApply as u64,
        (&cfg_blob as *const runtime_abi::sysconfig::SysConfigBlob) as u64,
        core::mem::size_of::<runtime_abi::sysconfig::SysConfigBlob>() as u64,
        0,
        0,
        0,
        0,
    );
    assert_ne!(
        rc_cfg,
        Errno::Perm as isize,
        "Tier-2 must pass TrustTier check on SysConfigApply"
    );

    // FBE vault broker syscalls pass TrustTier gate (returns NoEnt when security engine unseeded).
    let rc_lock = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::SecLockVault as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(
        rc_lock,
        Errno::NoEnt as isize,
        "Tier-2 should reach security engine (NoEnt when unseeded), not Tier Perm"
    );
}

#[test]
fn test_tier3_verified_app_sandbox_zero_broker_privilege_and_same_publisher_ipc() {
    let _g = TEST_LOCK.lock().unwrap();
    let pki = EphemeralTestPki::create("t3");
    let mut h = Harness::new();
    set_exec_pki_verifier(pki.verifier.clone(), pki.clock);
    set_elf_verify_policy(ElfVerifyPolicy::Enforcing);

    let base_elf = build_minimal_elf64(62, 0x401000, &[0xc3; 64]);
    let alpha_elf = pki.sign_elf(&base_elf, 3, "leaf3_alpha.key", &pki.t3_alpha_der, false);
    let beta_elf = pki.sign_elf(&base_elf, 3, "leaf3_beta.key", &pki.t3_beta_der, true);

    // Tier-3 cert CANNOT masquerade as /services/*!
    h.write_fs_file("/services/sessiond", &alpha_elf);
    assert_eq!(spawn_ex("/services/sessiond"), Errno::Perm as isize);

    h.write_fs_file("/apps/alpha_one/app", &alpha_elf);
    h.write_fs_file("/apps/alpha_two/app", &alpha_elf);
    h.write_fs_file("/apps/beta_one/app", &beta_elf);

    let p_a1 = spawn_ex("/apps/alpha_one/app") as u32;
    let p_a2 = spawn_ex("/apps/alpha_two/app") as u32;
    let p_b1 = spawn_ex("/apps/beta_one/app") as u32;
    assert!(p_a1 > 1 && p_a2 > 1 && p_b1 > 1);

    let aux_a1 = read_child_auxv(p_a1);
    assert_eq!(
        aux_a1.get(&AT_DINO_TRUST_TIER).copied(),
        Some(TrustTier::Tier3VerifiedApp as u64)
    );

    // Tier-3 must be rejected with Errno::Perm on ALL OS broker syscalls.
    switch_caller(p_a1);
    let mut pending = [PendingConsentAbi::empty(); 2];
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::PermPollPending as u64,
            pending.as_mut_ptr() as u64,
            2,
            0,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::PermDecide as u64, 1, 1, 1, 0, 0, 0),
        Errno::Perm as isize
    );
    let cfg: runtime_abi::sysconfig::SysConfigBlob = unsafe { core::mem::zeroed() };
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::SysConfigApply as u64,
            (&cfg as *const runtime_abi::sysconfig::SysConfigBlob) as u64,
            core::mem::size_of::<runtime_abi::sysconfig::SysConfigBlob>() as u64,
            0,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );
    let pass = b"secret";
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::SecUnlockUser as u64,
            1000,
            pass.as_ptr() as u64,
            pass.len() as u64,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::SecLockVault as u64,
            1000,
            0,
            0,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );
    let snap = b"snap0";
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::FsSnapshot as u64,
            snap.as_ptr() as u64,
            snap.len() as u64,
            0,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );

    // Same-publisher AF_UNIX IPC succeeds; cross-publisher IPC rejected with Errno::Perm.
    let sock_path = b"/run/alpha.sock";
    let srv_fd = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::NetSocket as u64,
        AF_UNIX as u64,
        SOCK_STREAM as u64,
        0,
        0,
        0,
        0,
    );
    assert!(srv_fd > 0);
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::SocketBind as u64,
            srv_fd as u64,
            sock_path.as_ptr() as u64,
            sock_path.len() as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::SocketListen as u64,
            srv_fd as u64,
            4,
            0,
            0,
            0,
            0
        ),
        0
    );

    // Cross-publisher (Beta -> Alpha) MUST fail with Errno::Perm.
    switch_caller(p_b1);
    let beta_fd = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::NetSocket as u64,
        AF_UNIX as u64,
        SOCK_STREAM as u64,
        0,
        0,
        0,
        0,
    );
    assert!(beta_fd > 0);
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::NetConnect as u64,
            beta_fd as u64,
            sock_path.as_ptr() as u64,
            sock_path.len() as u64,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );

    // Same-publisher (Alpha2 -> Alpha1) MUST succeed.
    switch_caller(p_a2);
    let a2_fd = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::NetSocket as u64,
        AF_UNIX as u64,
        SOCK_STREAM as u64,
        0,
        0,
        0,
        0,
    );
    assert!(a2_fd > 0);
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::NetConnect as u64,
            a2_fd as u64,
            sock_path.as_ptr() as u64,
            sock_path.len() as u64,
            0,
            0,
            0
        ),
        0
    );
}

#[test]
fn test_developer_mode_unsigned_sandbox_and_enforcing_rejection() {
    let _g = TEST_LOCK.lock().unwrap();
    let pki = EphemeralTestPki::create("dev");
    let mut h = Harness::new();
    set_exec_pki_verifier(pki.verifier.clone(), pki.clock);

    let unsigned_elf = build_minimal_elf64(62, 0x401000, &[0x90; 64]);
    h.write_fs_file("/bin/ls", &unsigned_elf);
    h.write_fs_file("/sbin/sshd", &unsigned_elf);
    h.write_fs_file("/libexec/git-remote", &unsigned_elf);
    h.write_fs_file("/services/userd", &unsigned_elf);
    h.write_fs_file("/services/sessiond", &unsigned_elf);
    h.write_fs_file("/tmp/local_clang_out", &unsigned_elf);
    h.write_fs_file("/apps/foo/app", &unsigned_elf);
    h.write_fs_file("/lib/libc.so", b"libc");
    h.write_fs_file("/etc/gitconfig", b"[user]\n\tname = dev\n");
    h.write_fs_file("/hello.txt", b"hello\n");
    h.write_fs_file("/data/services/sessiond/state.db", b"secret-session");

    // 1. Enforcing mode rejects ALL unsigned binaries (OS paths, services, apps, tmp)!
    set_elf_verify_policy(ElfVerifyPolicy::Enforcing);
    assert_eq!(spawn_ex("/bin/ls"), Errno::Perm as isize);
    assert_eq!(spawn_ex("/services/userd"), Errno::Perm as isize);
    assert_eq!(spawn_ex("/tmp/local_clang_out"), Errno::Perm as isize);
    assert_eq!(spawn_ex("/apps/foo/app"), Errno::Perm as isize);

    // 2. Developer Mode (`UnlockedDev`):
    //    (a) Built-in OS rootfs tools & services (`/bin/*`, `/sbin/*`, `/libexec/*`, `/services/*`)
    //        retain their CLI/service SandboxContext so dev QEMU boots and runs POSIX tools/daemons.
    set_elf_verify_policy(ElfVerifyPolicy::UnlockedDev);
    assert_eq!(elf_verify_policy(), ElfVerifyPolicy::UnlockedDev);

    let ls_pid = spawn_ex("/bin/ls");
    assert!(ls_pid > 1, "UnlockedDev must spawn unsigned /bin/ls, got {ls_pid}");
    let ls_pid_u32 = ls_pid as u32;
    let ls_aux = read_child_auxv(ls_pid_u32);
    assert_eq!(
        ls_aux.get(&AT_DINO_TRUST_TIER).copied(),
        Some(TrustTier::UnlockedDevSandbox as u64)
    );
    assert_eq!(
        ls_aux.get(&AT_DINO_BOOT_STATUS).copied(),
        Some(BootVerifyStatus::UnlockedDev as u64)
    );
    let ls_sb = test_sandbox_for(ls_pid_u32);
    assert!(ls_sb.unrestricted && ls_sb.allow_net);
    switch_caller(ls_pid_u32);
    for allowed_path in [b"/etc/gitconfig".as_slice(), b"/hello.txt".as_slice()] {
        let fd = syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::FsOpen as u64,
            allowed_path.as_ptr() as u64,
            allowed_path.len() as u64,
            FS_OPEN_READ,
            0,
            0,
            0,
        );
        assert!(fd > 0, "unsigned dev /bin/ls must read {:?}", core::str::from_utf8(allowed_path));
        assert_eq!(syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::FsClose as u64, fd as u64, 0, 0, 0, 0, 0), 0);
    }

    let sshd_pid = spawn_ex("/sbin/sshd");
    assert!(sshd_pid > 1 && test_sandbox_for(sshd_pid as u32).unrestricted);
    let libexec_pid = spawn_ex("/libexec/git-remote");
    assert!(libexec_pid > 1 && test_sandbox_for(libexec_pid as u32).unrestricted);

    let userd_pid = spawn_ex("/services/userd");
    assert!(userd_pid > 1, "UnlockedDev must spawn unsigned /services/userd, got {userd_pid}");
    let userd_sb = test_sandbox_for(userd_pid as u32);
    assert_eq!(userd_sb.service_id, 1);
    assert!(!userd_sb.unrestricted);

    let sessiond_pid = spawn_ex("/services/sessiond");
    assert!(sessiond_pid > 1, "UnlockedDev must spawn unsigned /services/sessiond, got {sessiond_pid}");
    let sessiond_sb = test_sandbox_for(sessiond_pid as u32);
    assert_eq!(sessiond_sb.service_id, 2);
    assert!(sessiond_sb.check_perm_decide_allowed());

    //    (b) Non-OS / local dev binaries (`/tmp/*`, `/apps/*`) STILL get strict UnlockedDevSandbox
    //        with ZERO Tier 0/1/2 privileges and PendingConsentQueue confinement!
    for dev_path in ["/tmp/local_clang_out", "/apps/foo/app"] {
        let dev_pid = spawn_ex(dev_path);
        assert!(dev_pid > 1, "Developer Mode must spawn unsigned user ELF {dev_path}");
        let dev_pid_u32 = dev_pid as u32;

        let auxv = read_child_auxv(dev_pid_u32);
        assert_eq!(
            auxv.get(&AT_DINO_TRUST_TIER).copied(),
            Some(TrustTier::UnlockedDevSandbox as u64)
        );
        assert_eq!(
            auxv.get(&AT_DINO_VERIFY_POLICY).copied(),
            Some(ElfVerifyPolicy::UnlockedDev as u64)
        );

        switch_caller(dev_pid_u32);
        let sb = test_sandbox_for(dev_pid_u32);
        assert!(!sb.unrestricted);
        assert!(!sb.allow_net);
        assert_eq!(sb.service_id, 0);
        assert_eq!(sb.trust_tier, TrustTier::UnlockedDevSandbox);
        assert_eq!(
            sb.consent_policy,
            kernel_core::sandbox::ConsentPolicy::InteractivePromptRequired
        );

        // Zero Tier 0/1/2 privileges on OS broker syscalls.
        let mut pending = [PendingConsentAbi::empty(); 1];
        assert_eq!(
            syscall_dispatch::<TestArch, TestPlatform>(
                SyscallNr::PermPollPending as u64,
                pending.as_mut_ptr() as u64,
                1,
                0,
                0,
                0,
                0
            ),
            Errno::Perm as isize
        );
        assert_eq!(
            syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::PermDecide as u64, 1, 1, 1, 0, 0, 0),
            Errno::Perm as isize
        );
        let cfg: runtime_abi::sysconfig::SysConfigBlob = unsafe { core::mem::zeroed() };
        assert_eq!(
            syscall_dispatch::<TestArch, TestPlatform>(
                SyscallNr::SysConfigApply as u64,
                (&cfg as *const runtime_abi::sysconfig::SysConfigBlob) as u64,
                core::mem::size_of::<runtime_abi::sysconfig::SysConfigBlob>() as u64,
                0,
                0,
                0,
                0
            ),
            Errno::Perm as isize
        );
        assert_eq!(
            syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::SecLockVault as u64, 0, 0, 0, 0, 0, 0),
            Errno::Perm as isize
        );
        let app_name = b"alpha";
        assert_eq!(
            syscall_dispatch::<TestArch, TestPlatform>(
                SyscallNr::PermRevokeApp as u64,
                app_name.as_ptr() as u64,
                app_name.len() as u64,
                0,
                0,
                0,
                0
            ),
            Errno::Perm as isize
        );

        // Blocked from reading /etc/gitconfig or service data (unless prompted/denied -> Errno::Perm).
        for forbidden in [b"/etc/gitconfig".as_slice(), b"/data/services/sessiond/state.db".as_slice()] {
            assert_eq!(
                syscall_dispatch::<TestArch, TestPlatform>(
                    SyscallNr::FsOpen as u64,
                    forbidden.as_ptr() as u64,
                    forbidden.len() as u64,
                    FS_OPEN_READ,
                    0,
                    0,
                    0
                ),
                Errno::Perm as isize
            );
        }

        // Can read /lib/libc.so, CANNOT write to /lib/evil.so.
        let ro_path = b"/lib/libc.so";
        let fd_ro = syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::FsOpen as u64,
            ro_path.as_ptr() as u64,
            ro_path.len() as u64,
            FS_OPEN_READ,
            0,
            0,
            0,
        );
        assert!(fd_ro > 0, "UnlockedDevSandbox may read /lib/*");
        let bad_path = b"/lib/evil.so";
        let fd_rw = syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::FsOpen as u64,
            bad_path.as_ptr() as u64,
            bad_path.len() as u64,
            FS_OPEN_WRITE | FS_OPEN_CREATE,
            0,
            0,
            0,
        );
        assert_eq!(fd_rw, Errno::Perm as isize);
    }

    // Even in UnlockedDev, a tampered signature on /bin/ls is still hard-rejected with Errno::Perm.
    let mut bad_ls = pki.sign_elf(&unsigned_elf, 2, "leaf2.key", &pki.t2_cert_der, true);
    bad_ls[0x1005] ^= 0x01;
    h.write_fs_file("/bin/ls", &bad_ls);
    assert_eq!(spawn_ex("/bin/ls"), Errno::Perm as isize);
}

#[test]
fn test_hard_rejections_tier4_crl_tamper_in_both_policies_and_pinned_ca_aarch64() {
    let _g = TEST_LOCK.lock().unwrap();
    let pki = EphemeralTestPki::create("reject");
    let mut h = Harness::new();
    set_exec_pki_verifier(pki.verifier.clone(), pki.clock);

    // Even in UnlockedDev mode, invalid/revoked/Tier-4/tampered signatures MUST fail hard!
    set_elf_verify_policy(ElfVerifyPolicy::UnlockedDev);

    let base_elf = build_minimal_elf64(62, 0x401000, &[0x41; 64]);

    // 1. Tier-4 TLS cert used for code signing -> Perm
    let t4_elf = pki.sign_elf(&base_elf, 3, "leaf4.key", &pki.t4_tls_der, true);
    h.write_fs_file("/apps/bad_t4/app", &t4_elf);
    assert_eq!(spawn_ex("/apps/bad_t4/app"), Errno::Perm as isize);

    // 2. CRL-revoked Tier-3 cert -> Perm
    let rev_elf = pki.sign_elf(&base_elf, 3, "leaf3_revoked.key", &pki.t3_revoked_der, true);
    h.write_fs_file("/apps/bad_rev/app", &rev_elf);
    assert_eq!(spawn_ex("/apps/bad_rev/app"), Errno::Perm as isize);

    // 3. 1-bit flip in PT_LOAD payload -> Perm
    let mut tampered_code = pki.sign_elf(&base_elf, 3, "leaf3_alpha.key", &pki.t3_alpha_der, true);
    tampered_code[0x1005] ^= 0x01;
    h.write_fs_file("/apps/bad_code/app", &tampered_code);
    assert_eq!(spawn_ex("/apps/bad_code/app"), Errno::Perm as isize);

    // 4. 1-bit flip inside .dinoforge.sig ECDSA signature DER bytes -> Perm
    let mut tampered_sig = pki.sign_elf(&base_elf, 3, "leaf3_alpha.key", &pki.t3_alpha_der, false);
    let (sig_off, sig_sz, _) =
        runtime_abi::elf_sig::find_elf64_dinoforge_sig_section(&tampered_sig)
            .unwrap()
            .unwrap();
    tampered_sig[sig_off + sig_sz - 24] ^= 0x01;
    let st_err = verify_elf64_signature_bytes(
        &pki.verifier,
        &tampered_sig,
        None,
        pki.clock,
        ElfVerifyPolicy::UnlockedDev,
    );
    assert_eq!(st_err, Err(Errno::Perm));

    // 5. Truncated/malformed .dinoforge.sig footer (`DFSIGEND`) -> Perm
    let mut malformed = pki.sign_elf(&base_elf, 3, "leaf3_alpha.key", &pki.t3_alpha_der, true);
    let (m_off, m_sz, _) =
        runtime_abi::elf_sig::find_elf64_dinoforge_sig_section(&malformed)
            .unwrap()
            .unwrap();
    malformed[m_off + m_sz - 1] ^= 0xFF;
    let mal_err = verify_elf64_signature_bytes(
        &pki.verifier,
        &malformed,
        None,
        pki.clock,
        ElfVerifyPolicy::UnlockedDev,
    );
    assert_eq!(mal_err, Err(Errno::Perm));

    // 6. NIST FIPS 180-4 SHA-384 vector for "abc".
    let mut hasher = Sha384Hasher::new();
    hasher.update(b"abc");
    assert_eq!(
        hasher.finalize(),
        [
            0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6,
            0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a,
            0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba,
            0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
        ]
    );

    // 7. Pinned repo Root + Tier 0..3 intermediate CAs load cleanly.
    let pinned = pinned_exec_pki_verifier(ValidityClock::MonotonicFloor(EXEC_MONOTONIC_FLOOR_UNIX))
        .expect("pinned Tier 0..3 CAs must verify under pinned Root CA");
    assert_eq!(pinned.tier_cas.len(), 4);

    // 8. AArch64 ELF64 (EM_AARCH64 = 183) verifies cleanly in streaming mode too.
    let a64_elf = build_minimal_elf64(183, 0x401000, &[0x1f, 0x20, 0x03, 0xd5]);
    let a64_signed = pki.sign_elf(&a64_elf, 2, "leaf2.key", &pki.t2_cert_der, true);
    let verdict = verify_elf64_signature_streaming(
        &pki.verifier,
        a64_signed.len() as u64,
        &a64_signed[..64],
        |off, buf| {
            let off_u = off as usize;
            let end = (off_u + buf.len()).min(a64_signed.len());
            let n = end.saturating_sub(off_u);
            buf[..n].copy_from_slice(&a64_signed[off_u..off_u + n]);
            Ok(n)
        },
        None,
        pki.clock,
        ElfVerifyPolicy::Enforcing,
    )
    .expect("AArch64 Tier-2 ELF64 must verify cleanly");
    assert_eq!(verdict.trust_tier, TrustTier::Tier2System);
}

#[test]
fn test_boot_verify_handoff_honest_sec_attest_and_sec_status() {
    let _g = TEST_LOCK.lock().unwrap();
    let _h = Harness::new();
    test_seed_mock_security_engine();

    let mut verified_boot_info = zeroed_boot_info();
    verified_boot_info._pad0[0] = BootVerifyStatus::Verified as u8;
    verified_boot_info._pad0[1] = 1;
    verified_boot_info._pad0[2] = ElfVerifyPolicy::Enforcing as u8;

    let verified_handoff = BootVerifyHandoff {
        magic: BOOT_VERIFY_HANDOFF_MAGIC,
        version: 1,
        status: BootVerifyStatus::Verified as u8,
        policy: ElfVerifyPolicy::Enforcing as u8,
        tier: TrustTier::Tier0Kernel as u8,
        signature_present: 1,
        payload_len: 1024,
        _reserved: [0; 40],
    };
    let bv1 = init_boot_verify_from_boot_info(
        &verified_boot_info,
        Some((&verified_handoff as *const BootVerifyHandoff) as u64),
    );
    assert!(bv1.boot_verified);
    assert_eq!(bv1.boot_status, BootVerifyStatus::Verified);
    assert_eq!(elf_verify_policy(), ElfVerifyPolicy::Enforcing);

    let mut st_info = SecStatusInfo {
        chip_name: [0; 24],
        unlocked_mask: 0,
        flags: 0,
        pcr_root: [0; 32],
    };
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::SecStatus as u64,
            (&mut st_info as *mut SecStatusInfo) as u64,
            0,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_ne!(st_info.flags & SEC_STATUS_FLAG_VERIFIED_BOOT, 0);
    assert_ne!(st_info.flags & SEC_STATUS_FLAG_BOOT_ENFORCING, 0);
    assert_eq!(st_info.flags & SEC_STATUS_FLAG_DEV_MODE_ACTIVE, 0);

    let nonce = [0x42u8; 16];
    let mut attest = SecAttestReport {
        pcr_root: [0; 32],
        signature: [0; 32],
        flags: 0,
        _pad: 0,
    };
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::SecAttest as u64,
            nonce.as_ptr() as u64,
            (&mut attest as *mut SecAttestReport) as u64,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_ne!(attest.flags & SEC_ATTEST_FLAG_VERIFIED_BOOT, 0);
    assert_ne!(attest.flags & SEC_ATTEST_FLAG_BOOT_SIG_PRESENT, 0);
    assert_ne!(attest.flags & SEC_ATTEST_FLAG_BOOT_ENFORCING, 0);
    assert_eq!(attest.flags & SEC_ATTEST_FLAG_DEV_MODE_ACTIVE, 0);

    // UnlockedDev handoff MUST honestly clear VERIFIED_BOOT and set DEV_MODE_ACTIVE!
    let mut dev_boot_info = zeroed_boot_info();
    dev_boot_info._pad0[0] = BootVerifyStatus::UnlockedDev as u8;
    dev_boot_info._pad0[1] = 0;
    dev_boot_info._pad0[2] = ElfVerifyPolicy::UnlockedDev as u8;

    let dev_handoff = BootVerifyHandoff::empty_dev();
    let bv2 = init_boot_verify_from_boot_info(
        &dev_boot_info,
        Some((&dev_handoff as *const BootVerifyHandoff) as u64),
    );
    assert!(!bv2.boot_verified);
    assert_eq!(bv2.boot_status, BootVerifyStatus::UnlockedDev);
    assert_eq!(elf_verify_policy(), ElfVerifyPolicy::UnlockedDev);

    let mut st2 = st_info;
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::SecStatus as u64,
            (&mut st2 as *mut SecStatusInfo) as u64,
            0,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(st2.flags & SEC_STATUS_FLAG_VERIFIED_BOOT, 0);
    assert_ne!(st2.flags & SEC_STATUS_FLAG_DEV_MODE_ACTIVE, 0);

    let mut attest2 = attest;
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::SecAttest as u64,
            nonce.as_ptr() as u64,
            (&mut attest2 as *mut SecAttestReport) as u64,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(attest2.flags & SEC_ATTEST_FLAG_VERIFIED_BOOT, 0);
    assert_ne!(attest2.flags & SEC_ATTEST_FLAG_DEV_MODE_ACTIVE, 0);

    // Unmapped / corrupted handoff claiming Verified without valid BootInfo/magic -> refused (never spoofed)!
    let mut forged = verified_handoff;
    forged.magic ^= 0xFFFF;
    let bv3: BootVerifyState = init_boot_verify_from_boot_info(
        &zeroed_boot_info(),
        Some((&forged as *const BootVerifyHandoff) as u64),
    );
    assert!(!bv3.boot_verified);
    assert_eq!(boot_verify_state().boot_status, BootVerifyStatus::UnlockedDev);
}
