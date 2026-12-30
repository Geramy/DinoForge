use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use boot_stage_core::{
    ARM64_IMAGE_MAGIC, ARM64_IMAGE_MAGIC_OFFSET, BOOT_VERIFY_HANDOFF_MAGIC, BootVerifyError,
    BootVerifyHandoff, BootVerifyPolicy, BootVerifyStatus, PINNED_ROOT_CA_PEM, PINNED_TIER0_CA_PEM,
    encode_envelope, parse_boot_policy, pinned_tier0_verifier, verify_arm64_image_with_verifier,
    verify_kernel_image, verify_kernel_with_verifier,
};
use kernel_crypto_pki::{
    DINOFORGE_ROOT_CA_CN, OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_4,
    PkiTier, PkiVerifier, ValidityClock, X509Certificate,
};

struct TempFixtureDir(PathBuf);

impl TempFixtureDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dinoforge_stage_core_vboot_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_openssl(args: &[&str], cwd: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI required for P-384 test fixtures");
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

fn sign_sha384(dir: &Path, key_file: &str, payload: &[u8]) -> Vec<u8> {
    let payload_path = dir.join("payload.bin");
    let sig_path = dir.join("payload.sig");
    fs::write(&payload_path, payload).unwrap();
    run_openssl(
        &[
            "dgst",
            "-sha384",
            "-sign",
            key_file,
            "-out",
            sig_path.to_str().unwrap(),
            payload_path.to_str().unwrap(),
        ],
        dir,
    );
    fs::read(&sig_path).unwrap()
}

fn setup_ephemeral_pki(dir: &Path) -> (PkiVerifier, ValidityClock) {
    let clock = ValidityClock::UnixTime(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60,
    );

    issue_p384_cert(
        dir,
        "root",
        DINOFORGE_ROOT_CA_CN,
        "basicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n",
        None,
        None,
        "0x01",
    );

    for (name, cn, oid, serial) in [
        ("tier0", "DinoForgeOS Tier-0 Kernel CA", OID_DINOFORGE_TIER_0, "0x10"),
        ("tier1", "DinoForgeOS Tier-1 Driver CA", OID_DINOFORGE_TIER_1, "0x11"),
        ("tier4", "DinoForgeOS Tier-4 TLS CA", OID_DINOFORGE_TIER_4, "0x14"),
    ] {
        let eku = if oid == OID_DINOFORGE_TIER_4 {
            "serverAuth,clientAuth"
        } else {
            "codeSigning"
        };
        let ca_ext = format!(
            "basicConstraints = critical,CA:TRUE,pathlen:0\nkeyUsage = critical,digitalSignature,keyCertSign,cRLSign\nextendedKeyUsage = {eku}\ncertificatePolicies = {oid}\nsubjectKeyIdentifier = hash\n"
        );
        issue_p384_cert(dir, name, cn, &ca_ext, Some("root.crt"), Some("root.key"), serial);
    }

    let leaf_ext = format!(
        "basicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\nextendedKeyUsage = codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_0}\nsubjectKeyIdentifier = hash\n"
    );
    issue_p384_cert(
        dir,
        "leaf_t0",
        "DinoForge Kernel Signer",
        &leaf_ext,
        Some("tier0.crt"),
        Some("tier0.key"),
        "0x20",
    );

    let root_cert =
        X509Certificate::from_pem_or_der(&fs::read(dir.join("root.crt")).unwrap()).unwrap();
    let mut verifier = PkiVerifier::with_custom_root(root_cert, clock).unwrap();
    let tier0_cert =
        X509Certificate::from_pem_or_der(&fs::read(dir.join("tier0.crt")).unwrap()).unwrap();
    verifier
        .add_tier_ca(PkiTier::Tier0Kernel, tier0_cert, clock)
        .unwrap();
    (verifier, clock)
}

#[test]
fn pinned_certs_and_enforcing_vs_unlocked_status() {
    assert!(!PINNED_ROOT_CA_PEM.contains("PRIVATE KEY"));
    assert!(!PINNED_TIER0_CA_PEM.contains("PRIVATE KEY"));
    let clock = ValidityClock::UnixTime(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let verifier = pinned_tier0_verifier(clock).unwrap();
    assert!(verifier.tier_cas.contains_key(&PkiTier::Tier0Kernel));

    let unsigned = b"\x7fELF_UNSIGNED_DEV";
    assert_eq!(
        verify_kernel_image(unsigned, None, BootVerifyPolicy::Enforcing, clock).unwrap_err(),
        BootVerifyError::MissingSignature
    );
    let (payload, outcome) =
        verify_kernel_image(unsigned, None, BootVerifyPolicy::UnlockedDev, clock).unwrap();
    assert_eq!(payload, unsigned);
    assert_eq!(outcome.status, BootVerifyStatus::UnlockedDev);
    assert!(!outcome.signature_present);
}

#[test]
fn tier0_attached_detached_tamper_and_wrong_tier_checks() {
    let dir = TempFixtureDir::new("stage_core_vboot");
    let (verifier, clock) = setup_ephemeral_pki(dir.path());

    let payload = b"\x7fELF_STAGE_CORE_KERNEL_PAYLOAD";
    let sig_der = sign_sha384(dir.path(), "leaf_t0.key", payload);
    let leaf_pem = fs::read(dir.path().join("leaf_t0.crt")).unwrap();
    let tier0_pem = fs::read(dir.path().join("tier0.crt")).unwrap();
    let env = encode_envelope(payload.len() as u64, &leaf_pem, &tier0_pem, &sig_der, false).unwrap();

    // Attached trailer
    let mut attached = payload.to_vec();
    attached.extend_from_slice(&env);
    let (verified, outcome) = verify_kernel_with_verifier(
        &verifier,
        &attached,
        None,
        BootVerifyPolicy::Enforcing,
        clock,
    )
    .unwrap();
    assert_eq!(verified, payload);
    assert_eq!(outcome.status, BootVerifyStatus::Verified);
    assert_eq!(outcome.signer_cn.as_deref(), Some("DinoForge Kernel Signer"));

    let handoff = BootVerifyHandoff::from_outcome(&outcome);
    assert_eq!(handoff.magic, BOOT_VERIFY_HANDOFF_MAGIC);
    assert_eq!(handoff.status, BootVerifyStatus::Verified as u8);

    // Detached signature
    let (verified_det, _) = verify_kernel_with_verifier(
        &verifier,
        payload,
        Some(&env),
        BootVerifyPolicy::Enforcing,
        clock,
    )
    .unwrap();
    assert_eq!(verified_det, payload);

    // 1-bit tamper rejected even in UnlockedDev
    let mut tampered = attached.clone();
    tampered[5] ^= 1;
    assert!(
        verify_kernel_with_verifier(&verifier, &tampered, None, BootVerifyPolicy::UnlockedDev, clock)
            .is_err()
    );

    // Wrong tier (Tier-1 / Tier-4) rejected
    for (k, c) in [("tier1.key", "tier1.crt"), ("tier4.key", "tier4.crt")] {
        let bad_sig = sign_sha384(dir.path(), k, payload);
        let bad_crt = fs::read(dir.path().join(c)).unwrap();
        let bad_env = encode_envelope(payload.len() as u64, &bad_crt, &[], &bad_sig, true).unwrap();
        let err = verify_kernel_with_verifier(
            &verifier,
            payload,
            Some(&bad_env),
            BootVerifyPolicy::Enforcing,
            clock,
        )
        .unwrap_err();
        assert!(matches!(err, BootVerifyError::TierViolation(_)));
    }
}

#[test]
fn arm64_image_magic_and_policy_parsing() {
    let dir = TempFixtureDir::new("arm64_magic");
    let (verifier, clock) = setup_ephemeral_pki(dir.path());

    let mut image = vec![0u8; 128];
    image[ARM64_IMAGE_MAGIC_OFFSET..ARM64_IMAGE_MAGIC_OFFSET + 4]
        .copy_from_slice(&ARM64_IMAGE_MAGIC);
    let sig_der = sign_sha384(dir.path(), "tier0.key", &image);
    let tier0_pem = fs::read(dir.path().join("tier0.crt")).unwrap();
    let env = encode_envelope(image.len() as u64, &tier0_pem, &[], &sig_der, true).unwrap();

    let (verified, _) = verify_arm64_image_with_verifier(
        &verifier,
        &image,
        Some(&env),
        BootVerifyPolicy::Enforcing,
        clock,
    )
    .unwrap();
    assert_eq!(verified, image.as_slice());

    assert_eq!(
        parse_boot_policy(Some(b"enforcing\n"), None),
        BootVerifyPolicy::Enforcing
    );
    assert_eq!(
        parse_boot_policy(None, Some(b"verified_boot = \"enforcing\"")),
        BootVerifyPolicy::Enforcing
    );
    assert_eq!(parse_boot_policy(None, None), BootVerifyPolicy::UnlockedDev);
}
