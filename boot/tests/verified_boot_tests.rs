use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use dinoforge_boot::kernel_sig::{
    ARM64_IMAGE_MAGIC, ARM64_IMAGE_MAGIC_OFFSET, BOOT_VERIFY_HANDOFF_MAGIC, BootVerifyError,
    BootVerifyHandoff, BootVerifyPolicy, BootVerifyStatus, PINNED_ROOT_CA_PEM, PINNED_TIER0_CA_PEM,
    encode_envelope, parse_boot_policy, pinned_tier0_verifier, verify_arm64_image_with_verifier,
    verify_kernel_image, verify_kernel_with_verifier,
};
use kernel_crypto_pki::{
    DINOFORGE_ROOT_CA_CN, OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_3,
    OID_DINOFORGE_TIER_4, PkiTier, PkiVerifier, ValidityClock, X509Certificate,
};

struct TempFixtureDir(PathBuf);

impl TempFixtureDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dinoforge_boot_vboot_{tag}_{}_{}",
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
    let root_ext = "\
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
";
    issue_p384_cert(dir, "root", DINOFORGE_ROOT_CA_CN, root_ext, None, None, "0x01");

    for (name, cn, oid, serial) in [
        ("tier0", "DinoForgeOS Tier-0 Kernel CA", OID_DINOFORGE_TIER_0, "0x10"),
        ("tier1", "DinoForgeOS Tier-1 Driver CA", OID_DINOFORGE_TIER_1, "0x11"),
        ("tier3", "DinoForgeOS Tier-3 App CA", OID_DINOFORGE_TIER_3, "0x13"),
        ("tier4", "DinoForgeOS Tier-4 TLS CA", OID_DINOFORGE_TIER_4, "0x14"),
    ] {
        let eku = if oid == OID_DINOFORGE_TIER_4 {
            "serverAuth,clientAuth"
        } else {
            "codeSigning"
        };
        let ca_ext = format!(
            "\
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,digitalSignature,keyCertSign,cRLSign
extendedKeyUsage = {eku}
certificatePolicies = {oid}
subjectKeyIdentifier = hash
"
        );
        issue_p384_cert(dir, name, cn, &ca_ext, Some("root.crt"), Some("root.key"), serial);
    }

    for (name, ca, cn, oid, serial) in [
        ("leaf_t0", "tier0", "DinoForge Kernel Signer", OID_DINOFORGE_TIER_0, "0x20"),
        ("leaf_t1", "tier1", "DinoForge Driver Signer", OID_DINOFORGE_TIER_1, "0x21"),
        ("leaf_t3", "tier3", "Publisher App Signer", OID_DINOFORGE_TIER_3, "0x23"),
    ] {
        let leaf_ext = format!(
            "\
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = codeSigning
certificatePolicies = {oid}
subjectKeyIdentifier = hash
"
        );
        issue_p384_cert(
            dir,
            name,
            cn,
            &leaf_ext,
            Some(&format!("{ca}.crt")),
            Some(&format!("{ca}.key")),
            serial,
        );
    }

    let tls_ext = format!(
        "\
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
certificatePolicies = {OID_DINOFORGE_TIER_4}
subjectKeyIdentifier = hash
"
    );
    issue_p384_cert(
        dir,
        "leaf_t4",
        "dinoforge.local",
        &tls_ext,
        Some("tier4.crt"),
        Some("tier4.key"),
        "0x24",
    );

    let clock = ValidityClock::UnixTime(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_add(5),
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
fn pinned_certs_load_cleanly_with_no_private_keys() {
    assert!(!PINNED_ROOT_CA_PEM.contains("PRIVATE KEY"));
    assert!(!PINNED_TIER0_CA_PEM.contains("PRIVATE KEY"));

    let clock = ValidityClock::UnixTime(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let verifier = pinned_tier0_verifier(clock).expect("pinned Root + Tier-0 CA should verify");
    assert!(verifier.tier_cas.contains_key(&PkiTier::Tier0Kernel));

    let unsigned = b"\x7fELFmock-kernel-unsigned";
    let err = verify_kernel_image(unsigned, None, BootVerifyPolicy::Enforcing, clock)
        .expect_err("unsigned kernel must fail Enforcing against pinned verifier");
    assert_eq!(err, BootVerifyError::MissingSignature);

    let (payload, outcome) =
        verify_kernel_image(unsigned, None, BootVerifyPolicy::UnlockedDev, clock)
            .expect("unsigned kernel allowed in UnlockedDev");
    assert_eq!(payload, unsigned);
    assert_eq!(outcome.status, BootVerifyStatus::UnlockedDev);
    assert!(!outcome.signature_present);
}

#[test]
fn tier0_ca_direct_signed_kernel_verifies_in_enforcing_and_strips_trailer() {
    let dir = TempFixtureDir::new("t0_ca_direct");
    let (verifier, clock) = setup_ephemeral_pki(dir.path());

    let payload = b"\x7fELF_DINOFORGE_KERNEL_PAYLOAD_V1";
    let sig_der = sign_sha384(dir.path(), "tier0.key", payload);
    let tier0_pem = fs::read(dir.path().join("tier0.crt")).unwrap();
    let root_pem = fs::read(dir.path().join("root.crt")).unwrap();
    let envelope = encode_envelope(payload.len() as u64, &tier0_pem, &root_pem, &sig_der, true)
        .expect("encode DFSIG01 trailer");

    let mut signed_image = payload.to_vec();
    signed_image.extend_from_slice(&envelope);

    let (verified_payload, outcome) = verify_kernel_with_verifier(
        &verifier,
        &signed_image,
        None,
        BootVerifyPolicy::Enforcing,
        clock,
    )
    .expect("Tier-0 CA signed kernel must verify");

    assert_eq!(verified_payload, payload);
    assert_eq!(outcome.status, BootVerifyStatus::Verified);
    assert_eq!(outcome.tier, Some(PkiTier::Tier0Kernel));
    assert!(outcome.signature_present);

    let handoff = BootVerifyHandoff::from_outcome(&outcome);
    assert_eq!(handoff.magic, BOOT_VERIFY_HANDOFF_MAGIC);
    assert_eq!(handoff.status, BootVerifyStatus::Verified as u8);
    assert_eq!(handoff.signature_present, 1);
    assert_eq!(handoff.payload_len, payload.len() as u64);
}

#[test]
fn tier0_leaf_detached_signature_verifies() {
    let dir = TempFixtureDir::new("t0_leaf_detached");
    let (verifier, clock) = setup_ephemeral_pki(dir.path());

    let payload = b"\x7fELF_KERNEL_LEAF_SIGNED_BINARY";
    let sig_der = sign_sha384(dir.path(), "leaf_t0.key", payload);
    let leaf_pem = fs::read(dir.path().join("leaf_t0.crt")).unwrap();
    let tier0_pem = fs::read(dir.path().join("tier0.crt")).unwrap();
    let detached =
        encode_envelope(payload.len() as u64, &leaf_pem, &tier0_pem, &sig_der, false).unwrap();

    let (verified_payload, outcome) = verify_kernel_with_verifier(
        &verifier,
        payload,
        Some(&detached),
        BootVerifyPolicy::Enforcing,
        clock,
    )
    .expect("Tier-0 leaf detached sig must verify");

    assert_eq!(verified_payload, payload);
    assert_eq!(outcome.status, BootVerifyStatus::Verified);
    assert_eq!(outcome.signer_cn.as_deref(), Some("DinoForge Kernel Signer"));
}

#[test]
fn tampered_one_bit_kernel_and_signature_are_rejected() {
    let dir = TempFixtureDir::new("tamper_1bit");
    let (verifier, clock) = setup_ephemeral_pki(dir.path());

    let payload = b"\x7fELF_REAL_KERNEL_BYTES_DO_NOT_ALTER";
    let sig_der = sign_sha384(dir.path(), "tier0.key", payload);
    let tier0_pem = fs::read(dir.path().join("tier0.crt")).unwrap();
    let envelope = encode_envelope(payload.len() as u64, &tier0_pem, &[], &sig_der, true).unwrap();

    let mut signed_image = payload.to_vec();
    signed_image.extend_from_slice(&envelope);

    // Flip 1 bit in the signed kernel payload.
    let mut tampered_payload = signed_image.clone();
    tampered_payload[10] ^= 0x01;

    for policy in [BootVerifyPolicy::Enforcing, BootVerifyPolicy::UnlockedDev] {
        assert!(
            verify_kernel_with_verifier(&verifier, &tampered_payload, None, policy, clock).is_err(),
            "1-bit tampered kernel must be rejected under {policy:?}"
        );
    }

    // Flip 1 bit inside the DER signature bytes.
    let mut tampered_sig = payload.to_vec();
    let mut bad_sig = sig_der.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    let bad_env = encode_envelope(payload.len() as u64, &tier0_pem, &[], &bad_sig, true).unwrap();
    tampered_sig.extend_from_slice(&bad_env);
    assert!(
        verify_kernel_with_verifier(
            &verifier,
            &tampered_sig,
            None,
            BootVerifyPolicy::Enforcing,
            clock
        )
        .is_err()
    );
}

#[test]
fn wrong_tier_certificates_are_strictly_rejected_for_tier0_boot() {
    let dir = TempFixtureDir::new("wrong_tier");
    let (verifier, clock) = setup_ephemeral_pki(dir.path());
    let payload = b"\x7fELF_KERNEL_WRONG_TIER_TEST";

    for (key_name, crt_name, chain_name, is_ca) in [
        ("leaf_t1.key", "leaf_t1.crt", "tier1.crt", false),
        ("leaf_t3.key", "leaf_t3.crt", "tier3.crt", false),
        ("leaf_t4.key", "leaf_t4.crt", "tier4.crt", false),
        ("tier1.key", "tier1.crt", "root.crt", true),
        ("tier3.key", "tier3.crt", "root.crt", true),
        ("tier4.key", "tier4.crt", "root.crt", true),
    ] {
        let sig_der = sign_sha384(dir.path(), key_name, payload);
        let cert_pem = fs::read(dir.path().join(crt_name)).unwrap();
        let chain_pem = fs::read(dir.path().join(chain_name)).unwrap();
        let env = encode_envelope(payload.len() as u64, &cert_pem, &chain_pem, &sig_der, is_ca)
            .unwrap();
        let mut img = payload.to_vec();
        img.extend_from_slice(&env);

        let err = verify_kernel_with_verifier(
            &verifier,
            &img,
            None,
            BootVerifyPolicy::Enforcing,
            clock,
        )
        .expect_err("wrong-tier cert must NEVER boot as Tier-0 kernel");
        assert!(
            matches!(err, BootVerifyError::TierViolation(_)),
            "expected TierViolation for {crt_name}, got {err:?}"
        );
    }
}

#[test]
fn arm64_and_switch_image_header_and_policy_parsing() {
    let dir = TempFixtureDir::new("arm64_image");
    let (verifier, clock) = setup_ephemeral_pki(dir.path());

    let mut image = vec![0u8; 256];
    image[ARM64_IMAGE_MAGIC_OFFSET..ARM64_IMAGE_MAGIC_OFFSET + 4]
        .copy_from_slice(&ARM64_IMAGE_MAGIC);

    let sig_der = sign_sha384(dir.path(), "tier0.key", &image);
    let tier0_pem = fs::read(dir.path().join("tier0.crt")).unwrap();
    let env = encode_envelope(image.len() as u64, &tier0_pem, &[], &sig_der, true).unwrap();

    let mut signed = image.clone();
    signed.extend_from_slice(&env);

    let (verified, outcome) = verify_arm64_image_with_verifier(
        &verifier,
        &signed,
        None,
        BootVerifyPolicy::Enforcing,
        clock,
    )
    .expect("ARM64/Switch Image signed by Tier-0 must verify");
    assert_eq!(verified, image.as_slice());
    assert_eq!(outcome.status, BootVerifyStatus::Verified);

    let not_arm64 = b"\x7fELF_NOT_ARM64_IMAGE";
    let elf_sig = sign_sha384(dir.path(), "tier0.key", not_arm64);
    let elf_env =
        encode_envelope(not_arm64.len() as u64, &tier0_pem, &[], &elf_sig, true).unwrap();
    let mut bad_arm64 = not_arm64.to_vec();
    bad_arm64.extend_from_slice(&elf_env);
    assert_eq!(
        verify_arm64_image_with_verifier(
            &verifier,
            &bad_arm64,
            None,
            BootVerifyPolicy::Enforcing,
            clock
        )
        .unwrap_err(),
        BootVerifyError::InvalidArm64ImageHeader
    );

    assert_eq!(
        parse_boot_policy(Some(b"enforcing\n"), None),
        BootVerifyPolicy::Enforcing
    );
    assert_eq!(
        parse_boot_policy(None, Some(b"[security]\nverified_boot = \"enforcing\"\n")),
        BootVerifyPolicy::Enforcing
    );
    assert_eq!(
        parse_boot_policy(Some(b"unlocked_dev\n"), Some(b"verified_boot = \"enforcing\"")),
        BootVerifyPolicy::UnlockedDev
    );
    assert_eq!(parse_boot_policy(None, None), BootVerifyPolicy::UnlockedDev);
}
