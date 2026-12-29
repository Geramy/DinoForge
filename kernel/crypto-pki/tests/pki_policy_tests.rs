use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use kernel_crypto_pki::{
    ArtifactClass, DINOFORGE_ROOT_CA_CN, OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1,
    OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3, OID_DINOFORGE_TIER_4, PINNED_ROOT_CA_SHA256,
    PkiError, PkiTier, PkiVerifier, TlsUsage, ValidityClock, X509Certificate, X509Crl,
    verify_pinned_root_ca,
};

fn repo_certs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../config/certs")
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("kernel_crypto_pki_{tag}_{nanos}"));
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

#[test]
fn verifies_real_pinned_root_and_all_five_repo_tier_cas() {
    let certs_dir = repo_certs_dir();
    let root_bytes = fs::read(certs_dir.join("dinoforge-root-ca.crt")).unwrap();
    let root_cert = X509Certificate::from_pem_or_der(&root_bytes).unwrap();
    assert_eq!(root_cert.subject_cn.as_deref(), Some(DINOFORGE_ROOT_CA_CN));

    // Validity window of repo certs starts Dec 28 20:42:43 2026 GMT; use real clock or monotonic floor.
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .max(root_cert.not_before + 60);
    let clock = ValidityClock::UnixTime(now_unix);

    verify_pinned_root_ca(&root_cert, clock).unwrap();
    assert_eq!(PINNED_ROOT_CA_SHA256[0..4], [0xa3, 0x1d, 0xf6, 0x84]);

    let mut verifier = PkiVerifier::with_pinned_root(clock).unwrap();

    for (tier, filename) in [
        (PkiTier::Tier0Kernel, "dinoforge-tier0-kernel-ca.crt"),
        (PkiTier::Tier1Driver, "dinoforge-tier1-driver-ca.crt"),
        (PkiTier::Tier2System, "dinoforge-tier2-system-ca.crt"),
        (PkiTier::Tier3App, "dinoforge-tier3-pkg-ca.crt"),
        (PkiTier::Tier4Tls, "dinoforge-tier4-tls-ca.crt"),
    ] {
        let ca_bytes = fs::read(certs_dir.join(filename)).unwrap();
        let ca = X509Certificate::from_pem_or_der(&ca_bytes).unwrap();
        verifier.add_tier_ca(tier, ca, clock).unwrap();
    }
    assert_eq!(verifier.tier_cas.len(), 5);

    // MonotonicFloor check also succeeds for early-boot before RTC/NTP.
    verify_pinned_root_ca(&root_cert, ValidityClock::MonotonicFloor(1_700_000_000)).unwrap();

    // Cross-tier mismatch on repo intermediate CAs must fail.
    let tier3_ca =
        X509Certificate::from_pem_or_der(&fs::read(certs_dir.join("dinoforge-tier3-pkg-ca.crt")).unwrap())
            .unwrap();
    assert!(matches!(
        verifier.add_tier_ca(PkiTier::Tier0Kernel, tier3_ca, clock),
        Err(PkiError::PolicyViolation(_))
    ));

    // 1-bit tamper on Root CA fails pin check, and 1-bit tamper on Tier-0 CA fails P-384 sig check.
    let mut tampered_root = root_cert;
    tampered_root.raw_der[10] ^= 0x01;
    assert!(matches!(
        verify_pinned_root_ca(&tampered_root, clock),
        Err(PkiError::RootPinMismatch)
    ));

    let mut tampered_t0 = X509Certificate::from_pem_or_der(
        &fs::read(certs_dir.join("dinoforge-tier0-kernel-ca.crt")).unwrap(),
    )
    .unwrap();
    let last = tampered_t0.signature_bytes.len() - 1;
    tampered_t0.signature_bytes[last] ^= 0x01;
    assert!(matches!(
        verifier.add_tier_ca(PkiTier::Tier0Kernel, tampered_t0, clock),
        Err(PkiError::InvalidSignature(_))
    ));
}

#[test]
fn enforces_five_tier_isolation_eku_crl_and_rejects_tampering() {
    let dir = temp_dir("ephemeral_pki");

    issue_p384_cert(
        &dir,
        "root-ca",
        "DinoForgeOS Root CA",
        "basicConstraints = critical, CA:TRUE, pathlen:1\nkeyUsage = critical, keyCertSign, cRLSign\n",
        None,
        None,
        "0x01",
    );

    for (n, oid) in [
        (0, OID_DINOFORGE_TIER_0),
        (1, OID_DINOFORGE_TIER_1),
        (2, OID_DINOFORGE_TIER_2),
        (3, OID_DINOFORGE_TIER_3),
    ] {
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
        issue_p384_cert(
            &dir,
            &format!("leaf{n}"),
            &format!("Leaf {n}"),
            &format!(
                "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {oid}\n"
            ),
            Some(&format!("tier{n}.crt")),
            Some(&format!("tier{n}.key")),
            &format!("0x2{n}"),
        );
    }

    // Tier-4 TLS CA & leaf (NO codeSigning!)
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

    // Revoked Tier-3 leaf + OpenSSL CRL
    issue_p384_cert(
        &dir,
        "leaf3_rev",
        "Revoked Publisher",
        &format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_3}\n"
        ),
        Some("tier3.crt"),
        Some("tier3.key"),
        "0x3377",
    );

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
            "leaf3_rev.crt",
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

    let load_cert = |n: &str| {
        X509Certificate::from_pem_or_der(&fs::read(dir.join(format!("{n}.crt"))).unwrap()).unwrap()
    };
    let root = load_cert("root-ca");
    let now_unix = root.not_before + 60;
    let clock = ValidityClock::UnixTime(now_unix);

    let mut verifier = PkiVerifier::with_custom_root(root, clock).unwrap();
    verifier
        .add_tier_ca(PkiTier::Tier0Kernel, load_cert("tier0"), clock)
        .unwrap();
    verifier
        .add_tier_ca(PkiTier::Tier1Driver, load_cert("tier1"), clock)
        .unwrap();
    verifier
        .add_tier_ca(PkiTier::Tier2System, load_cert("tier2"), clock)
        .unwrap();
    verifier
        .add_tier_ca(PkiTier::Tier3App, load_cert("tier3"), clock)
        .unwrap();
    verifier
        .add_tier_ca(PkiTier::Tier4Tls, load_cert("tier4"), clock)
        .unwrap();
    verifier
        .add_verified_crl(X509Crl::from_pem_or_der(&fs::read(dir.join("tier3.crl")).unwrap()).unwrap())
        .unwrap();

    let leaf0 = load_cert("leaf0");
    let leaf1 = load_cert("leaf1");
    let leaf2 = load_cert("leaf2");
    let leaf3 = load_cert("leaf3");
    let leaf4 = load_cert("leaf4");
    let leaf3_rev = load_cert("leaf3_rev");

    // Valid verifications across all 5 tiers.
    assert_eq!(
        verifier
            .verify_code_signing_chain(&leaf0, &[], ArtifactClass::Tier0Kernel, clock)
            .unwrap()
            .tier,
        PkiTier::Tier0Kernel
    );
    assert_eq!(
        verifier
            .verify_code_signing_chain(&leaf1, &[], ArtifactClass::Tier1Driver, clock)
            .unwrap()
            .tier,
        PkiTier::Tier1Driver
    );
    assert_eq!(
        verifier
            .verify_code_signing_chain(&leaf2, &[], ArtifactClass::Tier2System, clock)
            .unwrap()
            .tier,
        PkiTier::Tier2System
    );
    assert_eq!(
        verifier
            .verify_code_signing_chain(&leaf3, &[], ArtifactClass::Tier3App, clock)
            .unwrap()
            .tier,
        PkiTier::Tier3App
    );
    assert_eq!(
        verifier
            .verify_tls_chain(&leaf4, &[], TlsUsage::ServerAuth, clock)
            .unwrap()
            .tier,
        PkiTier::Tier4Tls
    );

    // Real OpenSSL P-384 artifact signature verification + 1-bit tamper rejection.
    let artifact = b"dinoforge-kernel-image-bytes";
    fs::write(dir.join("kernel.bin"), artifact).unwrap();
    run_openssl(
        &[
            "dgst",
            "-sha384",
            "-sign",
            "leaf0.key",
            "-out",
            "kernel.sig",
            "kernel.bin",
        ],
        &dir,
    );
    let mut sig = fs::read(dir.join("kernel.sig")).unwrap();
    verifier
        .verify_artifact_signature(&leaf0, &[], ArtifactClass::Tier0Kernel, artifact, &sig, clock)
        .unwrap();
    sig[8] ^= 0x01;
    assert!(matches!(
        verifier.verify_artifact_signature(
            &leaf0,
            &[],
            ArtifactClass::Tier0Kernel,
            artifact,
            &sig,
            clock
        ),
        Err(PkiError::InvalidSignature(_))
    ));

    // HARD REJECT: Tier-3 attempting to sign Tier0Kernel, Tier1Driver, or Tier2System!
    for forbidden in [
        ArtifactClass::Tier0Kernel,
        ArtifactClass::Tier1Driver,
        ArtifactClass::Tier2System,
    ] {
        assert!(matches!(
            verifier.verify_code_signing_chain(&leaf3, &[], forbidden, clock),
            Err(PkiError::PolicyViolation(_))
        ));
    }

    // HARD REJECT: Tier-4 TLS attempting to sign ANY code/package/artifact!
    for any_code in [
        ArtifactClass::Tier0Kernel,
        ArtifactClass::Tier1Driver,
        ArtifactClass::Tier2System,
        ArtifactClass::Tier3App,
    ] {
        assert!(matches!(
            verifier.verify_code_signing_chain(&leaf4, &[], any_code, clock),
            Err(PkiError::PolicyViolation(_))
        ));
    }

    // HARD REJECT: Revoked serial in CRL!
    assert!(verifier.is_serial_revoked(&leaf3_rev.serial_number));
    assert!(matches!(
        verifier.verify_code_signing_chain(&leaf3_rev, &[], ArtifactClass::Tier3App, clock),
        Err(PkiError::CertificateRevoked { .. })
    ));

    // HARD REJECT: Expired / not-yet-valid window!
    assert!(matches!(
        verifier.verify_code_signing_chain(
            &leaf3,
            &[],
            ArtifactClass::Tier3App,
            ValidityClock::UnixTime(10)
        ),
        Err(PkiError::ExpiredOrNotYetValid { .. })
    ));
    assert!(matches!(
        verifier.verify_code_signing_chain(
            &leaf3,
            &[],
            ArtifactClass::Tier3App,
            ValidityClock::UnixTime(now_unix + 400 * 86400)
        ),
        Err(PkiError::ExpiredOrNotYetValid { .. })
    ));

    // HARD REJECT: 1-bit tamper on leaf TBS bytes!
    let mut tampered_leaf = leaf3;
    tampered_leaf.tbs_raw[12] ^= 0x01;
    assert!(matches!(
        verifier.verify_code_signing_chain(&tampered_leaf, &[], ArtifactClass::Tier3App, clock),
        Err(PkiError::InvalidSignature(_))
    ));

    // HARD REJECT: Untiered intermediate CA (missing certificatePolicies tier OID) must NOT bypass tier isolation!
    issue_p384_cert(
        &dir,
        "untiered_ca",
        "Untiered Rogue CA",
        "basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\nextendedKeyUsage = codeSigning\n",
        Some("root-ca.crt"),
        Some("root-ca.key"),
        "0x20",
    );
    issue_p384_cert(
        &dir,
        "untiered_leaf",
        "Untiered Tier0 Leaf",
        &format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_0}\n"
        ),
        Some("untiered_ca.crt"),
        Some("untiered_ca.key"),
        "0x2001",
    );
    let untiered_ca =
        X509Certificate::from_pem_or_der(&fs::read(dir.join("untiered_ca.crt")).unwrap()).unwrap();
    let untiered_leaf =
        X509Certificate::from_pem_or_der(&fs::read(dir.join("untiered_leaf.crt")).unwrap())
            .unwrap();
    assert!(matches!(
        verifier.verify_code_signing_chain(
            &untiered_leaf,
            &[untiered_ca],
            ArtifactClass::Tier0Kernel,
            clock
        ),
        Err(PkiError::PolicyViolation(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}
