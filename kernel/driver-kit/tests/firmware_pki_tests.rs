use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use kernel_crypto_pki::{
    OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3,
    OID_DINOFORGE_TIER_4, PkiError, PkiTier, PkiVerifier, ValidityClock, X509Certificate, X509Crl,
};
use kernel_driver_kit::firmware_pki::{
    FIRMWARE_ENVELOPE_MAGIC, FirmwarePkiError, FirmwareSignatureEnvelope, FirmwareVerifier,
    SignedArtifactKind, Tier1ArtifactVerifier, TrustState, VerificationMode,
};

fn repo_certs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/certs")
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("driver_kit_fw_pki_{tag}_{nanos}"));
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

fn sign_sha384(dir: &Path, key_file: &str, payload: &[u8], tag: &str) -> Vec<u8> {
    let payload_path = dir.join(format!("{tag}.bin"));
    let sig_path = dir.join(format!("{tag}.sig"));
    fs::write(&payload_path, payload).unwrap();
    run_openssl(
        &[
            "dgst",
            "-sha384",
            "-sign",
            key_file,
            "-out",
            &format!("{tag}.sig"),
            &format!("{tag}.bin"),
        ],
        dir,
    );
    fs::read(sig_path).unwrap()
}

#[test]
fn verifies_repo_public_tier1_driver_ca_against_pinned_root_and_rejects_wrong_tiers() {
    let certs_dir = repo_certs_dir();
    let root_bytes = fs::read(certs_dir.join("dinoforge-root-ca.crt")).unwrap();
    let root_cert = X509Certificate::from_pem_or_der(&root_bytes).unwrap();
    let tier1_bytes = fs::read(certs_dir.join("dinoforge-tier1-driver-ca.crt")).unwrap();
    let tier1_ca = X509Certificate::from_pem_or_der(&tier1_bytes).unwrap();
    let clock = ValidityClock::UnixTime(root_cert.not_before.max(tier1_ca.not_before) + 600);

    let mut verifier = PkiVerifier::with_pinned_root(clock).unwrap();

    verifier
        .add_tier_ca(PkiTier::Tier1Driver, tier1_ca, clock)
        .unwrap();

    // Public Tier-2 / Tier-3 / Tier-4 CAs MUST be rejected if registered as Tier-1 Driver CA.
    for wrong in [
        "dinoforge-tier2-system-ca.crt",
        "dinoforge-tier3-pkg-ca.crt",
        "dinoforge-tier4-tls-ca.crt",
    ] {
        let wrong_ca = X509Certificate::from_pem_or_der(&fs::read(certs_dir.join(wrong)).unwrap()).unwrap();
        assert!(matches!(
            verifier.add_tier_ca(PkiTier::Tier1Driver, wrong_ca, clock),
            Err(PkiError::PolicyViolation(_))
        ));
    }

    // Unsigned firmware is hard-rejected under Enforcing, and allowed only as UnlockedDev under dev opt-in.
    let fw_gate_enforcing = FirmwareVerifier::new(&verifier, VerificationMode::Enforcing, clock);
    assert_eq!(
        fw_gate_enforcing.verify_optional_envelope(SignedArtifactKind::FirmwareBlob, b"RAW-FW"),
        Err(FirmwarePkiError::UnsignedArtifact)
    );
    let fw_gate_dev = FirmwareVerifier::new(&verifier, VerificationMode::UnlockedDev, clock);
    let dev_rep = fw_gate_dev
        .verify_optional_envelope(SignedArtifactKind::FirmwareBlob, b"RAW-FW")
        .unwrap();
    assert_eq!(dev_rep.trust, TrustState::UnlockedDev);
    assert_eq!(dev_rep.tier, None);
}

#[test]
fn enforces_tier1_driver_firmware_signatures_tamper_cross_tier_crl_and_dev_mode() {
    let dir = temp_dir("tier1_fw");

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
        "tls.dinoforge.org",
        &format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = critical, serverAuth, clientAuth\ncertificatePolicies = {OID_DINOFORGE_TIER_4}\n"
        ),
        Some("tier4.crt"),
        Some("tier4.key"),
        "0x24",
    );

    // Revoked Tier-1 leaf + signed CRL issued by Tier-1 CA.
    issue_p384_cert(
        &dir,
        "leaf1_rev",
        "Revoked GPU Firmware Signer",
        &format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_1}\n"
        ),
        Some("tier1.crt"),
        Some("tier1.key"),
        "0x1199",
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
            "leaf1_rev.crt",
            "-cert",
            "tier1.crt",
            "-keyfile",
            "tier1.key",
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
            "tier1.crt",
            "-keyfile",
            "tier1.key",
            "-out",
            "tier1.crl",
        ],
        &dir,
    );

    let root = X509Certificate::from_pem_or_der(&fs::read(dir.join("root-ca.crt")).unwrap()).unwrap();
    let clock = ValidityClock::UnixTime(root.not_before + 60);
    let mut pki = PkiVerifier::with_custom_root(root, clock).unwrap();
    for (tier, name) in [
        (PkiTier::Tier0Kernel, "tier0.crt"),
        (PkiTier::Tier1Driver, "tier1.crt"),
        (PkiTier::Tier2System, "tier2.crt"),
        (PkiTier::Tier3App, "tier3.crt"),
        (PkiTier::Tier4Tls, "tier4.crt"),
    ] {
        let ca = X509Certificate::from_pem_or_der(&fs::read(dir.join(name)).unwrap()).unwrap();
        pki.add_tier_ca(tier, ca, clock).unwrap();
    }
    let crl = X509Crl::from_pem_or_der(&fs::read(dir.join("tier1.crl")).unwrap()).unwrap();
    pki.add_verified_crl(crl).unwrap();

    let tier1_bytes = fs::read(dir.join("tier1.crt")).unwrap();
    let leaf1_bytes = fs::read(dir.join("leaf1.crt")).unwrap();

    let fw_payload = b"AMDGPU-GFX1201-MES-FIRMWARE-IMAGE-V1.2.3";
    let fw_sig = sign_sha384(&dir, "leaf1.key", fw_payload, "fw");
    let fw_env = FirmwareSignatureEnvelope::encode(
        SignedArtifactKind::FirmwareBlob,
        fw_payload,
        &fw_sig,
        &leaf1_bytes,
        &tier1_bytes,
    )
    .unwrap();

    let manifest_payload = b"[manifest]\nchip = \"strix-halo\"\nfw = \"mes_v11.bin\"\n";
    let manifest_sig = sign_sha384(&dir, "leaf1.key", manifest_payload, "manifest");
    let manifest_env = FirmwareSignatureEnvelope::encode(
        SignedArtifactKind::FirmwareManifest,
        manifest_payload,
        &manifest_sig,
        &leaf1_bytes,
        &tier1_bytes,
    )
    .unwrap();

    let gate = FirmwareVerifier::new(&pki, VerificationMode::Enforcing, clock);

    // 1. Valid Tier-1 firmware blob and manifest envelopes verify -> TrustState::Verified.
    let rep_fw = gate.verify_signed_envelope(&fw_env).unwrap();
    assert_eq!(rep_fw.trust, TrustState::Verified);
    assert_eq!(rep_fw.kind, SignedArtifactKind::FirmwareBlob);
    assert_eq!(rep_fw.tier, Some(PkiTier::Tier1Driver));
    assert_eq!(rep_fw.leaf_subject_cn.as_deref(), Some("Leaf 1"));

    let rep_man = gate.verify_signed_envelope(&manifest_env).unwrap();
    assert_eq!(rep_man.trust, TrustState::Verified);
    assert_eq!(rep_man.kind, SignedArtifactKind::FirmwareManifest);

    // Detached DriverModule verification also works cleanly.
    let drv_report = gate
        .verify_detached(
            SignedArtifactKind::DriverModule,
            fw_payload,
            Some(&fw_sig),
            Some(&leaf1_bytes),
            Some(&tier1_bytes),
        )
        .unwrap();
    assert_eq!(drv_report.trust, TrustState::Verified);

    // 2. 1-bit tampered firmware payload inside envelope is HARD REJECTED in Enforcing mode.
    let mut tampered_env = fw_env.clone();
    // Payload starts immediately after 28-byte header; flip 1 bit inside payload.
    tampered_env[32] ^= 0x01;
    assert!(matches!(
        gate.verify_signed_envelope(&tampered_env),
        Err(FirmwarePkiError::Pki(PkiError::InvalidSignature(_)))
    ));

    // 3. Tier-0, Tier-2, Tier-3 (`pkg-ca`), and Tier-4 TLS (`tls-ca`) certs MUST be HARD REJECTED!
    for (n, key_name, cert_name, int_name) in [
        (0, "leaf0.key", "leaf0.crt", "tier0.crt"),
        (2, "leaf2.key", "leaf2.crt", "tier2.crt"),
        (3, "leaf3.key", "leaf3.crt", "tier3.crt"),
        (4, "leaf4.key", "leaf4.crt", "tier4.crt"),
    ] {
        let wrong_sig = sign_sha384(&dir, key_name, fw_payload, &format!("wrong_{n}"));
        let wrong_leaf = fs::read(dir.join(cert_name)).unwrap();
        let wrong_int = fs::read(dir.join(int_name)).unwrap();
        let wrong_env = FirmwareSignatureEnvelope::encode(
            SignedArtifactKind::DriverModule,
            fw_payload,
            &wrong_sig,
            &wrong_leaf,
            &wrong_int,
        )
        .unwrap();
        assert!(
            matches!(
                gate.verify_signed_envelope(&wrong_env),
                Err(FirmwarePkiError::Pki(PkiError::PolicyViolation(_)))
            ),
            "tier-{n} cert must be rejected for Tier-1 driver/firmware verification"
        );
    }

    // 4. Revoked Tier-1 leaf cert is rejected via CRL in BOTH Enforcing and UnlockedDev modes.
    let rev_sig = sign_sha384(&dir, "leaf1_rev.key", fw_payload, "rev");
    let rev_leaf = fs::read(dir.join("leaf1_rev.crt")).unwrap();
    let rev_env = FirmwareSignatureEnvelope::encode(
        SignedArtifactKind::FirmwareBlob,
        fw_payload,
        &rev_sig,
        &rev_leaf,
        &tier1_bytes,
    )
    .unwrap();
    assert!(matches!(
        gate.verify_signed_envelope(&rev_env),
        Err(FirmwarePkiError::RevokedCertificate(_))
    ));
    let dev_gate = FirmwareVerifier::new(&pki, VerificationMode::UnlockedDev, clock);
    assert!(matches!(
        dev_gate.verify_signed_envelope(&rev_env),
        Err(FirmwarePkiError::RevokedCertificate(_))
    ));

    // 5. UnlockedDev mode truthfully reports TrustState::UnlockedDev for tampered/untrusted (never Verified!),
    // while still returning TrustState::Verified ONLY for genuinely Tier-1 verified blobs.
    assert_eq!(
        dev_gate.verify_signed_envelope(&tampered_env).unwrap().trust,
        TrustState::UnlockedDev
    );
    assert_eq!(
        dev_gate.verify_signed_envelope(&fw_env).unwrap().trust,
        TrustState::Verified
    );

    // Confirm envelope magic & parse round-trip.
    let parsed = FirmwareSignatureEnvelope::parse(&fw_env).unwrap();
    assert_eq!(&fw_env[0..8], &FIRMWARE_ENVELOPE_MAGIC);
    assert_eq!(parsed.payload, fw_payload);

    let _ = fs::remove_dir_all(&dir);
}
