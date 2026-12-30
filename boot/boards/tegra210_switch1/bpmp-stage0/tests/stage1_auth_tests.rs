use std::fs;
use std::process::Command;
use tegra210_switch1_bpmp_stage0::auth;

fn openssl(args: &[&str]) {
    let result = Command::new("openssl")
        .args(args)
        .output()
        .expect("openssl is required");
    assert!(
        result.status.success(),
        "openssl {:?}: {}",
        args,
        String::from_utf8_lossy(&result.stderr)
    );
}

#[cfg(not(feature = "stage1-test-key"))]
#[test]
fn stage0_public_key_matches_pinned_tier0_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let certificate = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../config/certs/dinoforge-tier0-kernel-ca.crt");
    let pem = tmp.path().join("tier0-pubkey.pem");
    let der = tmp.path().join("tier0-pubkey.der");
    let output = Command::new("openssl")
        .args([
            "x509",
            "-in",
            certificate.to_str().unwrap(),
            "-pubkey",
            "-noout",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    fs::write(&pem, output.stdout).unwrap();
    openssl(&[
        "pkey",
        "-pubin",
        "-in",
        pem.to_str().unwrap(),
        "-outform",
        "DER",
        "-out",
        der.to_str().unwrap(),
    ]);
    let public_key = fs::read(der).unwrap();
    assert_eq!(&public_key[public_key.len() - 97..], auth::TIER0_PUBLIC_KEY);
}

#[test]
fn stage1_signature_accepts_exact_bytes_and_rejects_tampering_or_absence() {
    let tmp = tempfile::tempdir().unwrap();
    let key = tmp.path().join("test-only-p384.pem");
    let pubkey = tmp.path().join("test-only-p384.der");
    let image = tmp.path().join("STAGE1.BIN");
    let sig = tmp.path().join("STAGE1.BIN.sig");
    let key_path = key.to_str().unwrap();
    let pub_path = pubkey.to_str().unwrap();
    let image_path = image.to_str().unwrap();
    let sig_path = sig.to_str().unwrap();

    openssl(&[
        "ecparam",
        "-name",
        "secp384r1",
        "-genkey",
        "-noout",
        "-out",
        key_path,
    ]);
    openssl(&[
        "pkey", "-in", key_path, "-pubout", "-outform", "DER", "-out", pub_path,
    ]);

    let mut payload = vec![0xA5; 8192];
    payload[0..4].copy_from_slice(&0x1400_0010u32.to_le_bytes());
    payload[0x38..0x3C].copy_from_slice(b"ARMd");
    fs::write(&image, &payload).unwrap();
    openssl(&[
        "dgst", "-sha384", "-sign", key_path, "-out", sig_path, image_path,
    ]);

    let spki = fs::read(pubkey).unwrap();
    let public_key: &[u8; 97] = spki[spki.len() - 97..].try_into().unwrap();
    assert_eq!(public_key[0], 0x04);
    let signature = fs::read(sig).unwrap();

    assert!(auth::verify_stage1_with_key(public_key, &payload, &signature).is_ok());
    payload[4096] ^= 1;
    assert!(auth::verify_stage1_with_key(public_key, &payload, &signature).is_err());
    payload[4096] ^= 1;
    assert!(auth::verify_stage1_with_key(public_key, &payload, &[]).is_err());
    assert!(auth::verify_stage1_with_key(public_key, &payload, &[0x30, 0x00]).is_err());
}
