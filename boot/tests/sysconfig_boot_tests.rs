use dinoforge_boot::sysconfig_boot::{
    BOOT_MAX_DIRTY_BOOTS, SYSCONFIG_PKI_ATTACHED_MAGIC, ed25519_verify_strict,
    encode_dirty_boot_state, parse_blob_bytes, parse_dirty_boot_count, parse_root_verifying_key,
    select_boot_sysconfig,
};
use runtime_abi::sysconfig::SysConfigBlob;

fn hex_nib(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_to_bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2);
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nib(s.as_bytes()[i * 2]).unwrap();
        let lo = hex_nib(s.as_bytes()[i * 2 + 1]).unwrap();
        out[i] = (hi << 4) | lo;
    }
    out
}

#[test]
fn boot_ed25519_verifier_matches_rfc8032_and_rejects_forgery() {
    let pk: [u8; 32] =
        hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig: [u8; 64] = hex_to_bytes(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert!(ed25519_verify_strict(&pk, b"", &sig));
    assert!(!ed25519_verify_strict(&pk, b"tampered", &sig));
}

#[test]
fn boot_selects_primary_and_falls_back_to_lkg_on_corruption_or_dirty_watchdog() {
    let ram = 2 * 1024 * 1024 * 1024;
    let mut primary = SysConfigBlob::baseline_2g();
    primary.header.generation = 2;
    primary.net.max_sockets = 192;
    primary.seal_payload_sha256();

    let mut lkg = SysConfigBlob::baseline_2g();
    lkg.header.generation = 1;
    lkg.net.max_sockets = 128;
    lkg.seal_payload_sha256();

    let pri_bytes = primary.as_bytes();
    let lkg_bytes = lkg.as_bytes();

    // 1. Healthy primary with clean watchdog
    let sel = select_boot_sysconfig(Some(pri_bytes), Some(lkg_bytes), None, ram, 0, true)
        .expect("primary should verify");
    assert!(!sel.fallback_used);
    assert_eq!(sel.blob.header.generation, 2);
    assert_eq!(sel.blob.net.max_sockets, 192);

    // 2. Corrupt primary -> automatic fallback to LKG
    let mut bad_pri = *pri_bytes;
    bad_pri[200] ^= 0xff;
    let sel = select_boot_sysconfig(Some(&bad_pri), Some(lkg_bytes), None, ram, 0, true)
        .expect("should fall back to LKG");
    assert!(sel.fallback_used);
    assert_eq!(sel.blob.header.generation, 1);

    // 3. Dirty-boot watchdog tripped -> forces LKG even if primary is intact
    let sel = select_boot_sysconfig(
        Some(pri_bytes),
        Some(lkg_bytes),
        None,
        ram,
        BOOT_MAX_DIRTY_BOOTS,
        true,
    )
    .expect("watchdog should force LKG");
    assert!(sel.fallback_used);
    assert_eq!(sel.blob.header.generation, 1);

    // 4. Both invalid -> Err
    assert!(select_boot_sysconfig(Some(&bad_pri), Some(&bad_pri), None, ram, 0, true).is_err());

    // 5. Dirty-boot state encoding & key hex parsing
    let st = encode_dirty_boot_state(2);
    assert_eq!(parse_dirty_boot_count(&st), 2);
    let pk_hex = b"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n";
    assert!(parse_root_verifying_key(pk_hex).is_some());
}

#[test]
fn boot_parses_and_selects_dfspki1_attached_sysconfig_containers() {
    let ram = 2 * 1024 * 1024 * 1024;
    let mut primary = SysConfigBlob::baseline_2g();
    primary.header.generation = 7;
    primary.net.max_sockets = 256;
    primary.seal_payload_sha256();

    let json = br#"{"schema":"dinoforge.sysconfig.pki.v1","tier":1}"#;
    let mut container = Vec::with_capacity(384 + 16 + json.len());
    container.extend_from_slice(primary.as_bytes());
    container.extend_from_slice(&SYSCONFIG_PKI_ATTACHED_MAGIC);
    container.extend_from_slice(&(json.len() as u32).to_le_bytes());
    container.extend_from_slice(&0u32.to_le_bytes());
    container.extend_from_slice(json);

    let parsed = parse_blob_bytes(&container).expect("DFSPKI1 container must parse");
    assert_eq!(parsed, primary);

    let sel = select_boot_sysconfig(Some(&container), None, None, ram, 0, true)
        .expect("DFSPKI1 primary container must verify cleanly");
    assert!(!sel.fallback_used);
    assert_eq!(sel.blob.header.generation, 7);
    assert_eq!(sel.blob.net.max_sockets, 256);

    // Truncated/malformed trailer must be rejected cleanly.
    let mut bad_len = container.clone();
    bad_len.pop();
    assert!(parse_blob_bytes(&bad_len).is_err());
    let mut bad_magic = container.clone();
    bad_magic[384..392].copy_from_slice(b"BADMAGIC");
    assert!(parse_blob_bytes(&bad_magic).is_err());
}
