use kernel_core::sandbox::{
    ConsentDecision, ConsentPolicy, PendingConsentQueue, PendingConsentStatus, SandboxContext,
};
use runtime_abi::syscall::{DeviceId, PERM_KIND_DEVICE, PERM_KIND_NET, PERM_KIND_PATH};

fn mock_resolve(name: &str) -> Option<DeviceId> {
    match name {
        "gpu0" => Some(DeviceId(1)),
        "net0" => Some(DeviceId(2)),
        "nvme0" => Some(DeviceId(3)),
        _ => None,
    }
}

#[test]
fn unrestricted_root_allows_everything() {
    let root = SandboxContext::unrestricted_root();
    assert!(root.allows_path("/data/services/userd/db", true));
    assert!(root.allows_path("bin/init", true));
    assert!(root.allows_device(DeviceId(1)));
    assert!(root.allows_device(DeviceId(63)));
    assert!(root.allows_net());
    assert!(root.allows_vmo_bytes(1024 * 1024 * 1024));
    assert!(root.check_list_allowed("/"));
    assert!(root.check_snapshot_allowed());
    assert!(root.check_vault_op_allowed());
    assert!(root.check_revoke_allowed(0));
    assert!(!root.check_revoke_allowed(1000));
}

#[test]
fn manifest_parsing_and_enforcement() {
    let toml = r#"
        # Hello app sandbox manifest
        [sandbox]
        allow_net = true
        allow_devices = ["gpu0", "net0"]
        allow_paths = ["apps/hello-app/", "users/geramy/"]
        max_vmo_mib = 16
    "#;
    let ctx = SandboxContext::parse_manifest(toml, 1000, mock_resolve);
    assert_eq!(ctx.uid, 1000);
    assert_eq!(ctx.service_id, 0);
    assert!(!ctx.unrestricted);
    assert_eq!(ctx.consent_policy, ConsentPolicy::InteractivePromptRequired);
    assert!(ctx.allows_net());
    assert!(ctx.allows_device(DeviceId(1)));
    assert!(ctx.allows_device(DeviceId(2)));
    assert!(!ctx.allows_device(DeviceId(3)));
    assert!(ctx.allows_vmo_bytes(16 * 1024 * 1024));
    assert!(!ctx.allows_vmo_bytes(16 * 1024 * 1024 + 1));

    assert!(ctx.allows_path("/apps/hello-app/assets.bin", false));
    assert!(ctx.allows_path("users/geramy/notes.txt", true));
    assert!(!ctx.allows_path("apps/hello-app/manifest.toml", true));
    assert!(!ctx.allows_path("apps/hello-app-other/secret", false));
    assert!(!ctx.allows_path("users/geramy/../other/secret", false));
    assert!(!ctx.allows_path("data/services/userd/accounts", false));

    assert!(ctx.check_list_allowed("apps/hello-app/"));
    assert!(ctx.check_list_allowed("users/geramy"));
    assert!(!ctx.check_list_allowed("/"));
    assert!(!ctx.check_list_allowed(""));
    assert!(!ctx.check_list_allowed("data/services/userd/"));
    assert!(!ctx.check_snapshot_allowed());
    assert!(!ctx.check_vault_op_allowed());
    assert!(!ctx.check_revoke_allowed(1000));
    assert!(!ctx.check_revoke_allowed(0));
}

#[test]
fn service_data_isolation_enforced() {
    let userd = SandboxContext::for_service(1, "data/services/userd/", 1 << 3, false);
    assert!(userd.allows_path("data/services/userd/accounts.db", true));
    assert!(!userd.allows_path("data/services/sessiond/tokens", false));
    assert!(!userd.allows_net());
    assert!(userd.allows_device(DeviceId(3)));
    assert!(!userd.allows_device(DeviceId(1)));
    assert!(userd.check_list_allowed("data/services/userd/"));
    assert!(!userd.check_list_allowed("/"));
    assert!(!userd.check_snapshot_allowed());
    assert!(userd.check_vault_op_allowed());
    assert!(userd.check_revoke_allowed(0));
    assert!(!userd.check_revoke_allowed(1000));

    let sessiond = SandboxContext::for_service(2, "data/services/sessiond/", 0, false);
    assert!(sessiond.check_vault_op_allowed());
    assert!(!sessiond.check_revoke_allowed(0));
    assert!(!sessiond.check_snapshot_allowed());

    let malicious = SandboxContext::parse_manifest(
        r#"allow_paths = ["data/services/userd/"]"#,
        1000,
        mock_resolve,
    );
    assert!(!malicious.allows_path("data/services/userd/accounts.db", false));
    assert!(!malicious.check_list_allowed("data/services/userd/"));
}

#[test]
fn consent_queue_never_silently_auto_approves() {
    let mut q = PendingConsentQueue::new();

    let d1 = q.evaluate_request(
        ConsentPolicy::InteractivePromptRequired,
        false,
        None,
        1000,
        "demo-app",
        PERM_KIND_DEVICE,
        1,
        "",
    );
    let req_id = match d1 {
        ConsentDecision::Pending(id) => id,
        other => panic!("expected Pending, got {:?}", other),
    };
    assert_eq!(q.pending_count(), 1);
    assert_eq!(q.get_pending(req_id).unwrap().app_id_str(), "demo-app");

    assert_eq!(
        q.evaluate_request(
            ConsentPolicy::InteractivePromptRequired,
            false,
            None,
            1000,
            "demo-app",
            PERM_KIND_DEVICE,
            1,
            "",
        ),
        ConsentDecision::Pending(req_id)
    );
    assert_eq!(q.pending_count(), 1);

    let approved = q.approve_pending_consent(req_id).unwrap();
    assert_eq!(approved.status, PendingConsentStatus::Approved);
    assert_eq!(approved.app_id_str(), "demo-app");
    assert_eq!(q.pending_count(), 0);
    assert!(q.approve_pending_consent(req_id).is_none());

    assert_eq!(
        q.evaluate_request(
            ConsentPolicy::PreApprovedGrant,
            true,
            None,
            1000,
            "demo-app",
            PERM_KIND_NET,
            0,
            "",
        ),
        ConsentDecision::Approved
    );

    assert_eq!(
        q.evaluate_request(
            ConsentPolicy::PreApprovedGrant,
            false,
            None,
            1000,
            "demo-app",
            PERM_KIND_NET,
            0,
            "",
        ),
        ConsentDecision::Denied
    );

    let tok = q
        .issue_approval_token("demo-app", PERM_KIND_PATH, 0, "users/geramy/docs/")
        .unwrap();
    assert_eq!(
        q.evaluate_request(
            ConsentPolicy::PreApprovedGrant,
            false,
            Some(tok),
            1000,
            "demo-app",
            PERM_KIND_PATH,
            0,
            "users/other/",
        ),
        ConsentDecision::Denied
    );
    assert_eq!(
        q.evaluate_request(
            ConsentPolicy::PreApprovedGrant,
            false,
            Some(tok),
            1000,
            "demo-app",
            PERM_KIND_PATH,
            0,
            "users/geramy/docs/",
        ),
        ConsentDecision::Approved
    );
    assert_eq!(
        q.evaluate_request(
            ConsentPolicy::PreApprovedGrant,
            false,
            Some(tok),
            1000,
            "demo-app",
            PERM_KIND_PATH,
            0,
            "users/geramy/docs/",
        ),
        ConsentDecision::Denied
    );

    assert_eq!(
        q.evaluate_request(
            ConsentPolicy::Denied,
            true,
            None,
            1000,
            "demo-app",
            PERM_KIND_NET,
            0,
            "",
        ),
        ConsentDecision::Denied
    );
}
