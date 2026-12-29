use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec::Vec;

use crate::chain_verify::{
    resolve_single_tier, validate_intermediate_ca, verify_chain_common,
};
use crate::crl::X509Crl;
use crate::error::{PkiError, Result};
use crate::root_ca::{pinned_root_ca, validate_root_ca_invariants};
use crate::x509::{
    OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3,
    OID_DINOFORGE_TIER_4, ValidityClock, X509Certificate,
};

/// DinoForgeOS 5-Tier PKI certificate policy tiers (`1.3.6.1.4.1.61337.1.{0..4}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PkiTier {
    /// `1.3.6.1.4.1.61337.1.0`: Kernel / Bootloader / Base OS
    Tier0Kernel = 0,
    /// `1.3.6.1.4.1.61337.1.1`: Drivers / Firmware / DinoSysConfig
    Tier1Driver = 1,
    /// `1.3.6.1.4.1.61337.1.2`: System Daemons (`sessiond`, `userd`, `serviced`, `loom-ui`, `dinopkg`, `sshd`)
    Tier2System = 2,
    /// `1.3.6.1.4.1.61337.1.3`: User/Publisher Apps ONLY
    Tier3App = 3,
    /// `1.3.6.1.4.1.61337.1.4`: Network & Service TLS ONLY (`serverAuth`/`clientAuth`, NO `codeSigning`)
    Tier4Tls = 4,
}

impl PkiTier {
    pub const fn oid_str(self) -> &'static str {
        match self {
            Self::Tier0Kernel => OID_DINOFORGE_TIER_0,
            Self::Tier1Driver => OID_DINOFORGE_TIER_1,
            Self::Tier2System => OID_DINOFORGE_TIER_2,
            Self::Tier3App => OID_DINOFORGE_TIER_3,
            Self::Tier4Tls => OID_DINOFORGE_TIER_4,
        }
    }

    pub fn from_oid_str(oid: &str) -> Option<Self> {
        match oid {
            OID_DINOFORGE_TIER_0 => Some(Self::Tier0Kernel),
            OID_DINOFORGE_TIER_1 => Some(Self::Tier1Driver),
            OID_DINOFORGE_TIER_2 => Some(Self::Tier2System),
            OID_DINOFORGE_TIER_3 => Some(Self::Tier3App),
            OID_DINOFORGE_TIER_4 => Some(Self::Tier4Tls),
            _ => None,
        }
    }

    /// Extracts all DinoForgeOS tier OIDs declared on `cert`.
    pub fn tiers_of(cert: &X509Certificate) -> Vec<Self> {
        cert.certificate_policies
            .iter()
            .filter_map(|oid| Self::from_oid_str(oid))
            .collect()
    }
}

/// Code/binary/package artifact classification enforced by the kernel PKI verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactClass {
    Tier0Kernel,
    Tier1Driver,
    Tier2System,
    Tier3App,
}

impl ArtifactClass {
    pub const fn required_tier(self) -> PkiTier {
        match self {
            Self::Tier0Kernel => PkiTier::Tier0Kernel,
            Self::Tier1Driver => PkiTier::Tier1Driver,
            Self::Tier2System => PkiTier::Tier2System,
            Self::Tier3App => PkiTier::Tier3App,
        }
    }
}

/// Network/service TLS usage for Tier-4 certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsUsage {
    ServerAuth,
    ClientAuth,
}

/// Successfully verified certificate chain + resolved tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedChain {
    pub leaf: X509Certificate,
    pub intermediates: Vec<X509Certificate>,
    pub tier: PkiTier,
}

/// `#![no_std]` 5-Tier PKI Verifier anchored to `DinoForgeOS Root CA`.
#[derive(Debug, Clone)]
pub struct PkiVerifier {
    pub root_ca: X509Certificate,
    pub tier_cas: BTreeMap<PkiTier, X509Certificate>,
    pub crls: Vec<X509Crl>,
}

impl PkiVerifier {
    /// Initializes a verifier anchored strictly to the compiled-in pinned `DinoForgeOS Root CA`.
    pub fn with_pinned_root(clock: ValidityClock) -> Result<Self> {
        let root_ca = pinned_root_ca(clock)?;
        Ok(Self {
            root_ca,
            tier_cas: BTreeMap::new(),
            crls: Vec::new(),
        })
    }

    /// Initializes a verifier with an explicit Root CA (primarily for ephemeral test fixtures).
    pub fn with_custom_root(root_ca: X509Certificate, clock: ValidityClock) -> Result<Self> {
        validate_root_ca_invariants(&root_ca, clock)?;
        Ok(Self {
            root_ca,
            tier_cas: BTreeMap::new(),
            crls: Vec::new(),
        })
    }

    /// Verifies and registers a Tier Intermediate CA (`dinoforge-tier{0..4}-*.crt`).
    pub fn add_tier_ca(
        &mut self,
        expected_tier: PkiTier,
        ca: X509Certificate,
        clock: ValidityClock,
    ) -> Result<()> {
        validate_intermediate_ca(&ca, &self.root_ca, expected_tier, clock)?;
        self.tier_cas.insert(expected_tier, ca);
        Ok(())
    }

    /// Verifies and registers a signed CRL issued by the Root CA or a trusted Tier CA.
    pub fn add_verified_crl(&mut self, crl: X509Crl) -> Result<()> {
        if crl.issuer_raw == self.root_ca.subject_raw {
            crl.verify_signature_by(&self.root_ca)?;
            self.crls.push(crl);
            return Ok(());
        }
        for ca in self.tier_cas.values() {
            if crl.issuer_raw == ca.subject_raw {
                crl.verify_signature_by(ca)?;
                self.crls.push(crl);
                return Ok(());
            }
        }
        Err(PkiError::InvalidCrl(
            "CRL issuer does not match any trusted CA".into(),
        ))
    }

    /// Returns `true` if `serial` appears in any verified CRL.
    pub fn is_serial_revoked(&self, serial: &[u8]) -> bool {
        self.crls.iter().any(|c| c.is_serial_revoked(serial))
    }

    /// Verifies a code-signing certificate chain for `artifact_class`, enforcing strict 5-Tier isolation.
    pub fn verify_code_signing_chain(
        &self,
        leaf: &X509Certificate,
        intermediates: &[X509Certificate],
        artifact_class: ArtifactClass,
        clock: ValidityClock,
    ) -> Result<VerifiedChain> {
        let leaf_tiers = PkiTier::tiers_of(leaf);
        if leaf_tiers.contains(&PkiTier::Tier4Tls) {
            return Err(PkiError::PolicyViolation(
                "Tier-4 TLS certificate (1.3.6.1.4.1.61337.1.4) is forbidden from code signing"
                    .into(),
            ));
        }
        if !leaf.has_code_signing_eku() {
            return Err(PkiError::PolicyViolation(
                "code-signing leaf certificate missing id-kp-codeSigning EKU".into(),
            ));
        }

        let required_tier = artifact_class.required_tier();
        let leaf_tier = resolve_single_tier(leaf, "leaf")?;
        if leaf_tier != required_tier {
            return Err(PkiError::PolicyViolation(format!(
                "tier isolation violation: cert has {:?} ({}), artifact requires {:?} ({})",
                leaf_tier,
                leaf_tier.oid_str(),
                required_tier,
                required_tier.oid_str()
            )));
        }

        let verified_ints = verify_chain_common(
            self,
            leaf,
            intermediates,
            required_tier,
            true,
            clock,
        )?;
        Ok(VerifiedChain {
            leaf: leaf.clone(),
            intermediates: verified_ints,
            tier: leaf_tier,
        })
    }

    /// Verifies a Tier-4 TLS certificate chain (`serverAuth` or `clientAuth`),
    /// strictly rejecting any certificate carrying `id-kp-codeSigning` EKU or non-Tier-4 OID.
    pub fn verify_tls_chain(
        &self,
        leaf: &X509Certificate,
        intermediates: &[X509Certificate],
        usage: TlsUsage,
        clock: ValidityClock,
    ) -> Result<VerifiedChain> {
        if leaf.has_code_signing_eku() {
            return Err(PkiError::PolicyViolation(
                "Tier-4 TLS certificate must NOT have id-kp-codeSigning EKU".into(),
            ));
        }
        let leaf_tier = resolve_single_tier(leaf, "leaf")?;
        if leaf_tier != PkiTier::Tier4Tls {
            return Err(PkiError::PolicyViolation(format!(
                "TLS requires Tier-4 policy ({}), found {}",
                PkiTier::Tier4Tls.oid_str(),
                leaf_tier.oid_str()
            )));
        }
        match usage {
            TlsUsage::ServerAuth if !leaf.has_server_auth_eku() => {
                return Err(PkiError::PolicyViolation(
                    "Tier-4 TLS leaf missing id-kp-serverAuth EKU".into(),
                ));
            }
            TlsUsage::ClientAuth if !leaf.has_client_auth_eku() => {
                return Err(PkiError::PolicyViolation(
                    "Tier-4 TLS leaf missing id-kp-clientAuth EKU".into(),
                ));
            }
            _ => {}
        }

        let verified_ints = verify_chain_common(
            self,
            leaf,
            intermediates,
            PkiTier::Tier4Tls,
            false,
            clock,
        )?;
        Ok(VerifiedChain {
            leaf: leaf.clone(),
            intermediates: verified_ints,
            tier: PkiTier::Tier4Tls,
        })
    }

    /// Verifies a detached ECDSA P-384/P-256 signature over `payload` and its 5-Tier certificate chain.
    pub fn verify_artifact_signature(
        &self,
        leaf: &X509Certificate,
        intermediates: &[X509Certificate],
        artifact_class: ArtifactClass,
        payload: &[u8],
        signature_der: &[u8],
        clock: ValidityClock,
    ) -> Result<VerifiedChain> {
        let chain = self.verify_code_signing_chain(leaf, intermediates, artifact_class, clock)?;
        chain.leaf.verify_payload_signature(payload, signature_der)?;
        Ok(chain)
    }
}
