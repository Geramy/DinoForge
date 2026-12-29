use alloc::string::String;
use core::fmt;

/// Unified `#![no_std]` error type for 5-Tier X.509 PKI verification and CRL checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkiError {
    InvalidDer(String),
    InvalidPem(String),
    InvalidSignature(String),
    InvalidCertificate(String),
    InvalidCrl(String),
    ChainError(String),
    PolicyViolation(String),
    CertificateRevoked { serial_hex: String },
    ExpiredOrNotYetValid { subject: String, now_unix: u64 },
    RootPinMismatch,
}

impl fmt::Display for PkiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDer(msg) => write!(f, "invalid ASN.1 DER: {msg}"),
            Self::InvalidPem(msg) => write!(f, "invalid PEM block: {msg}"),
            Self::InvalidSignature(msg) => write!(f, "signature verification failed: {msg}"),
            Self::InvalidCertificate(msg) => write!(f, "invalid X.509 certificate: {msg}"),
            Self::InvalidCrl(msg) => write!(f, "invalid X.509 CRL: {msg}"),
            Self::ChainError(msg) => write!(f, "certificate chain error: {msg}"),
            Self::PolicyViolation(msg) => write!(f, "5-tier PKI policy violation: {msg}"),
            Self::CertificateRevoked { serial_hex } => {
                write!(f, "certificate revoked by CRL (serial={serial_hex})")
            }
            Self::ExpiredOrNotYetValid { subject, now_unix } => {
                write!(
                    f,
                    "certificate '{subject}' outside validity window at unix={now_unix}"
                )
            }
            Self::RootPinMismatch => write!(f, "Root CA does not match pinned DinoForgeOS Root CA"),
        }
    }
}

impl core::error::Error for PkiError {}

pub type Result<T> = core::result::Result<T, PkiError>;
