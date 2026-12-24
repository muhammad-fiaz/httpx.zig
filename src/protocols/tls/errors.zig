//! Precise TLS error definitions for HTTPX.
//!
//! Categorizes errors across certificate validation, handshake negotiation,
//! cryptographic primitives, identity verification, and mTLS.

/// TLS protocol version selector for unified version negotiation.
pub const Version = enum {
    /// TLS 1.2 (RFC 5246). Implemented natively for both client and server
    /// under `protocols/tls/tls12/`.
    tls12,
    /// TLS 1.3 (RFC 8446). Implemented natively for both client and server
    /// under `protocols/tls/tls13/`.
    tls13,

    /// Wire version number (`0x0303` for TLS 1.2, `0x0304` for TLS 1.3).
    pub fn wireCode(self: Version) u16 {
        return switch (self) {
            .tls12 => 0x0303,
            .tls13 => 0x0304,
        };
    }

    /// Returns whether the native TLS engine implements this version.
    pub fn isNativeSupported(self: Version) bool {
        return switch (self) {
            .tls12, .tls13 => true,
        };
    }
};

/// Minimum/maximum TLS version policy. Defaults to native TLS 1.3 preferred,
/// allowing TLS 1.2 fallback when configured (`minVersion = .tls12`).
pub const VersionConfig = struct {
    minVersion: Version = .tls13,
    maxVersion: Version = .tls13,

    /// Validates that `minVersion <= maxVersion`.
    pub fn validate(self: VersionConfig) error{UnsupportedProtocol}!void {
        if (@backingInt(self.minVersion) > @backingInt(self.maxVersion)) {
            return error.UnsupportedProtocol;
        }
    }

    /// Selects the highest mutually supported native version (prefers TLS 1.3).
    pub fn negotiateNative(self: VersionConfig) error{UnsupportedProtocol}!Version {
        try self.validate();
        return self.maxVersion;
    }

    /// Reports whether `version` is permitted by this policy.
    pub fn allows(self: VersionConfig, version: Version) bool {
        const v = @backingInt(version);
        return v >= @backingInt(self.minVersion) and v <= @backingInt(self.maxVersion);
    }
};

/// TLS errors.
pub const TlsError = error{
    /// Peer certificate has passed its NotAfter date.
    CertificateExpired,
    /// Peer certificate has not reached its NotBefore date.
    CertificateNotYetValid,
    /// Peer certificate is not signed by a trusted root CA.
    CertificateUntrusted,
    /// Certificate Subject Alternative Names / Common Name do not match destination host.
    CertificateHostMismatch,
    /// Issuer DN does not match intermediate/root subject DN.
    CertificateIssuerMismatch,
    /// Cryptographic signature on certificate cannot be verified by issuer public key.
    CertificateSignatureInvalid,
    /// Malformed or broken certificate chain (e.g. missing intermediate, loop, or exceeded depth).
    InvalidCertificateChain,
    /// Malformed ASN.1 DER or PEM certificate structure.
    InvalidCertificate,
    /// Hostname verification failed against RFC 6125 rules.
    HostnameMismatch,
    /// TLS protocol version offered/requested is unsupported or disallowed by policy.
    UnsupportedProtocol,
    /// Cipher suite offered/requested is unsupported or disabled by policy.
    UnsupportedCipher,
    /// Failure during TLS handshake negotiation or state machine transition.
    HandshakeFailed,
    /// Application-Layer Protocol Negotiation (ALPN) failed to agree on a mutual protocol.
    AlpnFailed,
    /// Server requires a client certificate (mTLS) but none was provided.
    ClientCertificateRequired,
    /// Client certificate failed validation under trusted client CA bundle.
    ClientCertificateInvalid,
    /// Private key cannot be parsed, has invalid format, or unsupported algorithm.
    PrivateKeyInvalid,
    /// Private key does not correspond to the public key in the configured certificate.
    PrivateKeyMismatch,
    /// Received TLS alert from peer.
    TlsAlert,
    /// Failed to decode TLS record or handshake message payload.
    TlsDecodeError,
    /// System or custom CA trust store is empty or unavailable.
    TlsCaUnavailable,
    /// General initialization failure for TLS context.
    TlsInitializationFailed,
    /// Memory allocation failure.
    OutOfMemory,
    /// Network or underlying socket I/O failure.
    IoError,
};
