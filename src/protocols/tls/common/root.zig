//! Shared TLS components independent of protocol version (TLS 1.2 / 1.3 / QUIC).

pub const alpn = @import("alpn.zig");
pub const certCompress = @import("cert_compress.zig");
pub const certificate = @import("certificate.zig");
pub const crl = @import("crl.zig");
pub const key = @import("key.zig");
pub const keylog = @import("keylog.zig");
pub const ocsp = @import("ocsp.zig");
pub const pkcs12 = @import("pkcs12.zig");
pub const rsa = @import("rsa.zig");
pub const sct = @import("sct.zig");
pub const transport = @import("transport.zig");
pub const trust = @import("trust.zig");
pub const verification = @import("verification.zig");

pub const AlpnProtocol = alpn.Protocol;
pub const Certificate = certificate.X509Certificate;
pub const TrustStore = trust.TrustStore;
pub const TrustMode = trust.TrustMode;
pub const VerifyMode = transport.VerifyMode;

test {
    _ = alpn;
    _ = certCompress;
    _ = certificate;
    _ = crl;
    _ = key;
    _ = keylog;
    _ = ocsp;
    _ = pkcs12;
    _ = rsa;
    _ = sct;
    _ = transport;
    _ = trust;
    _ = verification;
}
