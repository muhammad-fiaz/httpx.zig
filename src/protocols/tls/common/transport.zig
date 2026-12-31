//! Shared TLS transport verification policy and address utilities.
//!
//! Used by both `tls12/` and `tls13/` to validate peer certificates and
//! detect IP-literal hosts (RFC 6066 §3).

const std = @import("std");
const z = @import("zigantic");

/// How server certificates are verified.
pub const VerifyMode = enum {
    /// Verifies servers against the system CA bundle.
    caBundle,
    /// Accepts a self-signed certificate.
    selfSigned,
    /// Disables certificate verification.
    none,
};

const ConnectionOptionsSchema = z.objectOf(.{
    // Allow peer FIN without TLS closeNotify to end the stream. INSECURE
    // unless the application layer verifies completeness itself (HTTP
    // Content-Length / chunked framing does). Default: false.
    .allowTruncation = z.withDefault(z.boolean(.{}), false),
}, .{});
/// TLS transport truncation option.
pub const ConnectionOptions = ConnectionOptionsSchema.Value;

/// Whether more data can be read from a TLS connection.
pub const ReadState = enum {
    open,
    /// The peer sent `close_notify`; anything after it is ignored.
    closed,
    /// A fatal error ended the connection.
    failed,
};

/// True for IPv4/IPv6 literals (no SNI per RFC 6066 Section 3).
pub fn isIpLiteral(host: []const u8) bool {
    // Strip brackets for "[::1]" style literals.
    var h = host;
    if (h.len >= 2 and h[0] == '[' and h[h.len - 1] == ']') h = h[1 .. h.len - 1];
    // Strip zone id ("fe80::1%eth0").
    if (std.mem.indexOfScalar(u8, h, '%')) |zi| h = h[0..zi];
    if (std.Io.net.IpAddress.parseLiteral(h)) |_| {
        return true;
    } else |_| {
        return false;
    }
}
