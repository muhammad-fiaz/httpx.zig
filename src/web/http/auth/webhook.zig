//! Zero-allocation HMAC-SHA256 webhook signing and constant-time verification.
//!
//! Uses `std.crypto.auth.hmac.sha2.HmacSha256` and `std.crypto.timing_safe.eql`.
//! Output format matches the standard `sha256=<64 lowercase hex>` convention.

const std = @import("std");
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const prefix = "sha256=";
pub const hexLen = HmacSha256.mac_length * 2;
pub const headerLen = prefix.len + hexLen;

/// Computes `sha256=<64 lowercase hex>` into `out` without allocating.
pub fn sign(out: *[headerLen]u8, secret: []const u8, payload: []const u8) []const u8 {
    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, payload, secret);
    @memcpy(out[0..prefix.len], prefix);
    const hex = std.fmt.bytesToHex(mac, .lower);
    @memcpy(out[prefix.len..headerLen], &hex);
    return out[0..headerLen];
}

/// Verifies a webhook signature header in constant time.
/// Accepts either `sha256=<64 hex>` or a raw 64-character hex digest.
pub fn verify(secret: []const u8, payload: []const u8, signatureHeader: []const u8) bool {
    const rawHex = if (std.ascii.startsWithIgnoreCase(signatureHeader, prefix))
        signatureHeader[prefix.len..]
    else
        signatureHeader;

    if (rawHex.len != hexLen) return false;
    var provided: [HmacSha256.mac_length]u8 = undefined;
    _ = std.fmt.hexToBytes(&provided, rawHex) catch return false;

    var expected: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&expected, payload, secret);
    return std.crypto.timing_safe.eql([HmacSha256.mac_length]u8, provided, expected);
}

test "webhook hmac-sha256 sign and verify" {
    const secret = "whsec_test_secret";
    const payload = "{\"event\":\"payment.succeeded\"}";
    var sigBuf: [headerLen]u8 = undefined;
    const sig = sign(&sigBuf, secret, payload);

    try std.testing.expectEqual(@as(usize, headerLen), sig.len);
    try std.testing.expect(std.mem.startsWith(u8, sig, "sha256="));
    try std.testing.expect(verify(secret, payload, sig));
    try std.testing.expect(verify(secret, payload, sig[prefix.len..]));
    try std.testing.expect(!verify("wrong_secret", payload, sig));
    try std.testing.expect(!verify(secret, "{\"event\":\"tampered\"}", sig));
    try std.testing.expect(!verify(secret, payload, "sha256=deadbeef"));
}
