//! W3C Trace Context Level 1 (`traceparent`) zero-allocation parser and formatter.
//!
//! Wire format: `00-<32 hex trace-id>-<16 hex parent-id>-<2 hex flags>`
//! Total fixed length: 55 ASCII bytes.

const std = @import("std");

pub const headerName = "traceparent";
pub const formattedLen = 55;

pub const ParseError = error{
    InvalidLength,
    InvalidFormat,
    UnsupportedVersion,
    InvalidTraceId,
    InvalidParentId,
};

pub const Context = struct {
    version: u8 = 0,
    traceId: [16]u8,
    parentId: [8]u8,
    flags: u8 = 0x01,

    /// Returns true when the sampled trace flag (`0x01`) is set.
    pub fn isSampled(self: Context) bool {
        return (self.flags & 0x01) != 0;
    }

    /// Formats this context into a caller-provided 55-byte buffer.
    pub fn format(self: Context, out: *[formattedLen]u8) []const u8 {
        var off: usize = 0;
        const verHex = std.fmt.bytesToHex([1]u8{self.version}, .lower);
        @memcpy(out[off..][0..2], &verHex);
        off += 2;
        out[off] = '-';
        off += 1;

        const tidHex = std.fmt.bytesToHex(self.traceId, .lower);
        @memcpy(out[off..][0..32], &tidHex);
        off += 32;
        out[off] = '-';
        off += 1;

        const pidHex = std.fmt.bytesToHex(self.parentId, .lower);
        @memcpy(out[off..][0..16], &pidHex);
        off += 16;
        out[off] = '-';
        off += 1;

        const flgHex = std.fmt.bytesToHex([1]u8{self.flags}, .lower);
        @memcpy(out[off..][0..2], &flgHex);
        return out[0..formattedLen];
    }
};

fn isLowerHex(s: []const u8) bool {
    for (s) |c| {
        if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return false;
    }
    return true;
}

/// Parses a W3C `traceparent` header value strictly without allocation.
pub fn parse(headerValue: []const u8) ParseError!Context {
    if (headerValue.len != formattedLen) return ParseError.InvalidLength;
    if (headerValue[2] != '-' or headerValue[35] != '-' or headerValue[52] != '-') {
        return ParseError.InvalidFormat;
    }
    const verStr = headerValue[0..2];
    const tidStr = headerValue[3..35];
    const pidStr = headerValue[36..52];
    const flgStr = headerValue[53..55];

    if (!isLowerHex(verStr) or !isLowerHex(tidStr) or !isLowerHex(pidStr) or !isLowerHex(flgStr)) {
        return ParseError.InvalidFormat;
    }

    var verBytes: [1]u8 = undefined;
    _ = std.fmt.hexToBytes(&verBytes, verStr) catch return ParseError.InvalidFormat;
    if (verBytes[0] == 0xff) return ParseError.UnsupportedVersion;

    var tid: [16]u8 = undefined;
    _ = std.fmt.hexToBytes(&tid, tidStr) catch return ParseError.InvalidTraceId;
    if (std.mem.allEqual(u8, &tid, 0)) return ParseError.InvalidTraceId;

    var pid: [8]u8 = undefined;
    _ = std.fmt.hexToBytes(&pid, pidStr) catch return ParseError.InvalidParentId;
    if (std.mem.allEqual(u8, &pid, 0)) return ParseError.InvalidParentId;

    var flg: [1]u8 = undefined;
    _ = std.fmt.hexToBytes(&flg, flgStr) catch return ParseError.InvalidFormat;

    return .{
        .version = verBytes[0],
        .traceId = tid,
        .parentId = pid,
        .flags = flg[0],
    };
}

/// Correlation ID utilities (`X-Correlation-ID` / `X-Request-ID`).
pub const CorrelationId = struct {
    pub const headerName = "X-Correlation-ID";
    pub const altHeaderName = "X-Request-ID";
    pub const formattedLen = 32;

    /// Generates a cryptographically random 32-hex-character correlation ID.
    pub fn generate(io: std.Io, out: *[CorrelationId.formattedLen]u8) []const u8 {
        var raw: [16]u8 = undefined;
        io.random(&raw);
        const hex = std.fmt.bytesToHex(raw, .lower);
        @memcpy(out, &hex);
        return out[0..CorrelationId.formattedLen];
    }

    /// Extracts a correlation ID from `headers` (prefers `X-Correlation-ID`,
    /// then `X-Request-ID`, then `traceparent`).
    pub fn extractFromHeaders(headers: anytype) ?[]const u8 {
        var fallback: ?[]const u8 = null;
        for (headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, CorrelationId.headerName) and h.value.len > 0) return h.value;
            if (fallback == null and std.ascii.eqlIgnoreCase(h.name, altHeaderName) and h.value.len > 0) fallback = h.value;
            if (fallback == null and std.ascii.eqlIgnoreCase(h.name, "traceparent") and h.value.len > 0) fallback = h.value;
        }
        return fallback;
    }
};

test "w3c traceparent roundtrips and rejects invalid inputs" {
    const raw = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const ctx = try parse(raw);
    try std.testing.expectEqual(@as(u8, 0), ctx.version);
    try std.testing.expect(ctx.isSampled());

    var buf: [formattedLen]u8 = undefined;
    try std.testing.expectEqualStrings(raw, ctx.format(&buf));

    try std.testing.expectError(ParseError.UnsupportedVersion, parse("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"));
    try std.testing.expectError(ParseError.InvalidTraceId, parse("00-00000000000000000000000000000000-00f067aa0ba902b7-01"));
    try std.testing.expectError(ParseError.InvalidParentId, parse("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"));
    try std.testing.expectError(ParseError.InvalidLength, parse("00-abc"));
    try std.testing.expectError(ParseError.InvalidFormat, parse("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"));
}

test "CorrelationId generates 32-hex IDs and extracts from headers with precedence" {
    const io = std.Io.Threaded.global_single_threaded.io();
    var buf: [CorrelationId.formattedLen]u8 = undefined;
    const id = CorrelationId.generate(io, &buf);
    try std.testing.expectEqual(@as(usize, 32), id.len);
    try std.testing.expect(isLowerHex(id));

    const H = struct { name: []const u8, value: []const u8 };
    const hdrs = [_]H{
        .{ .name = "X-Request-ID", .value = "req-1" },
        .{ .name = "X-Correlation-ID", .value = "corr-2" },
    };
    try std.testing.expectEqualStrings("corr-2", CorrelationId.extractFromHeaders(&hdrs).?);
}
