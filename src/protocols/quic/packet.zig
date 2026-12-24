//! QUIC packet header parsing and serialization (RFC 9000 sections 17.2,
//! 17.3). Long headers: Initial(0), 0-RTT(1), Handshake(2), Retry(3).
//! Short header (1-RTT): fixed bit pattern 0b010000xx.
//!
//! Reserved-bit validation happens AFTER header-protection removal (see
//! protect.zig); the parse functions here assume unprotected input.
//! Version negotiation packets are handled separately by conn.zig.

const std = @import("std");
const z = @import("zigantic");
const varint = @import("varint.zig");

/// QUIC protocol version identifiers.
pub const Version = enum(u32) {
    /// QUIC version 1.
    version1 = 0x00000001,
    /// QUIC version 2.
    version2 = 0x6B3343CF,
    /// Unsupported QUIC version.
    _,
    /// Reports whether this value is supported.
    pub fn isSupported(v: u32) bool {
        return v == @backingInt(Version.version1) or v == @backingInt(Version.version2);
    }
};

/// QUIC long-header packet type.
pub const LongType = enum(u2) {
    /// Initial packet.
    initial = 0,
    /// 0-RTT packet.
    zeroRtt = 1,
    /// Handshake packet.
    handshake = 2,
    /// Retry packet.
    retry = 3,
    /// Returns the two-bit wire type value.
    pub fn wireType(self: LongType, version: u32) u2 {
        if (version == 0x00000001) return @backingInt(self);
        return switch (self) {
            .initial => 1,
            .zeroRtt => 2,
            .handshake => 3,
            .retry => 0,
        };
    }
    /// Parses the value from its wire representation, or returns `null`.
    pub fn fromWire(version: u32, w: u2) LongType {
        if (version == 0x00000001) return @fromBackingInt(@intCast(w));
        return switch (w) {
            0 => .retry,
            1 => .initial,
            2 => .zeroRtt,
            else => .handshake,
        };
    }
};

/// QUIC packet header errors.
pub const HeaderError = error{ Truncated, UnsupportedVersion, InvalidPacket, BufferTooSmall, TooLarge };

/// Validation schema for `LongHeader`.
const LongHeaderSchema = z.objectOf(.{
    .type = z.enumType(LongType, .{}),
    .version = z.integer(u32, .{}),
    .dcid = z.string(.{}),
    .scid = z.string(.{}),
    .token = z.withDefault(z.string(.{}), ""),
    // Offset of the packet number within the buffer.
    .pnOffset = z.withDefault(z.nonNegativeInt(usize, .{}), 0),
    // Value of the Length varint: PN bytes + protected payload + tag.
    .length = z.withDefault(z.nonNegativeInt(u64, .{}), 0),
}, .{});
/// Parsed long header fields. Slices reference the input buffer.
pub const LongHeader = LongHeaderSchema.Value;

const ShortHeaderSchema = z.objectOf(.{
    .dcid = z.withDefault(z.string(.{}), ""),
    .keyPhase = z.withDefault(z.boolean(.{}), false),
    .pnOffset = z.withDefault(z.nonNegativeInt(usize, .{}), 0),
    .pnLen = z.withDefault(z.nonNegativeInt(usize, .{}), 0),
}, .{});
/// Parsed QUIC short header metadata.
pub const ShortHeader = ShortHeaderSchema.Value;

/// Reports whether long Header.
pub fn isLongHeader(firstByte: u8) bool {
    return (firstByte & 0x80) != 0;
}

const ParseResultSchema = z.objectOf(.{
    .header = LongHeaderSchema,
    .payloadOffset = z.nonNegativeInt(usize, .{}),
}, .{});
/// Parsed QUIC packet header and payload offset.
pub const ParseResult = ParseResultSchema.Value;

/// Parsed QUIC version negotiation packet.
pub const VersionNegotiation = struct {
    dcid: []const u8,
    scid: []const u8,
    /// Raw list of 32-bit versions; use `versionAt` to decode.
    versions: []const u8,

    /// Returns the QUIC version at `index` in this version negotiation.
    pub fn versionAt(self: VersionNegotiation, index: usize) u32 {
        return std.mem.readInt(u32, self.versions[index * 4 ..][0..4], .big);
    }
};

/// Parses a Version Negotiation packet (RFC 9000 Section 17.2.1).
pub fn parseVersionNegotiation(data: []const u8) HeaderError!VersionNegotiation {
    if (data.len < 7) return HeaderError.Truncated;
    if (data[0] & 0x80 == 0) return HeaderError.InvalidPacket;
    if (std.mem.readInt(u32, data[1..5], .big) != 0) return HeaderError.InvalidPacket;
    var offset: usize = 5;
    const dcidLen: usize = data[offset];
    offset += 1;
    if (dcidLen > 20) return HeaderError.InvalidPacket;
    const dcid = try take(data, &offset, dcidLen);
    if (offset >= data.len) return HeaderError.Truncated;
    const scidLen: usize = data[offset];
    offset += 1;
    if (scidLen > 20) return HeaderError.InvalidPacket;
    const scid = try take(data, &offset, scidLen);
    const versions = data[offset..];
    if (versions.len % 4 != 0) return HeaderError.InvalidPacket;
    return .{ .dcid = dcid, .scid = scid, .versions = versions };
}

const LongHeaderCidsSchema = z.objectOf(.{
    .version = z.integer(u32, .{}),
    .dcid = z.string(.{}),
    .scid = z.string(.{}),
}, .{});
/// QUIC long header version and connection IDs.
pub const LongHeaderCids = LongHeaderCidsSchema.Value;

/// Parses just the version and connection IDs from a long header,
/// including versions this build does not support. Used by servers to
/// emit Version Negotiation.
pub fn parseLongHeaderCids(data: []const u8) HeaderError!LongHeaderCids {
    if (data.len < 7) return HeaderError.Truncated;
    if (data[0] & 0x80 == 0) return HeaderError.InvalidPacket;
    const version = std.mem.readInt(u32, data[1..5], .big);
    if (version == 0) return HeaderError.InvalidPacket;
    var offset: usize = 5;
    const dcidLen: usize = data[offset];
    offset += 1;
    if (dcidLen > 20) return HeaderError.InvalidPacket;
    const dcid = try take(data, &offset, dcidLen);
    if (offset >= data.len) return HeaderError.Truncated;
    const scidLen: usize = data[offset];
    offset += 1;
    if (scidLen > 20) return HeaderError.InvalidPacket;
    const scid = try take(data, &offset, scidLen);
    return .{ .version = version, .dcid = dcid, .scid = scid };
}

/// Writes a Version Negotiation packet. Returns the byte count.
pub fn writeVersionNegotiation(buf: []u8, dcid: []const u8, scid: []const u8, versions: []const u32) HeaderError!usize {
    if (dcid.len > 20 or scid.len > 20) return HeaderError.InvalidPacket;
    const needed = 5 + 1 + dcid.len + 1 + scid.len + versions.len * 4;
    if (buf.len < needed) return HeaderError.BufferTooSmall;
    buf[0] = 0x80 | 0x40;
    std.mem.writeInt(u32, buf[1..5], 0, .big);
    var pos: usize = 5;
    buf[pos] = @intCast(dcid.len);
    pos += 1;
    @memcpy(buf[pos..][0..dcid.len], dcid);
    pos += dcid.len;
    buf[pos] = @intCast(scid.len);
    pos += 1;
    @memcpy(buf[pos..][0..scid.len], scid);
    pos += scid.len;
    for (versions) |v| {
        std.mem.writeInt(u32, buf[pos..][0..4], v, .big);
        pos += 4;
    }
    return pos;
}

fn take(data: []const u8, offset: *usize, length: u64) HeaderError![]const u8 {
    const len = std.math.cast(usize, length) orelse return HeaderError.TooLarge;
    if (offset.* > data.len or len > data.len - offset.*) return HeaderError.Truncated;
    const result = data[offset.*..][0..len];
    offset.* += len;
    return result;
}

/// Parses an UNPROTECTED long header starting at data[0]. Slices point
/// into data; `payloadOffset` is where the packet number begins.
pub fn parseLongHeader(data: []const u8) HeaderError!ParseResult {
    if (data.len < 6) return HeaderError.Truncated;
    const first = data[0];
    const version = std.mem.readInt(u32, data[1..5], .big);
    if (!Version.isSupported(version)) return HeaderError.UnsupportedVersion;
    var offset: usize = 5;

    const pktType = LongType.fromWire(version, @truncate((first >> 4) & 0x3));

    var h = LongHeader{
        .type = pktType,
        .version = version,
        .dcid = "",
        .scid = "",
    };

    const dcidLen: usize = data[offset];
    offset += 1;
    if (dcidLen > 20) return HeaderError.InvalidPacket;
    h.dcid = try take(data, &offset, dcidLen);

    if (offset >= data.len) return HeaderError.Truncated;
    const scidLen: usize = data[offset];
    offset += 1;
    if (scidLen > 20) return HeaderError.InvalidPacket;
    h.scid = try take(data, &offset, scidLen);

    if (pktType == .initial) {
        const tokLenRaw = try varint.decode(data, &offset);
        h.token = try take(data, &offset, tokLenRaw);
    }

    const lengthRaw = try varint.decode(data, &offset);
    h.length = lengthRaw;

    // Packet number sits AFTER the Length varint.
    h.pnOffset = offset;

    // Retry/VN have no Length/PN; this parser handles Initial/0RTT/Handshake.
    if (pktType == .retry) return HeaderError.InvalidPacket;

    return .{ .header = h, .payloadOffset = offset };
}

/// Parses an UNPROTECTED short header (1-RTT) starting at data[0].
/// `dcidLen` is the length of the destination CID expected for this connection (0..20).
pub fn parseShortHeader(data: []const u8, dcidLen: usize) HeaderError!ShortHeader {
    if (dcidLen > 20) return HeaderError.InvalidPacket;
    if (data.len < 1 + dcidLen) return HeaderError.Truncated;
    const first = data[0];
    if ((first & 0x80) != 0) return HeaderError.InvalidPacket;
    if ((first & 0x40) == 0) return HeaderError.InvalidPacket;
    const keyPhase = (first & 0x04) != 0;
    const pnLen: usize = @as(usize, first & 0x03) + 1;
    if (data.len < 1 + dcidLen + pnLen) return HeaderError.Truncated;
    return .{
        .dcid = data[1..][0..dcidLen],
        .keyPhase = keyPhase,
        .pnOffset = 1 + dcidLen,
        .pnLen = pnLen,
    };
}

// Serialization

const BuildInfoSchema = z.objectOf(.{
    .type = z.enumType(LongType, .{}),
    .version = z.integer(u32, .{}),
    .dcid = z.string(.{}),
    .scid = z.string(.{}),
    .token = z.withDefault(z.string(.{}), ""),
    .pnLen = z.nonNegativeInt(usize, .{}),
    // Payload bytes INCLUDING the AEAD tag (Length field value minus pn).
    .protectedPayloadLen = z.nonNegativeInt(usize, .{}),
}, .{});
/// Parameters for building a QUIC long header packet.
pub const BuildInfo = BuildInfoSchema.Value;

/// Writes the long header up to (not including) the packet number.
/// Returns the number of header bytes written; the caller appends
/// pnLen packet-number bytes then the protected payload.
pub fn writeLongHeader(buf: []u8, info: BuildInfo) HeaderError!usize {
    if (info.dcid.len > 20 or info.scid.len > 20) return HeaderError.InvalidPacket;
    if (info.pnLen == 0 or info.pnLen > 4) return HeaderError.InvalidPacket;
    const tokenVarintLen = if (info.type == .initial) varintWidth(info.token.len) else 0;
    const lengthValue = std.math.add(usize, info.protectedPayloadLen, info.pnLen) catch return HeaderError.TooLarge;
    const needed = 5 + 1 + info.dcid.len + 1 + info.scid.len + tokenVarintLen + info.token.len + varintWidth(lengthValue);
    if (buf.len < needed) return HeaderError.BufferTooSmall;

    const wt = info.type.wireType(info.version);
    buf[0] = 0xC0 | (@as(u8, wt) << 4) | (@as(u8, @intCast(info.pnLen - 1)) & 0x03);
    std.mem.writeInt(u32, buf[1..5], info.version, .big);

    var pos: usize = 5;
    buf[pos] = @intCast(info.dcid.len);
    pos += 1;
    @memcpy(buf[pos..][0..info.dcid.len], info.dcid);
    pos += info.dcid.len;

    buf[pos] = @intCast(info.scid.len);
    pos += 1;
    if (info.scid.len > 0) {
        @memcpy(buf[pos..][0..info.scid.len], info.scid);
        pos += info.scid.len;
    }

    if (info.type == .initial) {
        const n = try varint.encode(buf[pos..], info.token.len);
        pos += n;
        if (info.token.len > 0) {
            @memcpy(buf[pos..][0..info.token.len], info.token);
            pos += info.token.len;
        }
    }

    // Length covers PN bytes + protected payload (RFC 9000 17.2).
    const n = try varint.encode(buf[pos..], lengthValue);
    pos += n;
    return pos;
}

fn varintWidth(value: usize) usize {
    if (value <= 0x3F) return 1;
    if (value <= 0x3FFF) return 2;
    if (value <= 0x3FFFFFFF) return 4;
    return 8;
}

/// Number of bytes a QUIC variable-length integer needs for `value`.
/// Exposed so the connection layer can size the Length field of a long
/// header before the packet is built.
pub fn varintLen(value: usize) usize {
    return varintWidth(value);
}

const ShortBuildInfoSchema = z.objectOf(.{
    .keyPhase = z.withDefault(z.boolean(.{}), false),
    .dcid = z.string(.{}),
    .pnLen = z.nonNegativeInt(usize, .{}),
}, .{});
/// Parameters for building a QUIC short header packet.
pub const ShortBuildInfo = ShortBuildInfoSchema.Value;

/// Writes the short header up to the packet number. Returns bytes written.
pub fn writeShortHeader(buf: []u8, info: ShortBuildInfo) HeaderError!usize {
    if (info.dcid.len > 20 or info.pnLen == 0 or info.pnLen > 4) return HeaderError.InvalidPacket;
    if (buf.len < 1 + info.dcid.len) return HeaderError.BufferTooSmall;
    buf[0] = 0x40 | (@as(u8, if (info.keyPhase) 1 else 0) << 2) | @as(u8, @intCast(info.pnLen - 1));
    var pos: usize = 1;
    @memcpy(buf[pos..][0..info.dcid.len], info.dcid);
    pos += info.dcid.len;
    return pos;
}

// Tests

test "long header detection" {
    try std.testing.expect(isLongHeader(0xC3));
    try std.testing.expect(!isLongHeader(0x43));
}

test "long header write/parse roundtrip with token" {
    var buf: [128]u8 = undefined;
    const dcid = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    const scid = [_]u8{ 0x11, 0x22, 0x33 };
    const token = "some-token";

    const n = try writeLongHeader(buf[0..], .{
        .type = .initial,
        .version = 0x00000001,
        .dcid = dcid[0..],
        .scid = scid[0..],
        .token = token,
        .pnLen = 2,
        .protectedPayloadLen = 100,
    });

    const res = try parseLongHeader(buf[0..n]);
    try std.testing.expectEqual(LongType.initial, res.header.type);
    try std.testing.expectEqual(@as(u32, 1), res.header.version);
    try std.testing.expectEqualSlices(u8, dcid[0..], res.header.dcid);
    try std.testing.expectEqualSlices(u8, scid[0..], res.header.scid);
    try std.testing.expectEqualStrings(token, res.header.token);
    try std.testing.expectEqual(@as(u64, 102), res.header.length);
    try std.testing.expectEqual(@as(usize, n), res.payloadOffset);
    try std.testing.expectEqual(@as(usize, n), res.header.pnOffset);
}

test "v2 wire type remapping roundtrips" {
    var buf: [64]u8 = undefined;
    const dcid = [_]u8{ 1, 2, 3, 4 };
    const n = try writeLongHeader(buf[0..], .{
        .type = .handshake,
        .version = 0x6B3343CF,
        .dcid = dcid[0..],
        .scid = "",
        .pnLen = 1,
        .protectedPayloadLen = 10,
    });
    // v2 Handshake wire type 3 -> first byte 0b1111_0000.
    try std.testing.expectEqual(@as(u8, 0xF0), buf[0]);

    const res = try parseLongHeader(buf[0..n]);
    try std.testing.expectEqual(LongType.handshake, res.header.type);
    try std.testing.expectEqual(@as(u32, 0x6B3343CF), res.header.version);
}

test "short header roundtrip" {
    var buf: [64]u8 = undefined;
    const dcid = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF } ++ [4]u8{ 1, 2, 3, 4 };
    const n = try writeShortHeader(buf[0..], .{ .keyPhase = true, .dcid = dcid[0..], .pnLen = 3 });
    try std.testing.expectEqual(@as(u8, 0x46), buf[0]); // 0x40 | kp(0x04) | pnLen-1(2)
    try std.testing.expectEqual(@as(usize, 9), n);
    try std.testing.expectEqualSlices(u8, dcid[0..], buf[1..n]);
}

test "truncated headers rejected cleanly at every cut" {
    var buf: [128]u8 = undefined;
    const n = try writeLongHeader(buf[0..], .{
        .type = .initial,
        .version = 0x00000001,
        .dcid = &.{ 1, 2, 3 },
        .scid = &.{},
        .token = "t",
        .pnLen = 1,
        .protectedPayloadLen = 5,
    });
    for (0..n) |cut| {
        try std.testing.expectError(
            HeaderError.Truncated,
            parseLongHeader(buf[0..cut]),
        );
    }
}

test "version negotiation roundtrip and malformed list rejection" {
    var buf: [64]u8 = undefined;
    const versions = [_]u32{ 0x00000001, 0x6B3343CF };
    const n = try writeVersionNegotiation(buf[0..], &.{ 1, 2, 3, 4 }, &.{ 9, 8 }, &versions);
    const vn = try parseVersionNegotiation(buf[0..n]);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, vn.dcid);
    try std.testing.expectEqualSlices(u8, &.{ 9, 8 }, vn.scid);
    try std.testing.expectEqual(@as(usize, 2), vn.versions.len / 4);
    try std.testing.expectEqual(@as(u32, 0x6B3343CF), vn.versionAt(1));

    try std.testing.expectError(HeaderError.InvalidPacket, parseVersionNegotiation(buf[0 .. n - 1]));
}

test "long header CIDs parse without requiring a supported version" {
    var buf: [64]u8 = undefined;
    const n = try writeLongHeader(buf[0..], .{
        .type = .initial,
        .version = 0xDEADBEEF,
        .dcid = &.{ 7, 7, 7 },
        .scid = &.{ 4, 5 },
        .token = "tok",
        .pnLen = 1,
        .protectedPayloadLen = 8,
    });
    const cids = try parseLongHeaderCids(buf[0..n]);
    try std.testing.expectEqual(@as(u32, 0xDEADBEEF), cids.version);
    try std.testing.expectEqualSlices(u8, &.{ 7, 7, 7 }, cids.dcid);
    try std.testing.expectEqualSlices(u8, &.{ 4, 5 }, cids.scid);
}

/// Parsed QUIC retry packet.
pub const RetryPacket = struct {
    version: u32,
    dcid: []const u8,
    scid: []const u8,
    token: []const u8,
    tag: [16]u8,
    /// Packet bytes excluding the trailing integrity tag.
    withoutTag: []const u8,
};

/// Parses a Retry packet (RFC 9000 Section 17.2.5).
pub fn parseRetry(data: []const u8) HeaderError!RetryPacket {
    if (data.len < 5 + 1 + 1 + 16) return HeaderError.Truncated;
    if (data[0] & 0x80 == 0) return HeaderError.InvalidPacket;
    const version = std.mem.readInt(u32, data[1..5], .big);
    if (!Version.isSupported(version)) return HeaderError.UnsupportedVersion;
    if (LongType.fromWire(version, @truncate((data[0] >> 4) & 0x3)) != .retry) return HeaderError.InvalidPacket;
    var offset: usize = 5;
    const dcidLen: usize = data[offset];
    offset += 1;
    if (dcidLen > 20) return HeaderError.InvalidPacket;
    const dcid = try take(data, &offset, dcidLen);
    if (offset >= data.len) return HeaderError.Truncated;
    const scidLen: usize = data[offset];
    offset += 1;
    if (scidLen > 20) return HeaderError.InvalidPacket;
    const scid = try take(data, &offset, scidLen);
    if (data.len < offset + 16) return HeaderError.Truncated;
    const token = data[offset .. data.len - 16];
    var tag: [16]u8 = undefined;
    @memcpy(&tag, data[data.len - 16 ..][0..16]);
    return .{
        .version = version,
        .dcid = dcid,
        .scid = scid,
        .token = token,
        .tag = tag,
        .withoutTag = data[0 .. data.len - 16],
    };
}

/// Writes a Retry packet without its integrity tag. The caller appends
/// the 16-byte tag computed by `crypto.retryIntegrityTag`.
pub fn writeRetry(buf: []u8, version: u32, dcid: []const u8, scid: []const u8, token: []const u8) HeaderError!usize {
    if (!Version.isSupported(version)) return HeaderError.UnsupportedVersion;
    if (dcid.len > 20 or scid.len > 20) return HeaderError.InvalidPacket;
    if (token.len == 0) return HeaderError.InvalidPacket;
    const needed = 5 + 1 + dcid.len + 1 + scid.len + token.len;
    if (buf.len < needed) return HeaderError.BufferTooSmall;
    // Long header + fixed bit + this version's Retry type bits (v1: 0b11,
    // v2: 0b00 per RFC 9369 Section 3.2). The low nibble is unused.
    buf[0] = 0xC0 | (@as(u8, LongType.retry.wireType(version)) << 4);
    std.mem.writeInt(u32, buf[1..5], version, .big);
    var pos: usize = 5;
    buf[pos] = @intCast(dcid.len);
    pos += 1;
    @memcpy(buf[pos..][0..dcid.len], dcid);
    pos += dcid.len;
    buf[pos] = @intCast(scid.len);
    pos += 1;
    @memcpy(buf[pos..][0..scid.len], scid);
    pos += scid.len;
    @memcpy(buf[pos..][0..token.len], token);
    pos += token.len;
    return pos;
}

test "retry writes the version-specific long header type bits" {
    var buf: [64]u8 = undefined;
    for ([_]u32{ 0x00000001, 0x6B3343CF }) |version| {
        const n = try writeRetry(buf[0..], version, &.{ 1, 2 }, &.{ 3, 4, 5 }, "tok");
        // parseRetry expects the trailing 16-byte integrity tag.
        @memset(buf[n..][0..16], 0);
        const retry = try parseRetry(buf[0 .. n + 16]);
        try std.testing.expectEqual(version, retry.version);
        try std.testing.expectEqualStrings("tok", retry.token);
        try std.testing.expectEqualSlices(u8, &.{ 3, 4, 5 }, retry.scid);
    }
}
test "retry packet parses RFC 9001 Appendix A.4 header and token" {
    const wire = [_]u8{
        0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5,
        0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e,
        0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58,
        0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba,
    };
    const retry = try parseRetry(&wire);
    try std.testing.expectEqual(@as(u32, 1), retry.version);
    try std.testing.expectEqual(@as(usize, 0), retry.dcid.len);
    try std.testing.expectEqualSlices(u8, &.{ 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5 }, retry.scid);
    try std.testing.expectEqualStrings("token", retry.token);
    try std.testing.expectEqual(@as(usize, 20), retry.withoutTag.len);
}
