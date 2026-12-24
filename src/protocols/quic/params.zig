//! QUIC transport parameters (RFC 9000 section 18), including encoding
//! order and validation rules.
//!
//! Wire: sequence of {varint id, varint length, opaque value}. Absent
//! numeric parameters take their defaults; presence-sensitive CIDs are
//! handled explicitly by the connection layer.

const std = @import("std");
const z = @import("zigantic");
const Allocator = std.mem.Allocator;
const varint = @import("varint.zig");

/// QUIC transport parameter errors.
pub const Error = error{
    Truncated,
    InvalidParameter,
    DuplicateParameter,
    OutOfMemory,
    BufferTooSmall,
};

/// QUIC transport parameter identifiers.
pub const ParamId = enum(u64) {
    /// Original destination connection ID.
    originalDestinationConnectionId = 0x00,
    /// Maximum idle timeout.
    maxIdleTimeout = 0x01,
    /// Stateless reset token.
    statelessResetToken = 0x02,
    /// Maximum UDP payload size.
    maxUdpPayloadSize = 0x03,
    /// Initial maximum data.
    initialMaxData = 0x04,
    /// Initial maximum stream data for locally initiated bidirectional streams.
    initialMaxStreamDataBidiLocal = 0x05,
    /// Initial maximum stream data for remotely initiated bidirectional streams.
    initialMaxStreamDataBidiRemote = 0x06,
    /// Initial maximum stream data for unidirectional streams.
    initialMaxStreamDataUni = 0x07,
    /// Initial maximum bidirectional streams.
    initialMaxStreamsBidi = 0x08,
    /// Initial maximum unidirectional streams.
    initialMaxStreamsUni = 0x09,
    /// ACK delay exponent.
    ackDelayExponent = 0x0A,
    /// Maximum acknowledgement delay.
    maxAckDelay = 0x0B,
    /// Disable active connection migration.
    disableActiveMigration = 0x0C,
    /// Active connection ID limit.
    activeConnectionIdLimit = 0x0E,
    /// Initial source connection ID.
    initialSourceConnectionId = 0x0F,
    /// Retry source connection ID.
    retrySourceConnectionId = 0x10,
    /// Unknown transport parameter.
    _,
};

/// Validation schema for `Params`.
const ParamsSchema = z.objectOf(.{
    .maxIdleMs = z.withDefault(z.integer(u64, .{}), 0), // 0 = disabled
    .maxUdpPayloadSize = z.withDefault(z.integer(u64, .{ .min = 1200, .max = 65527 }), 65527),
    .initialMaxData = z.withDefault(z.integer(u64, .{}), 0),
    .initialMaxStreamDataBidiLocal = z.withDefault(z.integer(u64, .{}), 0),
    .initialMaxStreamDataBidiRemote = z.withDefault(z.integer(u64, .{}), 0),
    .initialMaxStreamDataUni = z.withDefault(z.integer(u64, .{}), 0),
    .initialMaxStreamsBidi = z.withDefault(z.integer(u64, .{}), 0),
    .initialMaxStreamsUni = z.withDefault(z.integer(u64, .{}), 0),
    .ackDelayExponent = z.withDefault(z.integer(u64, .{ .max = 20 }), 3),
    .maxAckMs = z.withDefault(z.integer(u64, .{}), 25),
    .disableActiveMigration = z.withDefault(z.boolean(.{}), false),
    .activeConnectionIdLimit = z.withDefault(z.integer(u64, .{ .min = 2 }), 2),
}, .{});
/// Numeric parameter set with RFC defaults for absent entries.
pub const Params = ParamsSchema.Value;

fn putParam(out: *std.ArrayList(u8), gpa: Allocator, id: u64, valueBytes: []const u8) !void {
    try putV(out, gpa, id);
    try putV(out, gpa, valueBytes.len);
    try out.appendSlice(gpa, valueBytes);
}

inline fn putV(out: *std.ArrayList(u8), gpa: Allocator, v: u64) !void {
    var tmp: [8]u8 = undefined;
    const n = varint.encode(tmp[0..], v) catch return error.BufferTooSmall;
    try out.appendSlice(gpa, tmp[0..n]);
}

/// Encodes a numeric transport parameter.
///
/// RFC 9000 Section 18.2 encodes every numeric transport parameter value as
/// a variable-length integer, and the value's length is the length of that
/// varint. A fixed-width integer is not a valid encoding: peers that check
/// the canonical varint length reject the whole parameter block with
/// TRANSPORT_PARAMETER_ERROR.
fn putVarintParam(out: *std.ArrayList(u8), gpa: Allocator, id: u64, v: u64) !void {
    var tmp: [8]u8 = undefined;
    const n = varint.encode(tmp[0..], v) catch return error.BufferTooSmall;
    try putParam(out, gpa, id, tmp[0..n]);
}

/// Encodes the numeric parameter set (CIDs appended separately by the
/// connection layer since they carry raw bytes).
pub fn encode(out: *std.ArrayList(u8), gpa: Allocator, p: Params) !void {
    if (p.maxUdpPayloadSize < 1200 or p.maxUdpPayloadSize > 65527) return Error.InvalidParameter;
    if (p.ackDelayExponent > 20 or p.maxAckMs >= (1 << 14)) return Error.InvalidParameter;
    if (p.activeConnectionIdLimit < 2) return Error.InvalidParameter;
    // Only emit non-default values where the spec allows omission.
    if (p.maxIdleMs != 0)
        try putVarintParam(out, gpa, @backingInt(ParamId.maxIdleTimeout), p.maxIdleMs);
    try putVarintParam(out, gpa, @backingInt(ParamId.maxUdpPayloadSize), p.maxUdpPayloadSize);
    if (p.initialMaxData != 0)
        try putVarintParam(out, gpa, @backingInt(ParamId.initialMaxData), p.initialMaxData);
    if (p.initialMaxStreamDataBidiLocal != 0)
        try putVarintParam(out, gpa, @backingInt(ParamId.initialMaxStreamDataBidiLocal), p.initialMaxStreamDataBidiLocal);
    if (p.initialMaxStreamDataBidiRemote != 0)
        try putVarintParam(out, gpa, @backingInt(ParamId.initialMaxStreamDataBidiRemote), p.initialMaxStreamDataBidiRemote);
    if (p.initialMaxStreamDataUni != 0)
        try putVarintParam(out, gpa, @backingInt(ParamId.initialMaxStreamDataUni), p.initialMaxStreamDataUni);
    if (p.initialMaxStreamsBidi != 0)
        try putVarintParam(out, gpa, @backingInt(ParamId.initialMaxStreamsBidi), p.initialMaxStreamsBidi);
    if (p.initialMaxStreamsUni != 0)
        try putVarintParam(out, gpa, @backingInt(ParamId.initialMaxStreamsUni), p.initialMaxStreamsUni);
    if (p.ackDelayExponent != 3)
        try putVarintParam(out, gpa, @backingInt(ParamId.ackDelayExponent), p.ackDelayExponent);
    if (p.maxAckMs != 25)
        try putVarintParam(out, gpa, @backingInt(ParamId.maxAckDelay), p.maxAckMs);
    if (p.disableActiveMigration)
        try putParam(out, gpa, @backingInt(ParamId.disableActiveMigration), &.{});
    if (p.activeConnectionIdLimit != 2)
        try putVarintParam(out, gpa, @backingInt(ParamId.activeConnectionIdLimit), p.activeConnectionIdLimit);
}

fn dv(data: []const u8, pos: *usize) Error!u64 {
    return varint.decode(data, pos) catch |e| switch (e) {
        else => Error.Truncated,
    };
}

/// Decodes and validates the numeric parameter set. Unknown IDs ignored;
/// duplicate known IDs rejected.
pub fn decode(data: []const u8) Error!Params {
    var p: Params = .{};
    var seen = std.StaticBitSet(17).empty;
    var pos: usize = 0;

    while (pos < data.len) {
        const idRaw = try dv(data, &pos);
        const lenRaw = try dv(data, &pos);
        const len = std.math.cast(usize, lenRaw) orelse return Error.InvalidParameter;
        if (pos > data.len or len > data.len - pos) return Error.Truncated;

        const id: ParamId = @fromBackingInt(@intCast(idRaw));
        if (@backingInt(id) < 17) {
            if (seen.isSet(@intCast(@backingInt(id)))) return Error.DuplicateParameter;
            seen.set(@intCast(@backingInt(id)));
        }

        switch (id) {
            .originalDestinationConnectionId, .initialSourceConnectionId, .retrySourceConnectionId => {
                if (len > 20) return Error.InvalidParameter;
            },
            .statelessResetToken => {
                if (len != 16) return Error.InvalidParameter;
            },
            .disableActiveMigration => {
                if (len != 0) return Error.InvalidParameter;
            },
            .maxIdleTimeout, .maxUdpPayloadSize, .initialMaxData, .initialMaxStreamDataBidiLocal, .initialMaxStreamDataBidiRemote, .initialMaxStreamDataUni, .initialMaxStreamsBidi, .initialMaxStreamsUni, .ackDelayExponent, .maxAckDelay, .activeConnectionIdLimit => {
                // A varint is 1, 2, 4, or 8 bytes long.
                if (len != 1 and len != 2 and len != 4 and len != 8) return Error.InvalidParameter;
            },
            else => {},
        }

        const valueBe: u64 = switch (id) {
            .originalDestinationConnectionId, .initialSourceConnectionId, .retrySourceConnectionId, .statelessResetToken => 0,
            .maxIdleTimeout, .maxUdpPayloadSize, .initialMaxData, .initialMaxStreamDataBidiLocal, .initialMaxStreamDataBidiRemote, .initialMaxStreamDataUni, .initialMaxStreamsBidi, .initialMaxStreamsUni, .ackDelayExponent, .maxAckDelay, .activeConnectionIdLimit => blk: {
                // Numeric values are QUIC varints (RFC 9000 Section 18.2);
                // the encoded length must match the varint exactly.
                var vpos: usize = 0;
                const v = varint.decode(data[pos..][0..len], &vpos) catch
                    return Error.InvalidParameter;
                if (vpos != len) return Error.InvalidParameter;
                break :blk v;
            },
            // Unknown parameters are ignored (RFC 9000 Section 18.1), and
            // their payload is not necessarily a varint.
            else => 0,
        };

        switch (id) {
            .disableActiveMigration => p.disableActiveMigration = true,
            .maxIdleTimeout => p.maxIdleMs = valueBe,
            .maxUdpPayloadSize => {
                if (valueBe < 1200) return Error.InvalidParameter;
                p.maxUdpPayloadSize = valueBe;
            },
            .initialMaxData => p.initialMaxData = valueBe,
            .initialMaxStreamDataBidiLocal => p.initialMaxStreamDataBidiLocal = valueBe,
            .initialMaxStreamDataBidiRemote => p.initialMaxStreamDataBidiRemote = valueBe,
            .initialMaxStreamDataUni => p.initialMaxStreamDataUni = valueBe,
            .initialMaxStreamsBidi => p.initialMaxStreamsBidi = valueBe,
            .initialMaxStreamsUni => p.initialMaxStreamsUni = valueBe,
            .ackDelayExponent => {
                if (valueBe > 20) return Error.InvalidParameter;
                p.ackDelayExponent = valueBe;
            },
            .maxAckDelay => {
                if (valueBe >= 1 << 14) return Error.InvalidParameter;
                p.maxAckMs = valueBe;
            },
            .activeConnectionIdLimit => {
                if (valueBe < 2) return Error.InvalidParameter;
                p.activeConnectionIdLimit = valueBe;
            },
            else => {}, // unknown / CID-carrying handled by connection
        }
        pos += len;
    }
    return p;
}

/// Validation schema for `CidParams`.
const CidParamsSchema = z.objectOf(.{
    .originalDestinationConnectionId = z.optional(z.string(.{})),
    .initialSourceConnectionId = z.optional(z.string(.{})),
    .retrySourceConnectionId = z.optional(z.string(.{})),
    .statelessResetToken = z.optional(z.string(.{})),
}, .{});
/// Byte-carrying transport parameters (connection IDs and tokens),
/// borrowed from the block. Absent entries are null.
pub const CidParams = CidParamsSchema.Value;

/// Extracts the byte-carrying parameters, validating lengths and
/// duplicates. Unknown IDs are skipped; numeric validation stays in
/// `decode` (call both on the same block).
pub fn parseCidParams(data: []const u8) Error!CidParams {
    var out: CidParams = .{};
    var seenOdcid = false;
    var seenIscid = false;
    var seenRscid = false;
    var seenSrt = false;
    var pos: usize = 0;
    while (pos < data.len) {
        const id = try dv(data, &pos);
        const lenRaw = try dv(data, &pos);
        const len = std.math.cast(usize, lenRaw) orelse return Error.InvalidParameter;
        if (pos > data.len or len > data.len - pos) return Error.Truncated;
        const value = data[pos..][0..len];
        pos += len;
        switch (id) {
            0x00 => {
                if (seenOdcid or len > 20) return Error.InvalidParameter;
                seenOdcid = true;
                out.originalDestinationConnectionId = value;
            },
            0x0F => {
                if (seenIscid or len > 20) return Error.InvalidParameter;
                seenIscid = true;
                out.initialSourceConnectionId = value;
            },
            0x10 => {
                if (seenRscid or len > 20) return Error.InvalidParameter;
                seenRscid = true;
                out.retrySourceConnectionId = value;
            },
            0x02 => {
                if (seenSrt or len != 16) return Error.InvalidParameter;
                seenSrt = true;
                out.statelessResetToken = value;
            },
            else => {},
        }
    }
    return out;
}

// Tests

test "encode/decode roundtrip preserves values" {
    var list = std.ArrayList(u8).empty;
    defer list.deinit(std.testing.allocator);

    try encode(&list, std.testing.allocator, .{
        .maxIdleMs = 30_000,
        .initialMaxData = 1 << 20,
        .initialMaxStreamsBidi = 128,
        .ackDelayExponent = 5,
        .maxAckMs = 40,
        .activeConnectionIdLimit = 8,
    });

    const got = try decode(list.items);
    try std.testing.expectEqual(@as(u64, 30_000), got.maxIdleMs);
    try std.testing.expectEqual(@as(u64, 1 << 20), got.initialMaxData);
    try std.testing.expectEqual(@as(u64, 128), got.initialMaxStreamsBidi);
    try std.testing.expectEqual(@as(u64, 5), got.ackDelayExponent);
    try std.testing.expectEqual(@as(u64, 40), got.maxAckMs);
    try std.testing.expectEqual(@as(u64, 8), got.activeConnectionIdLimit);
}

test "disable active migration is an empty presence parameter" {
    var list = std.ArrayList(u8).empty;
    defer list.deinit(std.testing.allocator);
    try encode(&list, std.testing.allocator, .{ .disableActiveMigration = true });
    try std.testing.expect(std.mem.indexOf(u8, list.items, &.{ 0x0C, 0x00 }) != null);
    try std.testing.expect((try decode(list.items)).disableActiveMigration);

    var invalid = std.ArrayList(u8).empty;
    defer invalid.deinit(std.testing.allocator);
    try putParam(&invalid, std.testing.allocator, 0x0C, &.{0});
    try std.testing.expectError(Error.InvalidParameter, decode(invalid.items));
}

test "empty encoding yields all defaults" {
    var list = std.ArrayList(u8).empty;
    defer list.deinit(std.testing.allocator);
    try encode(&list, std.testing.allocator, .{});
    const got = try decode(list.items);
    try std.testing.expectEqual(@as(u64, 65527), got.maxUdpPayloadSize);
    try std.testing.expectEqual(@as(u64, 3), got.ackDelayExponent);
    try std.testing.expectEqual(@as(u64, 25), got.maxAckMs);
    try std.testing.expectEqual(@as(u64, 2), got.activeConnectionIdLimit);
}

test "encoder rejects invalid local transport parameters" {
    var list = std.ArrayList(u8).empty;
    defer list.deinit(std.testing.allocator);
    try std.testing.expectError(Error.InvalidParameter, encode(&list, std.testing.allocator, .{ .maxUdpPayloadSize = 1199 }));
    try std.testing.expectError(Error.InvalidParameter, encode(&list, std.testing.allocator, .{ .ackDelayExponent = 21 }));
    try std.testing.expectError(Error.InvalidParameter, encode(&list, std.testing.allocator, .{ .activeConnectionIdLimit = 1 }));
}

test "validation bounds reject hostile values" {
    const mk = struct {
        /// Encodes one numeric parameter with the canonical varint value.
        fn enc(id: u64, v: u64) ![]u8 {
            var list = std.ArrayList(u8).empty;
            errdefer list.deinit(std.testing.allocator);
            try putVarintParam(&list, std.testing.allocator, id, v);
            return list.toOwnedSlice(std.testing.allocator);
        }
    };
    {
        const bad = try mk.enc(@backingInt(ParamId.maxUdpPayloadSize), 1199);
        defer std.testing.allocator.free(bad);
        try std.testing.expectError(Error.InvalidParameter, decode(bad));
    }
    {
        const bad = try mk.enc(@backingInt(ParamId.ackDelayExponent), 21);
        defer std.testing.allocator.free(bad);
        try std.testing.expectError(Error.InvalidParameter, decode(bad));
    }
    {
        const bad = try mk.enc(@backingInt(ParamId.maxAckDelay), 1 << 14);
        defer std.testing.allocator.free(bad);
        try std.testing.expectError(Error.InvalidParameter, decode(bad));
    }
    {
        const bad = try mk.enc(@backingInt(ParamId.activeConnectionIdLimit), 1);
        defer std.testing.allocator.free(bad);
        try std.testing.expectError(Error.InvalidParameter, decode(bad));
    }
}

test "unknown parameters are ignored whatever their payload" {
    // RFC 9000 Section 18.1: unknown transport parameters are ignored, so
    // their payload is not necessarily a varint. A peer that sends a
    // grease parameter must not break the handshake.
    const mk = struct {
        fn param(id: u64, bytes: []const u8) ![]u8 {
            var list = std.ArrayList(u8).empty;
            errdefer list.deinit(std.testing.allocator);
            try putParam(&list, std.testing.allocator, id, bytes);
            return list.toOwnedSlice(std.testing.allocator);
        }
    };
    {
        // A grease parameter with a three-byte payload.
        const grease = try mk.param(0x1a1a2a2a2a2a, &.{ 0xDE, 0xAD, 0xBE });
        defer std.testing.allocator.free(grease);
        const got = try decode(grease);
        try std.testing.expectEqual(@as(u64, 65527), got.maxUdpPayloadSize);
        const cids = try parseCidParams(grease);
        try std.testing.expect(cids.originalDestinationConnectionId == null);
    }
    {
        // An unknown parameter next to a known one: the known one still
        // decodes.
        var list = std.ArrayList(u8).empty;
        defer list.deinit(std.testing.allocator);
        try putParam(&list, std.testing.allocator, 0x1a1a2a2a2a2a, &.{ 0x01, 0x02, 0x03 });
        try putVarintParam(&list, std.testing.allocator, @backingInt(ParamId.maxUdpPayloadSize), 1472);
        const got = try decode(list.items);
        try std.testing.expectEqual(@as(u64, 1472), got.maxUdpPayloadSize);
    }
}

test "numeric values use the canonical varint encoding" {
    // Regression: the values used to be written as fixed-width big-endian
    // integers. RFC 9000 Section 18.2 encodes them as variable-length
    // integers, and peers that validate the varint length reject the whole
    // parameter block with TRANSPORT_PARAMETER_ERROR, which breaks the
    // handshake.
    var list = std.ArrayList(u8).empty;
    defer list.deinit(std.testing.allocator);
    try encode(&list, std.testing.allocator, .{
        .maxIdleMs = 30_000,
        .maxUdpPayloadSize = 1472,
        .initialMaxData = 1 << 20,
        .initialMaxStreamsBidi = 128,
    });

    // id 0x01, length 4, value 30000 as a 4-byte varint.
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x04, 0x80, 0x00, 0x75, 0x30 }, list.items[0..6]);
    // id 0x03, length 2, value 1472 as a 2-byte varint.
    try std.testing.expectEqualSlices(u8, &.{ 0x03, 0x02, 0x45, 0xC0 }, list.items[6..10]);
    // id 0x04, length 4, value 1048576 as a 4-byte varint.
    try std.testing.expectEqualSlices(u8, &.{ 0x04, 0x04, 0x80, 0x10, 0x00, 0x00 }, list.items[10..16]);
    // id 0x08, length 2, value 128 as a 2-byte varint.
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x02, 0x40, 0x80 }, list.items[16..20]);

    // The values survive a round trip.
    const got = try decode(list.items);
    try std.testing.expectEqual(@as(u64, 30_000), got.maxIdleMs);
    try std.testing.expectEqual(@as(u64, 1472), got.maxUdpPayloadSize);
    try std.testing.expectEqual(@as(u64, 1 << 20), got.initialMaxData);
    try std.testing.expectEqual(@as(u64, 128), got.initialMaxStreamsBidi);
}

test "decoder rejects values whose length does not match the varint" {
    // A fixed-width integer is not a valid transport parameter value: the
    // encoded length must equal the length of the varint.
    const mk = struct {
        fn enc(id: u64, bytes: []const u8) ![]u8 {
            var list = std.ArrayList(u8).empty;
            errdefer list.deinit(std.testing.allocator);
            try putParam(&list, std.testing.allocator, id, bytes);
            return list.toOwnedSlice(std.testing.allocator);
        }
    };
    {
        // 30000 written as a fixed 8-byte integer.
        const bad = try mk.enc(@backingInt(ParamId.maxIdleTimeout), &.{ 0, 0, 0, 0, 0, 0, 0x75, 0x30 });
        defer std.testing.allocator.free(bad);
        try std.testing.expectError(Error.InvalidParameter, decode(bad));
    }
    {
        // A 2-byte varint padded to 4 bytes.
        const bad = try mk.enc(@backingInt(ParamId.maxUdpPayloadSize), &.{ 0x45, 0xC0, 0, 0 });
        defer std.testing.allocator.free(bad);
        try std.testing.expectError(Error.InvalidParameter, decode(bad));
    }
    {
        // A zero-length numeric value.
        const bad = try mk.enc(@backingInt(ParamId.initialMaxData), &.{});
        defer std.testing.allocator.free(bad);
        try std.testing.expectError(Error.InvalidParameter, decode(bad));
    }
}
