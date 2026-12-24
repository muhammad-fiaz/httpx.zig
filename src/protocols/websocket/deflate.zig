//! RFC 7692: Compression Extensions for WebSocket (permessage-deflate).
//!
//! Provides negotiation of the "permessage-deflate" extension, raw DEFLATE
//! compression with trailing 0x00 0x00 0xFF 0xFF removal, and bounded
//! decompression with tail reconstruction and decompression bomb defenses.
//!
//! References:
//!   - RFC 7692: Compression Extensions for WebSocket
//!   - RFC 1951: DEFLATE Compressed Data Format Specification

const std = @import("std");
const Allocator = std.mem.Allocator;
const flate = std.compress.flate;
const z = @import("zigantic");

pub const EXTENSION_NAME = "permessage-deflate";
pub const TAIL_TRAILER = [_]u8{ 0x00, 0x00, 0xFF, 0xFF };
pub const DEFAULT_MAX_DECOMPRESSED_SIZE: usize = 16 * 1024 * 1024;

/// WebSocket deflate errors.
pub const DeflateError = error{
    CorruptData,
    DecompressedTooLarge,
    OutOfMemory,
    InvalidExtensionHeader,
};

const PermessageDeflateConfigSchema = z.objectOf(.{
    .clientNoContextTakeover = z.withDefault(z.boolean(.{}), true),
    .serverNoContextTakeover = z.withDefault(z.boolean(.{}), true),
    .clientMaxWindowBits = z.optional(z.integer(u4, .{ .min = 8, .max = 15 })),
    .serverMaxWindowBits = z.optional(z.integer(u4, .{ .min = 8, .max = 15 })),
    .maxDecompressedSize = z.withDefault(z.positiveInt(usize, .{}), DEFAULT_MAX_DECOMPRESSED_SIZE),
}, .{});
/// Per-message deflate negotiation and size limits.
pub const PermessageDeflateConfig = PermessageDeflateConfigSchema.Value;

/// Formats a Sec-WebSocket-Extensions client offer string for permessage-deflate.
pub fn formatOffer(allocator: Allocator, config: PermessageDeflateConfig) ![]u8 {
    var list = std.ArrayList(u8).empty;
    errdefer list.deinit(allocator);

    try list.appendSlice(allocator, EXTENSION_NAME);
    if (config.clientNoContextTakeover) {
        try list.appendSlice(allocator, "; client_no_context_takeover");
    }
    if (config.serverNoContextTakeover) {
        try list.appendSlice(allocator, "; server_no_context_takeover");
    }
    if (config.clientMaxWindowBits) |bits| {
        var buf: [32]u8 = undefined;
        const s = try std.fmt.bufPrint(&buf, "; client_max_window_bits={d}", .{bits});
        try list.appendSlice(allocator, s);
    }
    if (config.serverMaxWindowBits) |bits| {
        var buf: [32]u8 = undefined;
        const s = try std.fmt.bufPrint(&buf, "; server_max_window_bits={d}", .{bits});
        try list.appendSlice(allocator, s);
    }
    return list.toOwnedSlice(allocator);
}

const ParsedParam = struct {
    key: []const u8,
    hasValue: bool,
    value: []const u8,
};

fn parseParam(raw: []const u8) ?ParsedParam {
    const param = std.mem.trim(u8, raw, " \t");
    if (param.len == 0) return null;
    const eqIdx = std.mem.indexOfScalar(u8, param, '=');
    if (eqIdx) |idx| {
        const key = std.mem.trim(u8, param[0..idx], " \t");
        const rawValue = std.mem.trim(u8, param[idx + 1 ..], " \t");
        const unquoted = if (rawValue.len >= 2 and rawValue[0] == '"' and rawValue[rawValue.len - 1] == '"') rawValue[1 .. rawValue.len - 1] else rawValue;
        return .{ .key = key, .hasValue = true, .value = unquoted };
    }
    return .{ .key = param, .hasValue = false, .value = "" };
}

fn parseWindowBits(value: []const u8) ?u4 {
    if (value.len == 0) return null;
    for (value) |c| if (!std.ascii.isDigit(c)) return null;
    const bits = std.fmt.parseInt(u8, value, 10) catch return null;
    if (bits < 8 or bits > 15) return null;
    return @intCast(bits);
}

/// Returns true when an offer contains a permessage-deflate offer that the
/// server's fixed policy can accept. The server always replies with both
/// `client_no_context_takeover` and `server_no_context_takeover` and uses the
/// full 32 KiB window, so offers that require a smaller window, unknown
/// parameters, or malformed parameters are declined.
pub fn acceptOffer(headerValue: []const u8) bool {
    var entries = std.mem.splitScalar(u8, headerValue, ',');
    while (entries.next()) |rawEntry| {
        const entry = std.mem.trim(u8, rawEntry, " \t");
        if (entry.len == 0) continue;
        var tokens = std.mem.splitScalar(u8, entry, ';');
        const extName = std.mem.trim(u8, tokens.next() orelse "", " \t");
        if (!std.ascii.eqlIgnoreCase(extName, EXTENSION_NAME)) continue;

        var seenClientNo = false;
        var seenServerNo = false;
        var seenClientWindow = false;
        var seenServerWindow = false;
        var valid = true;
        while (tokens.next()) |rawParam| {
            const param = parseParam(rawParam) orelse {
                valid = false;
                break;
            };
            if (std.ascii.eqlIgnoreCase(param.key, "client_no_context_takeover")) {
                if (seenClientNo or param.hasValue) valid = false;
                seenClientNo = true;
            } else if (std.ascii.eqlIgnoreCase(param.key, "server_no_context_takeover")) {
                if (seenServerNo or param.hasValue) valid = false;
                seenServerNo = true;
            } else if (std.ascii.eqlIgnoreCase(param.key, "client_max_window_bits")) {
                if (seenClientWindow) valid = false;
                seenClientWindow = true;
                if (param.hasValue) {
                    const bits = parseWindowBits(param.value) orelse {
                        valid = false;
                        continue;
                    };
                    if (bits != 15) valid = false;
                }
            } else if (std.ascii.eqlIgnoreCase(param.key, "server_max_window_bits")) {
                if (seenServerWindow or !param.hasValue) valid = false;
                seenServerWindow = true;
                if (param.hasValue) {
                    const bits = parseWindowBits(param.value) orelse {
                        valid = false;
                        continue;
                    };
                    if (bits != 15) valid = false;
                }
            } else {
                valid = false;
            }
            if (!valid) break;
        }
        if (valid) return true;
    }
    return false;
}

/// Parses a negotiated Sec-WebSocket-Extensions header and returns the
/// permessage-deflate configuration. Invalid, duplicate, or unknown
/// parameters reject that extension offer.
pub fn parseNegotiatedExtension(headerValue: []const u8) ?PermessageDeflateConfig {
    var entries = std.mem.splitScalar(u8, headerValue, ',');
    while (entries.next()) |rawEntry| {
        const entry = std.mem.trim(u8, rawEntry, " \t\r\n");
        if (entry.len == 0) continue;

        var tokens = std.mem.splitScalar(u8, entry, ';');
        const extName = std.mem.trim(u8, tokens.next() orelse "", " \t");
        if (!std.ascii.eqlIgnoreCase(extName, EXTENSION_NAME)) continue;

        var cfg = PermessageDeflateConfig{
            .clientNoContextTakeover = false,
            .serverNoContextTakeover = false,
        };
        var seenClientNo = false;
        var seenServerNo = false;
        var seenClientWindow = false;
        var seenServerWindow = false;
        var valid = true;
        while (tokens.next()) |rawParam| {
            const param = parseParam(rawParam) orelse {
                valid = false;
                break;
            };
            if (std.ascii.eqlIgnoreCase(param.key, "client_no_context_takeover")) {
                if (seenClientNo or param.hasValue) valid = false;
                seenClientNo = true;
                cfg.clientNoContextTakeover = true;
            } else if (std.ascii.eqlIgnoreCase(param.key, "server_no_context_takeover")) {
                if (seenServerNo or param.hasValue) valid = false;
                seenServerNo = true;
                cfg.serverNoContextTakeover = true;
            } else if (std.ascii.eqlIgnoreCase(param.key, "client_max_window_bits")) {
                if (seenClientWindow or !param.hasValue) {
                    valid = false;
                } else {
                    seenClientWindow = true;
                    cfg.clientMaxWindowBits = parseWindowBits(param.value) orelse {
                        valid = false;
                        continue;
                    };
                }
            } else if (std.ascii.eqlIgnoreCase(param.key, "server_max_window_bits")) {
                if (seenServerWindow or !param.hasValue) {
                    valid = false;
                } else {
                    seenServerWindow = true;
                    cfg.serverMaxWindowBits = parseWindowBits(param.value) orelse {
                        valid = false;
                        continue;
                    };
                }
            } else {
                valid = false;
            }
            if (!valid) break;
        }
        if (valid) return cfg;
    }
    return null;
}

/// Compresses a message payload according to RFC 7692:
/// raw DEFLATE with the trailing 0x00 0x00 0xFF 0xFF octets stripped.
pub fn compressMessage(allocator: Allocator, data: []const u8) DeflateError![]u8 {
    const initialCapacity = std.math.add(usize, data.len, 64) catch return DeflateError.OutOfMemory;
    var output = std.Io.Writer.Allocating.initCapacity(allocator, initialCapacity) catch
        return DeflateError.OutOfMemory;
    defer output.deinit();

    const history = allocator.alloc(u8, flate.max_window_len * 2) catch return DeflateError.OutOfMemory;
    defer allocator.free(history);

    var compressor = flate.Compress.init(
        &output.writer,
        history,
        .raw,
        .default,
    ) catch return DeflateError.CorruptData;

    compressor.writer.writeAll(data) catch return DeflateError.CorruptData;
    flate.Compress.finish(&compressor) catch return DeflateError.CorruptData;

    const compressed = output.toOwnedSlice() catch return DeflateError.OutOfMemory;

    // RFC 7692 Section 7.2.1: Strip the 4 octets 0x00 0x00 0xFF 0xFF from the end
    if (compressed.len >= 4 and std.mem.endsWith(u8, compressed, &TAIL_TRAILER)) {
        const strippedLen = compressed.len - 4;
        const result = allocator.alloc(u8, strippedLen) catch {
            allocator.free(compressed);
            return DeflateError.OutOfMemory;
        };
        @memcpy(result, compressed[0..strippedLen]);
        allocator.free(compressed);
        return result;
    }

    return compressed;
}

/// Decompresses an RFC 7692 message payload:
/// appends the 0x00 0x00 0xFF 0xFF trailer and decodes raw DEFLATE, bounded by maxSize.
pub fn decompressMessage(allocator: Allocator, data: []const u8, maxSize: usize) DeflateError![]u8 {
    // Reconstruct input with the trailing 0x00 0x00 0xFF 0xFF
    const totalInputLen = std.math.add(usize, data.len, 4) catch return DeflateError.OutOfMemory;
    const inputWithTail = allocator.alloc(u8, totalInputLen) catch return DeflateError.OutOfMemory;
    defer allocator.free(inputWithTail);

    @memcpy(inputWithTail[0..data.len], data);
    @memcpy(inputWithTail[data.len..], &TAIL_TRAILER);

    var inReader = std.Io.Reader.fixed(inputWithTail);
    const window = allocator.alloc(u8, flate.max_window_len) catch return DeflateError.OutOfMemory;
    defer allocator.free(window);

    var decomp = flate.Decompress.init(&inReader, .raw, window);
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    var buf: [4096]u8 = undefined;
    while (true) {
        const n = decomp.reader.readSliceShort(&buf) catch return DeflateError.CorruptData;
        if (n == 0) break;
        const newLen = std.math.add(usize, out.items.len, n) catch return DeflateError.DecompressedTooLarge;
        if (newLen > maxSize) return DeflateError.DecompressedTooLarge;
        out.appendSlice(allocator, buf[0..n]) catch return DeflateError.OutOfMemory;
    }

    return out.toOwnedSlice(allocator) catch return DeflateError.OutOfMemory;
}

// Tests

test "offer formatting and parsing" {
    const a = std.testing.allocator;
    const cfg = PermessageDeflateConfig{
        .clientNoContextTakeover = true,
        .serverNoContextTakeover = true,
        .clientMaxWindowBits = 15,
    };

    const offer = try formatOffer(a, cfg);
    defer a.free(offer);

    const parsed = parseNegotiatedExtension(offer);
    try std.testing.expect(parsed != null);
    try std.testing.expect(parsed.?.clientNoContextTakeover);
    try std.testing.expect(parsed.?.serverNoContextTakeover);
    try std.testing.expectEqual(@as(?u4, 15), parsed.?.clientMaxWindowBits);
}

test "offer parsing accepts parameters and rejects unsafe constraints" {
    try std.testing.expect(acceptOffer("permessage-deflate; client_max_window_bits"));
    try std.testing.expect(acceptOffer("permessage-deflate; client_max_window_bits=15; server_no_context_takeover"));
    try std.testing.expect(!acceptOffer("permessage-deflate; client_max_window_bits=10"));
    try std.testing.expect(!acceptOffer("permessage-deflate; server_max_window_bits=10"));
    try std.testing.expect(!acceptOffer("permessage-deflate; unknown_param"));
    try std.testing.expect(!acceptOffer("x-other, permessage-deflate; client_no_context_takeover=1"));
    try std.testing.expect(acceptOffer("x-other, permessage-deflate; client_max_window_bits"));
    // Empty parameters, trailing separators, and empty list entries are malformed.
    try std.testing.expect(!acceptOffer("permessage-deflate;;client_no_context_takeover"));
    try std.testing.expect(!acceptOffer("permessage-deflate; client_no_context_takeover;"));
    try std.testing.expect(!acceptOffer("permessage-deflate; ; server_no_context_takeover"));
}

test "negotiated extension parser rejects malformed parameters" {
    const parsed = parseNegotiatedExtension("permessage-deflate; server_no_context_takeover; client_no_context_takeover") orelse return error.TestUnexpectedResult;
    try std.testing.expect(parsed.serverNoContextTakeover);
    try std.testing.expect(parsed.clientNoContextTakeover);
    try std.testing.expect(parsed.clientMaxWindowBits == null);

    try std.testing.expect(parseNegotiatedExtension("permessage-deflate; server_no_context_takeover=1") == null);
    try std.testing.expect(parseNegotiatedExtension("permessage-deflate; client_max_window_bits") == null);
    try std.testing.expect(parseNegotiatedExtension("permessage-deflate; client_max_window_bits=7") == null);
    try std.testing.expect(parseNegotiatedExtension("permessage-deflate; unknown=1") == null);
    try std.testing.expect(parseNegotiatedExtension("permessage-deflate; server_no_context_takeover; server_no_context_takeover") == null);
    try std.testing.expect(parseNegotiatedExtension("permessage-deflate; server_no_context_takeover;") == null);
    try std.testing.expect(parseNegotiatedExtension("permessage-deflate;;server_no_context_takeover") == null);
}

test "compress and decompress roundtrip with trailer strip and reconstruction" {
    const a = std.testing.allocator;
    const original = "The quick brown fox jumps over the lazy dog. Repetition repetition repetition repetition!";

    const compressed = try compressMessage(a, original);
    defer a.free(compressed);

    // Verify trailing 0x00 0x00 0xFF 0xFF was stripped
    if (compressed.len >= 4) {
        try std.testing.expect(!std.mem.endsWith(u8, compressed, &TAIL_TRAILER));
    }

    const decompressed = try decompressMessage(a, compressed, DEFAULT_MAX_DECOMPRESSED_SIZE);
    defer a.free(decompressed);

    try std.testing.expectEqualStrings(original, decompressed);
}

test "decompression bomb bounds enforcement" {
    const a = std.testing.allocator;
    const largeOriginal: [4000]u8 = @splat('A');

    const compressed = try compressMessage(a, &largeOriginal);
    defer a.free(compressed);

    // Decompression with bound smaller than original must fail with DecompressedTooLarge
    try std.testing.expectError(DeflateError.DecompressedTooLarge, decompressMessage(a, compressed, 200));

    // Decompression with sufficient bound succeeds
    const decompressed = try decompressMessage(a, compressed, 5000);
    defer a.free(decompressed);
    try std.testing.expectEqualSlices(u8, &largeOriginal, decompressed);
}
