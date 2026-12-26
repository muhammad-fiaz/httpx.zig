//! Shared multipart validation and encoding helpers.

const std = @import("std");
const Allocator = std.mem.Allocator;
const parseMod = @import("../../../common/parse.zig");

/// Validates a boundary string per RFC 2046 Section 5.1.1.
pub fn validateBoundary(boundary: []const u8) bool {
    if (boundary.len == 0 or boundary.len > 70) return false;
    for (boundary) |c| {
        if (c >= 128) return false;
        if (!std.ascii.isAlphanumeric(c) and c != '\'' and c != '(' and c != ')' and
            c != '_' and c != '+' and c != '-' and c != ',' and c != '.' and
            c != '/' and c != ':' and c != '=' and c != '?')
            return false;
    }
    return true;
}

/// True when `value` is a valid HTTP token (RFC 7230 token character).
pub const isToken = parseMod.isToken;

/// True when `value` can be written as a quoted-string after escaping `"` and `\`.
pub fn isQuotedStringSafe(value: []const u8) bool {
    for (value) |c| {
        if (c == '\r' or c == '\n' or c == 0) return false;
        if (c < 0x20 and c != '\t') return false;
    }
    return true;
}

/// Writes `value` as a quoted-string, escaping " and \.
pub fn writeQuoted(writer: anytype, value: []const u8) !void {
    try writer.writeByte('"');
    for (value) |c| {
        if (c == '"' or c == '\\') try writer.writeByte('\\');
        try writer.writeByte(c);
    }
    try writer.writeByte('"');
}

/// Writes a header value, rejecting CR/LF/NUL and control characters.
pub fn writeHeaderValue(writer: anytype, value: []const u8) !void {
    if (!isHeaderValueSafe(value)) return error.InvalidHeaderValue;
    try writer.writeAll(value);
}

/// True when `value` is safe to emit inside a header value: printable,
/// tab, and obs-text only (no CR/LF/NUL, no other controls, no DEL).
pub fn isHeaderValueSafe(value: []const u8) bool {
    for (value) |c| {
        if (!parseMod.isFieldValueChar(c)) return false;
    }
    return true;
}

/// RFC 8187 attr-char predicate.
fn isAttrChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or switch (c) {
        '!', '#', '$', '&', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

/// RFC 8187 attr-char percent encoding, backed by `std.Uri.Component.percentEncode`.
pub fn percentEncode(writer: *std.Io.Writer, value: []const u8) !void {
    try std.Uri.Component.percentEncode(writer, value, isAttrChar);
}

/// Decodes RFC 8187 percent-encoded bytes. Incomplete or non-hex escapes
/// return error.InvalidPercentEncoding.
pub fn percentDecode(allocator: Allocator, value: []const u8) ![]u8 {
    return parseMod.percentDecodeStrict(allocator, value, .{});
}

/// Returns a filesystem-safe display name. The result never contains path
/// separators, control characters, or a leading dot.
pub fn safeFilename(allocator: Allocator, suggested: []const u8) ![]u8 {
    var base = suggested;
    if (std.mem.lastIndexOfAny(u8, base, "/\\")) |idx| base = base[idx + 1 ..];

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    for (base) |c| {
        if (c >= 0x20 and c != 0x7f and c != '/' and c != '\\' and c != ':' and c != '*' and
            c != '?' and c != '"' and c != '<' and c != '>' and c != '|')
        {
            try out.append(allocator, c);
        } else {
            try out.append(allocator, '_');
        }
        if (out.items.len >= 200) break;
    }

    while (out.items.len > 0 and (out.items[0] == '.' or out.items[0] == ' ')) {
        _ = out.orderedRemove(0);
    }
    while (out.items.len > 0 and out.items[out.items.len - 1] == ' ') {
        out.items.len -= 1;
    }
    if (out.items.len == 0) try out.appendSlice(allocator, "upload");
    return out.toOwnedSlice(allocator);
}

/// True when `data` contains a line that would be interpreted as the boundary
/// delimiter by a receiving parser.
pub fn hasBoundaryCollision(data: []const u8, boundary: []const u8) bool {
    if (data.len == 0) return false;
    if (std.mem.startsWith(u8, data, "--") and std.mem.startsWith(u8, data[2..], boundary))
        return true;

    var from: usize = 0;
    while (std.mem.indexOfScalarPos(u8, data, from, '\n')) |nl| {
        const line = data[nl + 1 ..];
        if (std.mem.startsWith(u8, line, "--") and
            std.mem.startsWith(u8, line[2..], boundary))
            return true;
        from = nl + 1;
    }
    return false;
}

test "header value validation rejects controls and DEL" {
    try std.testing.expect(isHeaderValueSafe("plain\tvalue"));
    try std.testing.expect(isHeaderValueSafe("obs-\x80-text"));
    try std.testing.expect(!isHeaderValueSafe("bad\x7fvalue"));
    try std.testing.expect(!isHeaderValueSafe("bad\x01value"));

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.InvalidHeaderValue, writeHeaderValue(&out.writer, "bad\r\nvalue"));
    try std.testing.expectEqual(@as(usize, 0), out.written().len);
}

test "percent decoder rejects truncated escapes" {
    try std.testing.expectError(error.InvalidPercentEncoding, percentDecode(std.testing.allocator, "%"));
    try std.testing.expectError(error.InvalidPercentEncoding, percentDecode(std.testing.allocator, "%A"));

    const decoded = try percentDecode(std.testing.allocator, "a%20b");
    defer std.testing.allocator.free(decoded);
    try std.testing.expectEqualStrings("a b", decoded);
}

test "percent encoder uses RFC 8187 attr-char set" {
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try percentEncode(&out.writer, "a b+c/");
    try std.testing.expectEqualStrings("a%20b+c%2F", out.written());
}
