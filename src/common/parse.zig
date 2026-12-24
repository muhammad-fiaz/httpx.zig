//! Shared parsing primitives for HTTP framing, headers, and URIs.
//!
//! Provides zero-copy byte cursors, text scanners, strict numeric parsers,
//! case-insensitive ASCII helpers, URI/header validators, percent-coding,
//! authority parsing, parameter iterators, and HTTP-date conversion.

const std = @import("std");
const z = @import("zigantic");
const Allocator = std.mem.Allocator;

// ASCII and character classification tables

/// Lookup table for RFC 7230 / 9110 token characters:
/// tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." /
///         "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA
pub const TOKEN_CHARS: [256]bool = blk: {
    var table: [256]bool = undefined;
    for (0..256) |i| {
        const c: u8 = @intCast(i);
        const isSpecial = switch (c) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        table[i] = std.ascii.isAlphanumeric(c) or isSpecial;
    }
    break :blk table;
};

/// Lookup table for RFC 3986 unreserved characters:
/// unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"
pub const UNRESERVED_CHARS: [256]bool = blk: {
    var table: [256]bool = undefined;
    for (0..256) |i| {
        const c: u8 = @intCast(i);
        const isPunct = (c == '-' or c == '.' or c == '_' or c == '~');
        table[i] = std.ascii.isAlphanumeric(c) or isPunct;
    }
    break :blk table;
};

/// True if `c` is a valid RFC 7230/9110 token character.
pub inline fn isTokenChar(c: u8) bool {
    return TOKEN_CHARS[c];
}

/// True when `s` is a non-empty RFC 9110 token.
pub inline fn isToken(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (!isTokenChar(c)) return false;
    }
    return true;
}

/// True if `c` may appear in an HTTP field value (RFC 9110 Section 5.5):
/// visible ASCII, SP and HTAB.
pub inline fn isFieldValueChar(c: u8) bool {
    return c == '\t' or (c >= 0x20 and c != 0x7F);
}

/// Validates a complete field value: allowed characters plus no leading or
/// trailing whitespace (RFC 9113 Section 8.2.1).
pub fn isValidFieldValue(value: []const u8) bool {
    if (value.len == 0) return true;
    const first = value[0];
    const last = value[value.len - 1];
    if (first == ' ' or first == '\t' or last == ' ' or last == '\t') return false;
    for (value) |c| {
        if (!isFieldValueChar(c)) return false;
    }
    return true;
}

/// Validates a URI scheme (RFC 3986 Section 3.1):
/// `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`.
pub fn isValidScheme(scheme: []const u8) bool {
    if (scheme.len == 0 or !std.ascii.isAlphabetic(scheme[0])) return false;
    for (scheme[1..]) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '+' and c != '-' and c != '.') return false;
    }
    return true;
}

/// Connection-specific fields that MUST NOT be forwarded between hops
/// (RFC 9110 Section 7.6.1, RFC 9113 Section 8.2.2).
pub fn isConnectionSpecific(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "connection") or
        std.ascii.eqlIgnoreCase(name, "keep-alive") or
        std.ascii.eqlIgnoreCase(name, "proxy-connection") or
        std.ascii.eqlIgnoreCase(name, "transfer-encoding") or
        std.ascii.eqlIgnoreCase(name, "upgrade");
}

/// The "te" field may only carry the value "trailers" (RFC 9110 Section 7.6.2).
/// HTTP/2 compares the value case-insensitively.
pub fn isTeTrailers(value: []const u8) bool {
    return std.ascii.eqlIgnoreCase(value, "trailers");
}

/// True if `c` is an RFC 3986 unreserved character.
pub inline fn isUnreservedChar(c: u8) bool {
    return UNRESERVED_CHARS[c];
}

/// True if `c` is a control character (0x00..0x1F or 0x7F).
pub inline fn isCtl(c: u8) bool {
    return std.ascii.isControl(c);
}

/// True if `c` is an HTTP space or horizontal tab (OWS).
pub inline fn isSpaceOrTab(c: u8) bool {
    return c == ' ' or c == '\t';
}

/// True if `c` is a CR or LF line terminator.
pub inline fn isEol(c: u8) bool {
    return c == '\r' or c == '\n';
}

/// Converts a hex character to its 4-bit nibble value (0..15), or null if invalid.
pub inline fn hexNibble(c: u8) ?u4 {
    const val = std.fmt.charToDigit(c, 16) catch return null;
    return @intCast(val);
}

/// Case-insensitive ASCII equality check.
pub fn eqlIgnoreCase(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

/// Case-insensitive ASCII prefix check.
pub fn startsWithIgnoreCase(haystack: []const u8, prefix: []const u8) bool {
    return std.ascii.startsWithIgnoreCase(haystack, prefix);
}

/// Trims leading and trailing HTTP whitespace (spaces and tabs).
pub inline fn trimOws(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t");
}

// Numeric parsing primitives

/// Parses an unsigned decimal integer strictly from ASCII digits.
///
/// Deliberately stricter than `std.fmt.parseInt`: HTTP field values must be
/// plain digits, while `parseInt` accepts a leading `+`/`-` and `_`
/// separators, both invalid in a `Content-Length` or chunk size.
pub fn parseUint(comptime T: type, s: []const u8) ?T {
    if (s.len == 0) return null;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return null;
    }
    return std.fmt.parseInt(T, s, 10) catch null;
}

/// Parses an exact 3-digit ASCII HTTP status code (100-999), or returns null.
pub inline fn parse3DigitStatus(s: []const u8) ?u16 {
    if (s.len != 3) return null;
    const d0 = s[0];
    const d1 = s[1];
    const d2 = s[2];
    if (d0 == '0' or !std.ascii.isDigit(d0) or !std.ascii.isDigit(d1) or !std.ascii.isDigit(d2)) return null;
    return (@as(u16, d0 - '0') * 100) + (@as(u16, d1 - '0') * 10) + @as(u16, d2 - '0');
}

/// Parses a port number (1..65535).
pub fn parsePort(s: []const u8) ?u16 {
    const p = parseUint(u32, s) orelse return null;
    if (p == 0 or p > 65535) return null;
    return @intCast(p);
}

/// Parses an unsigned integer from ASCII hexadecimal digits (e.g. HTTP chunk sizes).
///
/// Kept strict for the same reason as `parseUint`: `std.fmt.parseUnsigned`
/// accepts `_` separators, which are not valid inside a protocol field.
pub fn parseHexUint(comptime T: type, s: []const u8) ?T {
    if (s.len == 0) return null;
    for (s) |c| {
        if (!std.ascii.isHex(c)) return null;
    }
    return std.fmt.parseInt(T, s, 16) catch null;
}

// Fast method parsing

const Method = @import("http/method.zig").Method;

/// Parses an HTTP method from a slice; alias for `Method.fromString`.
pub const parseMethod = Method.fromString;

// Authority, host, and port parser

const ParsedAuthoritySchema = z.objectOf(.{
    // Hostname, IPv4 string, or inner unbracketed IPv6 literal.
    .host = z.string(.{ .min = 1 }),
    // Explicit port if specified in the authority string.
    .port = z.optional(z.integer(u16, .{})),
    // True when the host was wrapped in IPv6 brackets `[...]`.
    .isIpv6 = z.withDefault(z.boolean(.{}), false),
}, .{});
/// Parsed authority components: host, optional port, and IPv6 bracket flag.
pub const ParsedAuthority = ParsedAuthoritySchema.Value;

/// Parses an authority string ("host", "host:port", "[::1]", "[::1]:port").
/// Returns null if the syntax is malformed (unmatched brackets, invalid port
/// digits, empty host, etc.).
///
/// IPv6 literals must be bracketed. A bare string with multiple colons is not
/// an authority: accepting it would let `http://::1/` (invalid per RFC 3986)
/// reach URL-derived Host and connection fields as if it were a valid host.
pub fn parseAuthority(input: []const u8) ?ParsedAuthority {
    if (input.len == 0) return null;

    if (input[0] == '[') {
        const close = std.mem.indexOfScalar(u8, input, ']') orelse return null;
        if (close < 2) return null; // "[]" minimum invalid
        const inner = input[1..close];
        if (inner.len == 0) return null;
        const after = input[close + 1 ..];
        if (after.len == 0) {
            return .{ .host = inner, .port = null, .isIpv6 = true };
        }
        if (after[0] != ':') return null;
        const portVal = parsePort(after[1..]) orelse return null;
        return .{ .host = inner, .port = portVal, .isIpv6 = true };
    }

    // Bare host or host:port. Multiple colons require brackets.
    if (std.mem.lastIndexOfScalar(u8, input, ':')) |colon| {
        if (std.mem.indexOfScalar(u8, input[0..colon], ':') != null) return null;
        if (colon == 0) return null; // empty host
        const portVal = parsePort(input[colon + 1 ..]) orelse return null;
        return .{ .host = input[0..colon], .port = portVal, .isIpv6 = false };
    }

    return .{ .host = input, .port = null, .isIpv6 = false };
}

// Zero-copy bounded byte cursor

/// Bounds-checked, zero-copy cursor over a byte slice.
pub const ByteCursor = struct {
    /// Backing byte slice.
    data: []const u8,
    /// Current read offset.
    pos: usize = 0,

    /// Creates a cursor positioned at the start of `data`.
    pub fn init(data: []const u8) ByteCursor {
        return .{ .data = data, .pos = 0 };
    }

    /// Returns the number of unread bytes left in the slice.
    pub inline fn remaining(self: *const ByteCursor) usize {
        return self.data.len - self.pos;
    }

    /// True when the cursor has consumed every byte in the slice.
    pub inline fn isEof(self: *const ByteCursor) bool {
        return self.pos >= self.data.len;
    }

    /// Returns the next byte without advancing, or `null` at end of input.
    pub inline fn peekByte(self: *const ByteCursor) ?u8 {
        if (self.pos >= self.data.len) return null;
        return self.data[self.pos];
    }

    /// Consumes and returns the next byte, or `null` at end of input.
    pub inline fn readByte(self: *ByteCursor) ?u8 {
        if (self.pos >= self.data.len) return null;
        const b = self.data[self.pos];
        self.pos += 1;
        return b;
    }

    /// Reads and returns the next `n` bytes, or null when fewer remain.
    pub fn readBytes(self: *ByteCursor, n: usize) ?[]const u8 {
        // Subtract before comparing: `self.pos + n` can wrap for a huge n.
        if (n > self.data.len - self.pos) return null;
        const slice = self.data[self.pos .. self.pos + n];
        self.pos += n;
        return slice;
    }

    /// Reads an integer of type `T` in `endian` order and advances past it, or returns null at EOF.
    pub fn readInt(self: *ByteCursor, comptime T: type, endian: std.builtin.Endian) ?T {
        const size = @sizeOf(T);
        const bytes = self.readBytes(size) orelse return null;
        return std.mem.readInt(T, bytes[0..size], endian);
    }

    /// Reads a big-endian 24-bit unsigned integer and advances three bytes.
    pub fn readU24Big(self: *ByteCursor) ?u24 {
        const bytes = self.readBytes(3) orelse return null;
        return (@as(u24, bytes[0]) << 16) | (@as(u24, bytes[1]) << 8) | bytes[2];
    }

    /// Advances by `n` bytes and returns false without moving when fewer remain.
    pub fn skip(self: *ByteCursor, n: usize) bool {
        if (n > self.data.len - self.pos) return false;
        self.pos += n;
        return true;
    }

    /// Moves the cursor to absolute offset `pos`, returning false when out of range.
    pub fn seek(self: *ByteCursor, pos: usize) bool {
        if (pos > self.data.len) return false;
        self.pos = pos;
        return true;
    }

    /// Returns the bytes from `start` to the current position, or an empty slice when `start` is past it.
    pub fn sliceFrom(self: *const ByteCursor, start: usize) []const u8 {
        const end = @min(self.pos, self.data.len);
        if (start >= end) return "";
        return self.data[start..end];
    }
};

// Delimited token and parameter iterators

/// Iterates over comma-separated values in HTTP headers (RFC 9110 Section 5.6.1).
/// Strips leading and trailing OWS and skips empty entries.
pub const TokenListIterator = struct {
    /// Backing header value.
    data: []const u8,
    /// Current scan offset.
    pos: usize = 0,

    /// Creates an iterator over the comma-separated tokens in `data`.
    pub fn init(data: []const u8) TokenListIterator {
        return .{ .data = data, .pos = 0 };
    }

    /// Returns the next trimmed non-empty token, or null at the end.
    pub fn next(self: *TokenListIterator) ?[]const u8 {
        while (self.pos < self.data.len) {
            const start = self.pos;
            if (std.mem.indexOfScalarPos(u8, self.data, start, ',')) |comma| {
                self.pos = comma + 1;
                const token = trimOws(self.data[start..comma]);
                if (token.len > 0) return token;
            } else {
                self.pos = self.data.len;
                const token = trimOws(self.data[start..]);
                if (token.len > 0) return token;
            }
        }
        return null;
    }
};

/// Checks if a comma-separated header value contains a specific token case-insensitively.
pub fn hasToken(headerVal: []const u8, wanted: []const u8) bool {
    var it = TokenListIterator.init(headerVal);
    while (it.next()) |tok| {
        if (eqlIgnoreCase(tok, wanted)) return true;
    }
    return false;
}

/// A parsed parameter key/value pair.
pub const Param = struct {
    /// Parameter key.
    key: []const u8,
    /// Parameter value with surrounding quotes removed.
    value: []const u8,
};

/// Iterates over semicolon-separated parameters (e.g. `Cookie`, `Set-Cookie`,
/// `Content-Type`, `Content-Disposition`). Unquotes quoted values automatically.
pub const ParamIterator = struct {
    /// Backing parameter list.
    data: []const u8,
    /// Current scan offset.
    pos: usize = 0,

    /// Creates an iterator over the semicolon-separated parameters in `data`.
    pub fn init(data: []const u8) ParamIterator {
        return .{ .data = data, .pos = 0 };
    }

    /// Returns the next key/value parameter, or null at the end.
    pub fn next(self: *ParamIterator) ?Param {
        while (self.pos < self.data.len) {
            const start = self.pos;
            var end = self.data.len;
            var inQuotes = false;

            var i = start;
            while (i < self.data.len) : (i += 1) {
                const c = self.data[i];
                if (c == '"') {
                    inQuotes = !inQuotes;
                } else if (c == ';' and !inQuotes) {
                    end = i;
                    break;
                }
            }

            self.pos = if (end < self.data.len) end + 1 else self.data.len;
            const part = trimOws(self.data[start..end]);
            if (part.len == 0) continue;

            if (std.mem.indexOfScalar(u8, part, '=')) |eq| {
                const k = trimOws(part[0..eq]);
                var v = trimOws(part[eq + 1 ..]);
                if (v.len >= 2 and v[0] == '"' and v[v.len - 1] == '"') {
                    v = v[1 .. v.len - 1];
                }
                return .{ .key = k, .value = v };
            } else {
                return .{ .key = part, .value = "" };
            }
        }
        return null;
    }
};

/// Iterates over `&`-separated query string key/value pairs.
pub const QueryIterator = struct {
    /// Backing query string.
    data: []const u8,
    /// Current scan offset.
    pos: usize = 0,

    /// Creates an iterator over the ampersand-separated pairs in `data`.
    pub fn init(data: []const u8) QueryIterator {
        return .{ .data = data, .pos = 0 };
    }

    /// Returns the next raw query key/value pair, or null at the end.
    pub fn next(self: *QueryIterator) ?Param {
        while (self.pos < self.data.len) {
            const start = self.pos;
            const end = if (std.mem.indexOfScalarPos(u8, self.data, start, '&')) |amp| blk: {
                self.pos = amp + 1;
                break :blk amp;
            } else blk: {
                self.pos = self.data.len;
                break :blk self.data.len;
            };

            const part = self.data[start..end];
            if (part.len == 0) continue;

            if (std.mem.indexOfScalar(u8, part, '=')) |eq| {
                return .{ .key = part[0..eq], .value = part[eq + 1 ..] };
            } else {
                return .{ .key = part, .value = "" };
            }
        }
        return null;
    }
};

/// Looks up a query parameter by key in a raw query string without allocations.
pub fn lookupQuery(query: []const u8, name: []const u8) ?[]const u8 {
    var it = QueryIterator.init(query);
    while (it.next()) |p| {
        if (std.mem.eql(u8, p.key, name)) return p.value;
    }
    return null;
}

// Percent-encoding and percent-decoding

/// Errors reported by percent decoding.
pub const DecodeError = error{
    /// The destination buffer is too small for the decoded output.
    BufferTooSmall,
    /// A percent escape is malformed.
    InvalidEncoding,
};

/// Percent-decodes `input` into `buf` and returns the decoded slice.
/// The decoded length is always at most `input.len`.
///
/// Decodes into a separate buffer and copies malformed escape sequences
/// verbatim, matching the lenient behaviour browsers and proxies apply to
/// request targets. Unlike this function, `std.Uri.percentDecodeInPlace`
/// decodes in place and cannot report an undersized buffer.
pub fn percentDecode(buf: []u8, input: []const u8) DecodeError![]const u8 {
    var out: usize = 0;
    var i: usize = 0;
    while (i < input.len) {
        if (out >= buf.len) return error.BufferTooSmall;
        const c = input[i];
        if (c == '%') {
            if (i + 2 >= input.len) {
                // Trailing incomplete '%' copied verbatim per lenient browser specs
                buf[out] = c;
                out += 1;
                i += 1;
                continue;
            }
            const hi = hexNibble(input[i + 1]);
            const lo = hexNibble(input[i + 2]);
            if (hi != null and lo != null) {
                buf[out] = (@as(u8, hi.?) << 4) | @as(u8, lo.?);
                out += 1;
                i += 3;
            } else {
                buf[out] = c;
                out += 1;
                i += 1;
            }
        } else {
            buf[out] = c;
            out += 1;
            i += 1;
        }
    }
    return buf[0..out];
}

/// Percent-decodes `buf` in-place without heap allocation.
/// Delegates directly to `std.Uri.percentDecodeInPlace`, which leaves
/// malformed escape sequences verbatim.
pub fn percentDecodeInPlace(buf: []u8) []u8 {
    return std.Uri.percentDecodeInPlace(buf);
}

/// Percent-encodes `input` into `buf`, keeping RFC 3986 unreserved characters.
/// Returns `error.BufferTooSmall` when `buf` cannot hold the encoded output.
pub fn percentEncode(buf: []u8, input: []const u8) error{BufferTooSmall}![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    std.Uri.Component.percentEncode(&w, input, isUnreservedStd) catch return error.BufferTooSmall;
    return w.buffered();
}

fn isUnreservedStd(c: u8) bool {
    return isUnreservedChar(c);
}

/// Options for strict percent decoding.
pub const StrictDecodeOptions = struct {
    /// Decode `+` as space, as in application/x-www-form-urlencoded.
    plus_as_space: bool = false,
};

/// Strict percent decoder shared by multipart RFC 8187 parameters and
/// application/x-www-form-urlencoded form values. Rejects incomplete and
/// non-hex escapes instead of copying them verbatim.
pub fn percentDecodeStrict(
    allocator: Allocator,
    input: []const u8,
    options: StrictDecodeOptions,
) (Allocator.Error || error{InvalidPercentEncoding})![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < input.len) {
        const c = input[i];
        if (c == '+' and options.plus_as_space) {
            try out.append(allocator, ' ');
            i += 1;
        } else if (c == '%') {
            if (input.len - i < 3) return error.InvalidPercentEncoding;
            const hi = hexNibble(input[i + 1]) orelse return error.InvalidPercentEncoding;
            const lo = hexNibble(input[i + 2]) orelse return error.InvalidPercentEncoding;
            try out.append(allocator, (@as(u8, hi) << 4) | @as(u8, lo));
            i += 3;
        } else {
            try out.append(allocator, c);
            i += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

/// Returns the exact number of bytes `percentEncode` needs for `input`.
pub fn encodedLength(input: []const u8) usize {
    var len: usize = 0;
    for (input) |c| {
        len += if (isUnreservedChar(c)) 1 else 3;
    }
    return len;
}

/// Percent-encodes `input` into an owned slice sized with `encodedLength`.
pub fn percentEncodeAlloc(allocator: Allocator, input: []const u8) Allocator.Error![]u8 {
    const totalLen = encodedLength(input);
    const out = try allocator.alloc(u8, totalLen);
    errdefer allocator.free(out);
    _ = percentEncode(out, input) catch return Allocator.Error.OutOfMemory;
    return out;
}

// HTTP date parsing (IMF-fixdate, RFC 9110 Section 5.6.7)

const monthNames = [_][]const u8{
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
};

/// Parses an IMF-fixdate string (e.g. "Sun, 06 Nov 1994 08:49:37 GMT") to epoch seconds.
/// Returns null on invalid or malformed format.
///
/// The standard library has no HTTP-date parser: `std.time.epoch` converts
/// epoch days to calendar dates but not the other way round, so both the
/// IMF-fixdate grammar and the civil-to-epoch conversion below are
/// implemented here.
pub fn parseHttpDate(s: []const u8) ?i64 {
    var it = std.mem.tokenizeAny(u8, s, " ,");
    _ = it.next() orelse return null; // Day of week
    const dayS = it.next() orelse return null;
    const monS = it.next() orelse return null;
    const yearS = it.next() orelse return null;
    const timeS = it.next() orelse return null;

    const day = parseUint(u16, dayS) orelse return null;
    var month: ?u4 = null;
    for (monthNames, 0..) |m, i| {
        if (startsWithIgnoreCase(monS, m)) {
            month = @intCast(i + 1);
            break;
        }
    }
    const mon = month orelse return null;
    const year = parseUint(i32, yearS) orelse return null;
    if (year < 0 or year > 9999) return null;

    var tit = std.mem.splitScalar(u8, timeS, ':');
    const hh = parseUint(u8, tit.next() orelse return null) orelse return null;
    const mm = parseUint(u8, tit.next() orelse return null) orelse return null;
    const ss = parseUint(u8, tit.next() orelse return null) orelse return null;

    if (hh >= 24 or mm >= 60 or ss > 60) return null;
    const days = civilDateToDays(year, mon, day) orelse return null;
    return days * 86400 + @as(i64, hh) * 3600 + @as(i64, mm) * 60 + ss;
}

/// Formats epoch seconds as an IMF-fixdate string for `Last-Modified`.
/// Negative times clamp to the epoch; returns an empty slice when `buf` is too small.
pub fn formatHttpDate(buf: []u8, epochSecs: i64) []const u8 {
    const es = std.time.epoch.EpochSeconds{ .secs = @intCast(@max(0, epochSecs)) };
    const day = es.getEpochDay();
    const yearDay = day.calculateYearDay();
    const monthDay = yearDay.calculateMonthDay();
    const ds = es.getDaySeconds();

    const wdNames = [_][]const u8{ "Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed" };
    const wd = wdNames[@intCast(@mod(day.day, 7))];

    return std.fmt.bufPrint(buf, "{s}, {d:0>2} {s} {d} {d:0>2}:{d:0>2}:{d:0>2} GMT", .{
        wd,
        monthDay.day_index + 1,
        monthNames[monthDay.month.numeric() - 1],
        yearDay.year,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
    }) catch buf[0..0];
}

/// Days since the Unix epoch for a valid proleptic-Gregorian civil date.
/// Returns null for years outside 0..9999 or impossible month/day pairs.
pub fn civilDateToDays(year: i32, month: u32, day: u32) ?i64 {
    if (year < 0 or year > 9999) return null;
    if (month < 1 or month > 12 or day < 1 or day > 31) return null;
    const mon: u4 = @intCast(month);
    if (day > daysInMonth(year, mon)) return null;
    return daysFromCivil(year, mon, @intCast(day));
}

fn daysInMonth(year: i32, month: u4) u16 {
    return std.time.epoch.getDaysInMonth(@intCast(year), @fromBackingInt(@intCast(month)));
}

fn daysFromCivil(yIn: i32, m: u4, d: u16) i64 {
    const y: i64 = if (m <= 2) yIn - 1 else yIn;
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const mp: i64 = @mod(@as(i64, m) + 9, 12);
    const doy = @divFloor(153 * mp + 2, 5) + d - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

test "isTokenChar matches RFC 7230" {
    try std.testing.expect(isTokenChar('a'));
    try std.testing.expect(isTokenChar('Z'));
    try std.testing.expect(isTokenChar('0'));
    try std.testing.expect(isTokenChar('-'));
    try std.testing.expect(isTokenChar('_'));
    try std.testing.expect(!isTokenChar(' '));
    try std.testing.expect(!isTokenChar(':'));
    try std.testing.expect(!isTokenChar('('));
    try std.testing.expect(!isTokenChar('\r'));
    try std.testing.expect(!isTokenChar(0));
}

test "field value and scheme validation" {
    // Visible ASCII, SP and HTAB only; no leading/trailing whitespace.
    try std.testing.expect(isValidFieldValue(""));
    try std.testing.expect(isValidFieldValue("plain"));
    try std.testing.expect(isValidFieldValue("with space"));
    try std.testing.expect(isValidFieldValue("with\ttab"));
    try std.testing.expect(!isValidFieldValue(" leading"));
    try std.testing.expect(!isValidFieldValue("trailing "));
    try std.testing.expect(!isValidFieldValue("bad\r\n"));
    try std.testing.expect(!isValidFieldValue("del\x7F"));

    try std.testing.expect(isValidScheme("https"));
    try std.testing.expect(isValidScheme("h2"));
    try std.testing.expect(isValidScheme("a+b-c.d"));
    try std.testing.expect(!isValidScheme(""));
    try std.testing.expect(!isValidScheme("1http"));
    try std.testing.expect(!isValidScheme("ht tp"));
}

test "connection-specific field classification" {
    try std.testing.expect(isConnectionSpecific("connection"));
    try std.testing.expect(isConnectionSpecific("Keep-Alive"));
    try std.testing.expect(isConnectionSpecific("proxy-connection"));
    try std.testing.expect(isConnectionSpecific("transfer-encoding"));
    try std.testing.expect(isConnectionSpecific("upgrade"));
    try std.testing.expect(!isConnectionSpecific("content-length"));
    try std.testing.expect(!isConnectionSpecific("te"));

    try std.testing.expect(isTeTrailers("trailers"));
    try std.testing.expect(isTeTrailers("Trailers"));
    try std.testing.expect(!isTeTrailers("gzip"));
}

test "parseUint and parse3DigitStatus" {
    try std.testing.expectEqual(@as(?u16, 200), parse3DigitStatus("200"));
    try std.testing.expectEqual(@as(?u16, 404), parse3DigitStatus("404"));
    try std.testing.expectEqual(@as(?u16, null), parse3DigitStatus("20a"));
    try std.testing.expectEqual(@as(?u16, null), parse3DigitStatus("20"));
    try std.testing.expectEqual(@as(?u32, 12345), parseUint(u32, "12345"));
    try std.testing.expectEqual(@as(?u16, 8080), parsePort("8080"));
    try std.testing.expectEqual(@as(?u16, null), parsePort("70000"));
    try std.testing.expectEqual(@as(?u64, 0x1A2B), parseHexUint(u64, "1A2B"));

    // std.fmt.parseInt accepts signs and underscores; the HTTP wrappers must
    // reject them before delegating, and std enforces overflow bounds.
    try std.testing.expectEqual(@as(?u32, null), parseUint(u32, "+123"));
    try std.testing.expectEqual(@as(?u32, null), parseUint(u32, "-1"));
    try std.testing.expectEqual(@as(?u32, null), parseUint(u32, "1_000"));
    try std.testing.expectEqual(@as(?u32, null), parseUint(u32, ""));
    try std.testing.expectEqual(@as(?u32, null), parseUint(u32, "4294967296"));
    try std.testing.expectEqual(@as(?u32, std.math.maxInt(u32)), parseUint(u32, "4294967295"));
    try std.testing.expectEqual(@as(?u64, null), parseHexUint(u64, "0x1A"));
    try std.testing.expectEqual(@as(?u64, null), parseHexUint(u64, "1_A"));
    try std.testing.expectEqual(@as(?u64, null), parseHexUint(u64, ""));
    try std.testing.expectEqual(@as(?u8, 0xff), parseHexUint(u8, "FF"));
    try std.testing.expectEqual(@as(?u8, null), parseHexUint(u8, "100"));
    try std.testing.expectEqual(@as(?u4, null), hexNibble('g'));
    try std.testing.expectEqual(@as(?u4, 0x0f), hexNibble('f'));
}

test "parseMethod fast lookup" {
    try std.testing.expectEqual(Method.GET, parseMethod("GET").?);
    try std.testing.expectEqual(Method.POST, parseMethod("POST").?);
    try std.testing.expectEqual(Method.PUT, parseMethod("PUT").?);
    try std.testing.expectEqual(Method.DELETE, parseMethod("DELETE").?);
    try std.testing.expectEqual(Method.HEAD, parseMethod("HEAD").?);
    try std.testing.expectEqual(Method.PATCH, parseMethod("PATCH").?);
    try std.testing.expectEqual(Method.OPTIONS, parseMethod("OPTIONS").?);
    try std.testing.expectEqual(Method.CONNECT, parseMethod("CONNECT").?);
    try std.testing.expectEqual(Method.TRACE, parseMethod("TRACE").?);
    try std.testing.expectEqual(Method.GET, parseMethod("get").?);
    try std.testing.expect(parseMethod("INVALID") == null);
}

test "parseAuthority variations" {
    const a1 = parseAuthority("localhost").?;
    try std.testing.expectEqualStrings("localhost", a1.host);
    try std.testing.expect(a1.port == null);
    try std.testing.expect(!a1.isIpv6);

    const a2 = parseAuthority("example.com:8080").?;
    try std.testing.expectEqualStrings("example.com", a2.host);
    try std.testing.expectEqual(@as(?u16, 8080), a2.port);
    try std.testing.expect(!a2.isIpv6);

    const a3 = parseAuthority("[::1]:8443").?;
    try std.testing.expectEqualStrings("::1", a3.host);
    try std.testing.expectEqual(@as(?u16, 8443), a3.port);
    try std.testing.expect(a3.isIpv6);

    const a4 = parseAuthority("[fe80::1]").?;
    try std.testing.expectEqualStrings("fe80::1", a4.host);
    try std.testing.expect(a4.port == null);
    try std.testing.expect(a4.isIpv6);

    try std.testing.expect(parseAuthority("[::1:bad") == null);
    try std.testing.expect(parseAuthority("host:99999") == null);
}

test "parseAuthority rejects empty hosts and unbracketed IPv6" {
    try std.testing.expect(parseAuthority("") == null);
    try std.testing.expect(parseAuthority(":8080") == null);
    try std.testing.expect(parseAuthority("[]") == null);
    try std.testing.expect(parseAuthority("[]:80") == null);
    try std.testing.expect(parseAuthority("[::1]junk") == null);
    try std.testing.expect(parseAuthority("[::1]:") == null);
    try std.testing.expect(parseAuthority("[::1]:abc") == null);
    // Bare IPv6 has multiple colons and must be bracketed.
    try std.testing.expect(parseAuthority("::1") == null);
    try std.testing.expect(parseAuthority("2001:db8::1") == null);
    // Trailing junk after the port is rejected, not truncated.
    try std.testing.expect(parseAuthority("example.com:80x") == null);
    // A single colon with an empty port is not a valid port.
    try std.testing.expect(parseAuthority("example.com:") == null);
}

test "ByteCursor rejects oversized counts without wrapping" {
    var cursor = ByteCursor.init("abc");
    try std.testing.expect(cursor.readBytes(std.math.maxInt(usize)) == null);
    try std.testing.expect(!cursor.skip(std.math.maxInt(usize)));
    try std.testing.expectEqual(@as(usize, 0), cursor.pos);
    // Ordinary reads still work after the rejected ones.
    try std.testing.expectEqualStrings("ab", cursor.readBytes(2).?);
    try std.testing.expect(cursor.skip(1));
    try std.testing.expect(cursor.isEof());
}

test "ByteCursor reading" {
    const raw = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
    var cursor = ByteCursor.init(&raw);
    try std.testing.expectEqual(@as(usize, 7), cursor.remaining());
    try std.testing.expectEqual(@as(u8, 0x01), cursor.readByte().?);
    try std.testing.expectEqual(@as(u16, 0x0203), cursor.readInt(u16, .big).?);
    try std.testing.expectEqual(@as(u24, 0x040506), cursor.readU24Big().?);
    try std.testing.expectEqual(@as(u8, 0x07), cursor.readByte().?);
    try std.testing.expect(cursor.isEof());
    try std.testing.expect(cursor.readByte() == null);
}

test "TokenListIterator and hasToken" {
    const list = "gzip, deflate, br;q=1.0, zstd";
    var it = TokenListIterator.init(list);
    try std.testing.expectEqualStrings("gzip", it.next().?);
    try std.testing.expectEqualStrings("deflate", it.next().?);
    try std.testing.expectEqualStrings("br;q=1.0", it.next().?);
    try std.testing.expectEqualStrings("zstd", it.next().?);
    try std.testing.expect(it.next() == null);

    try std.testing.expect(hasToken(list, "gzip"));
    try std.testing.expect(hasToken(list, "DEFLATE"));
    try std.testing.expect(hasToken(list, "zstd"));
    try std.testing.expect(!hasToken(list, "compress"));
}

test "ParamIterator semicolon parameters" {
    const cookie = "sessionId=abc123xyz; Path=/api; Secure; HttpOnly; SameSite=Strict";
    var it = ParamIterator.init(cookie);
    const p1 = it.next().?;
    try std.testing.expectEqualStrings("sessionId", p1.key);
    try std.testing.expectEqualStrings("abc123xyz", p1.value);

    const p2 = it.next().?;
    try std.testing.expectEqualStrings("Path", p2.key);
    try std.testing.expectEqualStrings("/api", p2.value);

    const p3 = it.next().?;
    try std.testing.expectEqualStrings("Secure", p3.key);
    try std.testing.expectEqualStrings("", p3.value);

    const p4 = it.next().?;
    try std.testing.expectEqualStrings("HttpOnly", p4.key);
    try std.testing.expectEqualStrings("", p4.value);

    const p5 = it.next().?;
    try std.testing.expectEqualStrings("SameSite", p5.key);
    try std.testing.expectEqualStrings("Strict", p5.value);
    try std.testing.expect(it.next() == null);
}

test "percentDecode and percentEncode" {
    var decBuf: [64]u8 = undefined;
    const decoded = try percentDecode(&decBuf, "Hello%20World%21%2F");
    try std.testing.expectEqualStrings("Hello World!/", decoded);

    var encBuf: [64]u8 = undefined;
    const encoded = try percentEncode(&encBuf, "Hello World!/");
    try std.testing.expectEqualStrings("Hello%20World%21%2F", encoded);

    var inPlace: [16]u8 = undefined;
    @memcpy(inPlace[0..13], "Hello%20World");
    const ipDecoded = percentDecodeInPlace(inPlace[0..13]);
    try std.testing.expectEqualStrings("Hello World", ipDecoded);
}

test "parseHttpDate IMF-fixdate" {
    const s = "Sun, 06 Nov 1994 08:49:37 GMT";
    const ts = parseHttpDate(s);
    try std.testing.expect(ts != null);
    try std.testing.expectEqual(@as(i64, 784111777), ts.?);
    try std.testing.expect(parseHttpDate("invalid date") == null);
}

test "parseHttpDate validates leap years and four-digit years" {
    // std.time.epoch supplies the Gregorian leap-year rules.
    try std.testing.expect(parseHttpDate("Sat, 29 Feb 2000 00:00:00 GMT") != null);
    try std.testing.expect(parseHttpDate("Thu, 29 Feb 1900 00:00:00 GMT") == null);
    try std.testing.expect(parseHttpDate("Fri, 01 Jan 10000 00:00:00 GMT") == null);
}

test "percentEncode uses std.Uri and reports exact-buffer boundaries" {
    var exact: [9]u8 = undefined;
    try std.testing.expectEqualStrings("a%20b%2Fc", try percentEncode(&exact, "a b/c"));
    try std.testing.expectEqual(@as(usize, 9), encodedLength("a b/c"));
    try std.testing.expectError(error.BufferTooSmall, percentEncode(exact[0..8], "a b/c"));
    const allocated = try percentEncodeAlloc(std.testing.allocator, "a b/c");
    defer std.testing.allocator.free(allocated);
    try std.testing.expectEqualStrings("a%20b%2Fc", allocated);
}

test "percentDecodeInPlace delegates to std.Uri and preserves invalid escapes" {
    var buf = "%48e%6c%6C%6f%2".*;
    const decoded = percentDecodeInPlace(&buf);
    try std.testing.expectEqualStrings("Hello%2", decoded);
}

test "strict percent decoder handles plus mode and malformed input" {
    const a = std.testing.allocator;
    const plain = try percentDecodeStrict(a, "a%20b+c", .{});
    defer a.free(plain);
    try std.testing.expectEqualStrings("a b+c", plain);

    const form = try percentDecodeStrict(a, "a%20b+c", .{ .plus_as_space = true });
    defer a.free(form);
    try std.testing.expectEqualStrings("a b c", form);

    try std.testing.expectError(error.InvalidPercentEncoding, percentDecodeStrict(a, "%", .{}));
    try std.testing.expectError(error.InvalidPercentEncoding, percentDecodeStrict(a, "%G0", .{}));
    try std.testing.expectError(error.InvalidPercentEncoding, percentDecodeStrict(a, "%0", .{}));

    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, percentDecodeStrict(failing.allocator(), "a%20b", .{}));
}
