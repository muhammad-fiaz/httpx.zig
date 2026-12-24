//! Shared HTTP content negotiation: `Accept` media ranges and `Accept-Encoding`
//! content codings (RFC 9110 Sections 12.5.1 and 12.5.3).
//!
//! HTTP headers and coding tokens stay in this HTTP module. Compression codecs
//! in `src/compression/` remain independent of HTTP negotiation.

const std = @import("std");
const Allocator = std.mem.Allocator;
const parseMod = @import("../parse.zig");

/// Error set for content-coding token parsing.
pub const EncodingError = error{UnsupportedEncoding};

/// Reports whether an Accept field permits `mediaType`.
///
/// The most specific matching range wins; therefore an explicit `q=0` for a
/// media type overrides a broader wildcard. Malformed ranges and invalid q
/// values do not permit a representation.
pub fn accepts(accept: []const u8, mediaType: []const u8) bool {
    const candidate = splitMediaType(mediaType) orelse return false;
    var best_specificity: u2 = 0;
    var best_quality: i32 = -1;
    var found = false;

    var ranges = std.mem.splitScalar(u8, accept, ',');
    while (ranges.next()) |raw_range| {
        const range = std.mem.trim(u8, raw_range, " \t\r\n");
        var parameters = std.mem.splitScalar(u8, range, ';');
        const raw_type = std.mem.trim(u8, parameters.next() orelse continue, " \t\r\n");
        const parsed = splitMediaType(raw_type) orelse continue;
        const specificity = matchSpecificity(parsed, candidate) orelse continue;

        var range_quality: u16 = 1000;
        var valid_quality = true;
        while (parameters.next()) |parameter| {
            const pair = std.mem.trim(u8, parameter, " \t\r\n");
            const equals = std.mem.indexOfScalar(u8, pair, '=') orelse {
                if (std.ascii.eqlIgnoreCase(pair, "q")) valid_quality = false;
                continue;
            };
            if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, pair[0..equals], " \t"), "q")) continue;
            const value = std.mem.trim(u8, pair[equals + 1 ..], " \t");
            range_quality = parseMediaQuality(value) orelse {
                valid_quality = false;
                break;
            };
            break;
        }
        if (!valid_quality) range_quality = 0;
        if (!found or specificity > best_specificity or (specificity == best_specificity and @as(i32, range_quality) > best_quality)) {
            found = true;
            best_specificity = specificity;
            best_quality = range_quality;
        }
    }
    return found and best_quality > 0;
}

fn parseMediaQuality(value: []const u8) ?u16 {
    if (value.len == 0) return null;
    if (value[0] == '1') {
        if (value.len == 1) return 1000;
        if (value[1] != '.' or value.len > 5) return null;
        for (value[2..]) |digit| if (digit != '0') return null;
        return 1000;
    }
    if (value[0] != '0') return null;
    if (value.len == 1) return 0;
    if (value[1] != '.' or value.len > 5) return null;
    var media_quality: u16 = 0;
    var place: u16 = 100;
    for (value[2..]) |digit| {
        if (!std.ascii.isDigit(digit)) return null;
        media_quality += @as(u16, digit - '0') * place;
        place /= 10;
    }
    return media_quality;
}

const MediaType = struct { major: []const u8, minor: []const u8 };

fn splitMediaType(value: []const u8) ?MediaType {
    const end = std.mem.indexOfScalar(u8, value, ';') orelse value.len;
    const trimmed = std.mem.trim(u8, value[0..end], " \t\r\n");
    const slash = std.mem.indexOfScalar(u8, trimmed, '/') orelse return null;
    if (slash == 0 or slash + 1 >= trimmed.len or std.mem.indexOfScalar(u8, trimmed[slash + 1 ..], '/') != null) return null;
    const major = trimmed[0..slash];
    const minor = trimmed[slash + 1 ..];
    if (!validToken(major) and !std.mem.eql(u8, major, "*")) return null;
    if (!validToken(minor) and !std.mem.eql(u8, minor, "*")) return null;
    if (std.mem.eql(u8, major, "*") and !std.mem.eql(u8, minor, "*")) return null;
    return .{ .major = major, .minor = minor };
}

fn validToken(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |c| {
        if (std.ascii.isAlphanumeric(c)) continue;
        if (std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return false;
    }
    return true;
}

fn matchSpecificity(range: MediaType, candidate: MediaType) ?u2 {
    const major_wild = std.mem.eql(u8, range.major, "*");
    const minor_wild = std.mem.eql(u8, range.minor, "*");
    if (!major_wild and !std.ascii.eqlIgnoreCase(range.major, candidate.major)) return null;
    if (!minor_wild and !std.ascii.eqlIgnoreCase(range.minor, candidate.minor)) return null;
    if (major_wild) return 0;
    if (minor_wild) return 1;
    return 2;
}

/// HTTP content codings supported by the server and client, in preference order.
pub const Encoding = enum {
    /// Zstandard content coding.
    zstd,
    /// Brotli content coding.
    br,
    /// gzip content coding.
    gzip,
    /// DEFLATE content coding.
    deflate,
    /// No content coding.
    identity,
    /// Returns the header token for this content coding.
    pub fn token(self: Encoding) []const u8 {
        return switch (self) {
            .zstd => "zstd",
            .br => "br",
            .gzip => "gzip",
            .deflate => "deflate",
            .identity => "identity",
        };
    }
    /// Parses a content-coding token, returning `null` when unknown.
    /// Accepts legacy `x-gzip` and `x-deflate` aliases case-insensitively.
    pub fn fromToken(tok: []const u8) ?Encoding {
        if (std.ascii.eqlIgnoreCase(tok, "zstd")) return .zstd;
        if (std.ascii.eqlIgnoreCase(tok, "br")) return .br;
        if (std.ascii.eqlIgnoreCase(tok, "gzip") or std.ascii.eqlIgnoreCase(tok, "x-gzip")) return .gzip;
        if (std.ascii.eqlIgnoreCase(tok, "deflate") or std.ascii.eqlIgnoreCase(tok, "x-deflate")) return .deflate;
        if (std.ascii.eqlIgnoreCase(tok, "identity")) return .identity;
        return null;
    }
};

/// One weighted entry from an `Accept-Encoding` header.
pub const ParsedEncoding = struct {
    /// Parsed content-coding token.
    encoding: Encoding,
    /// Quality weight in the range 0.0 to 1.0.
    q: f32 = 1.0,
};

fn parseQuality(text: []const u8) f32 {
    if (text.len == 0) return 0;
    if (text[0] == '0') {
        if (text.len == 1) return 0;
        if (text[1] != '.' or text.len > 5) return 0;
        var numerator: u16 = 0;
        var denominator: f32 = 1;
        for (text[2..]) |digit| {
            if (!std.ascii.isDigit(digit)) return 0;
            numerator = numerator * 10 + (digit - '0');
            denominator *= 10;
        }
        return @as(f32, @floatFromInt(numerator)) / denominator;
    }
    if (text[0] == '1') {
        if (text.len == 1) return 1;
        if (text[1] != '.' or text.len > 5) return 0;
        for (text[2..]) |digit| {
            if (digit != '0') return 0;
        }
        return 1;
    }
    return 0;
}

const encodingCount = @typeInfo(Encoding).@"enum".field_values.len;
const EncodingTag = @typeInfo(Encoding).@"enum".tag_type;

// The q-value weights of one `Accept-Encoding` header, resolved once.
const Weights = struct {
    explicit: [encodingCount]?f32,
    wildcard: ?f32 = null,

    fn parse(headerValue: []const u8) Weights {
        var self: Weights = .{ .explicit = @splat(null) };
        var it = parseMod.TokenListIterator.init(headerValue);
        while (it.next()) |part| {
            var paramIt = parseMod.ParamIterator.init(part);
            const firstParam = paramIt.next() orelse continue;
            const tok = firstParam.key;
            var q: f32 = 1.0;
            while (paramIt.next()) |param| {
                if (parseMod.eqlIgnoreCase(param.key, "q")) q = parseQuality(param.value);
            }
            if (tok.len == 1 and tok[0] == '*') {
                self.wildcard = q;
            } else if (Encoding.fromToken(tok)) |enc| {
                self.explicit[@backingInt(enc)] = q;
            }
        }
        return self;
    }

    fn quality(self: Weights, enc: Encoding) f32 {
        if (self.explicit[@backingInt(enc)]) |q| return q;
        if (enc == .identity) {
            if (self.wildcard) |q| {
                if (q == 0) return 0;
            }
            return 1;
        }
        if (self.wildcard) |q| return q;
        return 0.0;
    }
};

fn preference(e: Encoding) u8 {
    return switch (e) {
        .zstd => 4,
        .br => 3,
        .gzip => 2,
        .deflate => 1,
        .identity => 0,
    };
}

/// Parses an `Accept-Encoding` header value into weighted entries.
///
/// Entries follow header order with duplicate codings collapsed. The `*`
/// wildcard expands in enum order to codings not already named explicitly
/// and never includes `identity`.
pub fn parseAcceptEncoding(allocator: Allocator, headerValue: []const u8) ![]ParsedEncoding {
    const weights = Weights.parse(headerValue);
    var seen: [encodingCount]bool = @splat(false);
    var results = std.ArrayList(ParsedEncoding).empty;
    errdefer results.deinit(allocator);

    var it = parseMod.TokenListIterator.init(headerValue);
    while (it.next()) |part| {
        var paramIt = parseMod.ParamIterator.init(part);
        const firstParam = paramIt.next() orelse continue;
        const tok = firstParam.key;

        if (tok.len == 1 and tok[0] == '*') {
            const q = weights.wildcard orelse continue;
            for (0..encodingCount) |i| {
                const enc: Encoding = @fromBackingInt(@intCast(@as(EncodingTag, @intCast(i))));
                if (enc == .identity or seen[i]) continue;
                if (weights.explicit[i] != null) continue;
                seen[i] = true;
                try results.append(allocator, .{ .encoding = enc, .q = q });
            }
            continue;
        }
        if (Encoding.fromToken(tok)) |enc| {
            if (seen[@backingInt(enc)]) continue;
            seen[@backingInt(enc)] = true;
            try results.append(allocator, .{ .encoding = enc, .q = weights.quality(enc) });
        }
    }
    return results.toOwnedSlice(allocator);
}

/// Picks the highest-weight acceptable coding, breaking ties by server preference.
/// Returns `null` when no supported coding is acceptable.
pub fn negotiate(headerValue: []const u8) ?Encoding {
    const weights = Weights.parse(headerValue);
    var best: ?Encoding = null;
    var bestQ: f32 = 0.0;
    inline for (@typeInfo(Encoding).@"enum".field_values) |fvalue| {
        const enc: Encoding = @fromBackingInt(@intCast(fvalue));
        const q = weights.quality(enc);
        if (q > 0 and (best == null or q > bestQ or (q == bestQ and preference(enc) > preference(best.?)))) {
            best = enc;
            bestQ = q;
        }
    }
    return best;
}

/// Effective quality for `enc` in an `Accept-Encoding` header value.
pub fn quality(headerValue: []const u8, enc: Encoding) f32 {
    return Weights.parse(headerValue).quality(enc);
}

/// Parses a content-coding token, trimming optional HTTP whitespace.
pub fn encodingFromToken(token: []const u8) EncodingError!Encoding {
    return Encoding.fromToken(std.mem.trim(u8, token, " \t")) orelse EncodingError.UnsupportedEncoding;
}

/// Returns the `Accept-Encoding` value advertising supported codings in server preference order.
pub fn acceptEncodingValue() []const u8 {
    return comptime Encoding.zstd.token() ++
        ", " ++ Encoding.br.token() ++
        ", " ++ Encoding.gzip.token() ++
        ", " ++ Encoding.deflate.token();
}

test "Accept matching handles case, wildcards, quality, and specificity" {
    const testing = std.testing;
    try testing.expect(accepts("text/html", "TEXT/HTML; charset=utf-8"));
    try testing.expect(accepts("text/*", "text/html"));
    try testing.expect(accepts("*/*", "application/json"));
    try testing.expect(!accepts("application/json;q=0", "application/json"));
    try testing.expect(!accepts("text/html;q=0, */*;q=1", "text/html"));
    try testing.expect(accepts("text/html;q=0, */*;q=1", "application/json"));
    try testing.expect(!accepts("text/html;q=1.1", "text/html"));
    try testing.expect(!accepts("text/html;q=1e-1", "text/html"));
    try testing.expect(!accepts("text/html;q=0.0001", "text/html"));
    try testing.expect(!accepts("not a media type", "text/html"));
}

test "accept-encoding parse basic and q-values" {
    const a = std.testing.allocator;
    const parsed = try parseAcceptEncoding(a, "gzip, deflate, br");
    defer a.free(parsed);
    try std.testing.expectEqual(@as(usize, 3), parsed.len);
    try std.testing.expectEqual(Encoding.gzip, parsed[0].encoding);
    try std.testing.expectEqual(@as(f32, 1.0), parsed[0].q);

    const weighted = try parseAcceptEncoding(a, "br;q=0.8, gzip;q=0.5, *;q=0.1");
    defer a.free(weighted);
    try std.testing.expectEqual(@as(f32, 0.8), weighted[0].q);
    try std.testing.expectEqual(@as(f32, 0.5), weighted[1].q);
}

test "negotiate prefers zstd and honors rejections and wildcards" {
    try std.testing.expectEqual(@as(?Encoding, .zstd), negotiate("gzip, br, zstd"));
    try std.testing.expectEqual(@as(?Encoding, .br), negotiate("gzip, br"));
    try std.testing.expectEqual(@as(?Encoding, .identity), negotiate("gzip;q=0.9, identity"));
    try std.testing.expectEqual(@as(?Encoding, .gzip), negotiate("gzip;q=0.9, identity;q=0"));
    try std.testing.expectEqual(@as(?Encoding, null), negotiate("gzip;q=0, br;q=0, *;q=0, identity;q=0"));
    try std.testing.expectEqual(@as(?Encoding, .identity), negotiate("gzip;q=bogus"));
    try std.testing.expectEqual(@as(?Encoding, .identity), negotiate("br;q=1.1"));
    try std.testing.expectEqual(@as(?Encoding, .identity), negotiate("*;q=0.4"));
    try std.testing.expectEqual(@as(?Encoding, null), negotiate("*;q=0, identity;q=0"));
    try std.testing.expectEqual(@as(?Encoding, .identity), negotiate("*;q=0.4, zstd;q=0, br;q=0"));
}

test "parse-encoding wildcard excludes identity and keeps header order" {
    const a = std.testing.allocator;
    const parsed = try parseAcceptEncoding(a, "gzip;q=0.5, *;q=0.9, br;q=0.5");
    defer a.free(parsed);
    try std.testing.expectEqual(@as(usize, 4), parsed.len);
    try std.testing.expectEqual(Encoding.gzip, parsed[0].encoding);
    try std.testing.expectEqual(@as(f32, 0.5), parsed[0].q);
    try std.testing.expectEqual(Encoding.zstd, parsed[1].encoding);
    try std.testing.expectEqual(@as(f32, 0.9), parsed[1].q);
    try std.testing.expectEqual(Encoding.deflate, parsed[2].encoding);
    try std.testing.expectEqual(@as(f32, 0.9), parsed[2].q);
    try std.testing.expectEqual(Encoding.br, parsed[3].encoding);
    try std.testing.expectEqual(@as(f32, 0.5), parsed[3].q);
    for (parsed) |entry| try std.testing.expect(entry.encoding != .identity);

    const deduped = try parseAcceptEncoding(a, "br, br, br");
    defer a.free(deduped);
    try std.testing.expectEqual(@as(usize, 1), deduped.len);
    try std.testing.expectEqual(Encoding.br, deduped[0].encoding);
}

test "accept-encoding value is ordered by server preference" {
    try std.testing.expectEqualStrings("zstd, br, gzip, deflate", acceptEncodingValue());
    try std.testing.expectEqual(@as(?Encoding, .zstd), negotiate(acceptEncodingValue()));
}

test "encodingFromToken rejects unsupported codings" {
    try std.testing.expectError(EncodingError.UnsupportedEncoding, encodingFromToken("exi"));
    try std.testing.expectError(EncodingError.UnsupportedEncoding, encodingFromToken("compress"));
    try std.testing.expectError(EncodingError.UnsupportedEncoding, encodingFromToken(""));
    try std.testing.expectEqual(Encoding.br, try encodingFromToken("  BR  "));
    try std.testing.expectEqual(Encoding.gzip, try encodingFromToken("x-gzip"));
}
