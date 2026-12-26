//! HTTP/1.0 + HTTP/1.1 message serialization (RFC 9110/9112).
//!
//! All serialization paths validate attacker-influenceable fields
//! (method token, request target, header names/values, status codes,
//! reason phrases) before writing, so response splitting and header
//! injection cannot pass through. Chunked emission supports streaming
//! with optional trailers; bodyless statuses/HEAD never emit a body.
//!
//! References:
//!   - RFC 9110 Section 5.1 — Field Names (token format)
//!   - RFC 9110 Section 5.5 — Field Values
//!   - RFC 9112 Section 3 — Request Line
//!   - RFC 9112 Section 3.2 — Request Target (origin-form, absolute-form)
//!   - RFC 9112 Section 4 — Status Line
//!   - RFC 9112 Section 6.2 — Content-Length
//!   - RFC 9112 Section 7.1 — Chunked Transfer Coding

const std = @import("std");
const Allocator = std.mem.Allocator;
const semantics = @import("semantics.zig");
const headerName = @import("../../../common/http/root.zig").headers.names;
const z = @import("zigantic");
const headersMod = @import("../../../common/http/root.zig").headers;
const statusMod = @import("../../../common/http/root.zig").status;

/// HTTP/1 writer errors.
pub const Error = error{
    OutOfMemory,
    InvalidHeader,
    InvalidMethod,
    InvalidTarget,
    InvalidStatus,
    InvalidReason,
    InvalidOptions,
    UnsupportedForVersion, // e.g. chunked for HTTP/1.0
};

// Validators

/// Upper bound on a field name (and on a method token).
///
/// RFC 9110 Section 5.6.2 defines `token` purely by its grammar,
/// `[a-zA-Z0-9!#$%&'*+-.^_`|~]+`, and sets no length limit; the 32-byte
/// cap this replaces rejected real headers such as
/// `Content-Security-Policy-Report-Only` and
/// `Access-Control-Allow-Private-Network`, both 36 bytes. The bound here
/// is only there to stop an unbounded allocation of a token used as a map
/// key, and matches the field-value ceiling below.
pub const maxTokenLength: usize = 256;

/// Reports whether `s` is a valid HTTP token.
pub fn validToken(s: []const u8) bool {
    if (s.len == 0 or s.len > maxTokenLength) return false;
    for (s) |c| {
        switch (c) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => {},
            else => if (!std.ascii.isAlphanumeric(c)) return false,
        }
    }
    return true;
}

/// Field values: VCHAR/SP/HTAB/obs-text; no CR/LF/NUL (injection-proof).
pub fn validHeaderValue(value: []const u8) bool {
    if (value.len > 8192) return false;
    for (value) |c| {
        const ok = c == '\t' or c == ' ' or (c >= 0x21 and c != 0x7F);
        if (!ok) return false;
    }
    return true;
}

/// The serializer owns transfer framing. Caller headers may provide a
/// matching Content-Length for buffered bodies, but may not override or
/// combine framing mechanisms.
fn validateFramingHeaders(headers: []const Header, chunked: bool, bodyLen: usize, metadataOnly: bool) Error!void {
    var contentLength: ?usize = null;
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "transfer-encoding")) return Error.InvalidHeader;
        if (!std.ascii.eqlIgnoreCase(h.name, "content-length")) continue;
        if (contentLength != null or chunked) return Error.InvalidHeader;
        if (h.value.len == 0) return Error.InvalidHeader;
        for (h.value) |c| if (!std.ascii.isDigit(c)) return Error.InvalidHeader;
        contentLength = std.fmt.parseInt(usize, h.value, 10) catch return Error.InvalidHeader;
    }
    if (contentLength) |declared| {
        if (!metadataOnly and declared != bodyLen) return Error.InvalidHeader;
    }
}

/// Reports whether `code` is a valid HTTP/1 response status code.
pub fn validStatus(code: u16) bool {
    return code >= 100 and code <= 999;
}

fn validReason(reason: []const u8) bool {
    for (reason) |c| {
        // Reason phrase: HTAB / SP / VCHAR / obs-text (no CR/LF).
        const ok = c == '\t' or c == ' ' or (c >= 0x21 and c != 0x7F);
        if (!ok) return false;
    }
    return true;
}

fn appendHeader(out: *std.ArrayList(u8), gpa: Allocator, name: []const u8, value: []const u8) Error!void {
    if (!validToken(name)) return Error.InvalidHeader;
    // No leading/trailing whitespace in emitted value.
    var v = value;
    while (v.len > 0 and (v[0] == ' ' or v[0] == '\t')) v = v[1..];
    while (v.len > 0 and (v[v.len - 1] == ' ' or v[v.len - 1] == '\t')) v = v[0 .. v.len - 1];
    if (!validHeaderValue(v)) return Error.InvalidHeader;
    out.appendSlice(gpa, name) catch return Error.OutOfMemory;
    out.appendSlice(gpa, ": ") catch return Error.OutOfMemory;
    out.appendSlice(gpa, v) catch return Error.OutOfMemory;
    out.appendSlice(gpa, "\r\n") catch return Error.OutOfMemory;
}

pub const HeaderSchema = headersMod.HeaderSchema;
pub const Header = headersMod.Header;

// Requests

const RequestOptionsSchema = z.objectOf(.{
    .minorVersion = z.withDefault(z.integer(u8, .{ .max = 1 }), 1),
    .host = z.withDefault(z.string(.{}), ""),
    .headers = z.withDefault(z.array(HeaderSchema, .{}), &.{}),
    .connection = z.withDefault(z.string(.{}), ""),
    .chunked = z.withDefault(z.boolean(.{}), false),
    .streamingBody = z.withDefault(z.boolean(.{}), false),
}, .{});
/// Options for serializing an HTTP/1 request.
pub const RequestOptions = RequestOptionsSchema.Value;

/// Serializes a complete request with a fully buffered body.
pub fn buildRequest(
    allocator: Allocator,
    method: []const u8,
    target: []const u8,
    body: ?[]const u8,
    opts: RequestOptions,
) Error![]u8 {
    if (!validToken(method)) return Error.InvalidMethod;
    {
        var scratch: [1024]u8 = undefined;
        const issue = z.checkFirst(RequestOptionsSchema, opts, &scratch, .{}) catch
            return Error.InvalidOptions;
        if (issue != null) return Error.InvalidOptions;
    }

    const bodyLen = if (body) |bytes| bytes.len else 0;
    try validateFramingHeaders(opts.headers, opts.chunked, bodyLen, opts.streamingBody);

    const targetForm = @import("semantics.zig").classifyTarget(method, target) orelse
        return Error.InvalidTarget;

    // HTTP/1.1 requires exactly one Host field. `opts.host` is a shorthand
    // that emits that field; accepting another Host in `headers` would
    // serialize an ambiguous authority. When callers provide headers
    // directly, permit that single Host as the required authority.
    var hostHeaders: usize = 0;
    var hostValue: []const u8 = opts.host;
    for (opts.headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "host")) continue;
        hostHeaders += 1;
        hostValue = h.value;
        if (!semantics.validAuthority(h.value)) return Error.InvalidHeader;
    }
    if (hostHeaders > 1 or (opts.host.len > 0 and hostHeaders != 0)) return Error.InvalidHeader;
    if (opts.minorVersion == 1 and opts.host.len == 0 and hostHeaders != 1) return Error.InvalidHeader;
    if (opts.host.len > 0 and !semantics.validAuthority(opts.host)) return Error.InvalidHeader;
    if (targetForm == .absolute) {
        const uriMod = @import("../../../common/http/root.zig").uri;
        const parseMod = @import("../../../common/root.zig").parse;
        const uri = uriMod.parse(target) catch return Error.InvalidTarget;
        if (uri.userinfo.len != 0) return Error.InvalidTarget;
        if (hostValue.len > 0) {
            const hostAuth = parseMod.parseAuthority(hostValue) orelse return Error.InvalidHeader;
            if (!std.ascii.eqlIgnoreCase(hostAuth.host, uri.host)) return Error.InvalidHeader;
            const uriPort = uriMod.effectivePort(&uri);
            const hostPort = hostAuth.port orelse uriMod.defaultPort(uri.scheme);
            if (uriPort != hostPort) return Error.InvalidHeader;
        }
    }

    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    out.appendSlice(allocator, method) catch return Error.OutOfMemory;
    out.append(allocator, ' ') catch return Error.OutOfMemory;
    out.appendSlice(allocator, target) catch return Error.OutOfMemory;
    out.appendSlice(allocator, " HTTP/1.") catch return Error.OutOfMemory;
    out.append(allocator, '0' + @as(u8, @intCast(opts.minorVersion))) catch return Error.OutOfMemory;
    out.appendSlice(allocator, "\r\n") catch return Error.OutOfMemory;

    if (opts.host.len > 0) {
        try appendHeader(&out, allocator, "Host", opts.host);
    }

    for (opts.headers) |h| try appendHeader(&out, allocator, h.name, h.value);

    if (opts.connection.len > 0) {
        try appendHeader(&out, allocator, "Connection", opts.connection);
    }

    const hasBody = bodyLen > 0;
    if (hasBody or opts.chunked or opts.streamingBody) {
        var declared = false;
        for (opts.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "content-length")) declared = true;
        }
        if (opts.chunked) {
            if (opts.minorVersion == 0) return Error.UnsupportedForVersion;
            try appendHeader(&out, allocator, headerName.transferEncoding, "chunked");
        } else if (!declared and !opts.streamingBody) {
            var numBuf: [24]u8 = undefined;
            const n = std.fmt.bufPrint(&numBuf, "{d}", .{body.?.len}) catch return Error.OutOfMemory;
            try appendHeader(&out, allocator, headerName.contentLength, n);
        }
    }

    out.appendSlice(allocator, "\r\n") catch return Error.OutOfMemory;
    if (opts.chunked) {
        if (hasBody) try writeChunk(&out, allocator, body.?);
        if (!opts.streamingBody) try finishChunked(&out, allocator, &.{});
    } else if (hasBody) {
        out.appendSlice(allocator, body.?) catch return Error.OutOfMemory;
    }

    return out.toOwnedSlice(allocator);
}

// Responses

/// Shared HTTP status reason-phrase lookup.
pub const reasonPhrase = statusMod.reasonPhrase;

const ResponseOptionsSchema = z.objectOf(.{
    .minorVersion = z.withDefault(z.integer(u8, .{ .max = 1 }), 1),
    .headers = z.withDefault(z.array(HeaderSchema, .{}), &.{}),
    .connection = z.withDefault(z.string(.{}), ""),
    .chunked = z.withDefault(z.boolean(.{}), false),
    .upgrade = z.withDefault(z.boolean(.{}), false),
}, .{});
/// Options for serializing an HTTP/1 response.
pub const ResponseOptions = ResponseOptionsSchema.Value;

fn writeHead(
    out: *std.ArrayList(u8),
    gpa: Allocator,
    statusLine: []const u8,
    headers: []const Header,
    connection: []const u8,
) Error!void {
    out.appendSlice(gpa, statusLine) catch return Error.OutOfMemory;
    for (headers) |h| try appendHeader(out, gpa, h.name, h.value);
    if (connection.len > 0) try appendHeader(out, gpa, "Connection", connection);
}

fn fmtStatusLine(buf: []u8, minor: u8, code: u16, reason: []const u8) Error![]const u8 {
    if (!validStatus(code)) return Error.InvalidStatus;
    if (!validReason(reason)) return Error.InvalidReason;
    if (reason.len > 0) {
        return std.fmt.bufPrint(buf, "HTTP/1.{d} {d} {s}\r\n", .{ minor, code, reason }) catch Error.OutOfMemory;
    }
    return std.fmt.bufPrint(buf, "HTTP/1.{d} {d}\r\n", .{ minor, code }) catch Error.OutOfMemory;
}

/// Serializes a complete response with buffered body.
/// `methodHead` suppresses the body while preserving metadata framing.
pub fn buildResponse(
    allocator: Allocator,
    statusCode: u16,
    reasonIn: []const u8,
    body: ?[]const u8,
    opts: ResponseOptions,
    methodHead: bool,
) Error![]u8 {
    {
        var scratch: [1024]u8 = undefined;
        const issue = z.checkFirst(ResponseOptionsSchema, opts, &scratch, .{}) catch
            return Error.InvalidOptions;
        if (issue != null) return Error.InvalidOptions;
    }
    const bodyLen = if (body) |bytes| bytes.len else 0;
    const metadataOnly = methodHead or semantics.bodylessStatus(statusCode);
    if (opts.chunked and metadataOnly) return Error.InvalidHeader;
    if ((statusCode < 200 or statusCode == 204) and containsHeader(opts.headers, "content-length")) return Error.InvalidHeader;
    try validateFramingHeaders(opts.headers, opts.chunked, bodyLen, metadataOnly);
    // A 205 response has no content; a zero Content-Length is the only
    // permitted declaration (RFC 9110 Section 15.3.6). A positive length
    // would promise bytes that this serializer never emits.
    if (statusCode == 205) {
        for (opts.headers) |h| {
            if (!std.ascii.eqlIgnoreCase(h.name, "content-length")) continue;
            const declared = std.fmt.parseInt(usize, h.value, 10) catch return Error.InvalidHeader;
            if (declared != 0) return Error.InvalidHeader;
        }
    }

    const reason = if (reasonIn.len > 0) reasonIn else reasonPhrase(statusCode);

    var lineBuf: [64]u8 = undefined;
    const statusLine = try fmtStatusLine(lineBuf[0..], opts.minorVersion, statusCode, reason);

    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try writeHead(&out, allocator, statusLine, opts.headers, opts.connection);

    const noBodyStatus = semantics.bodylessStatus(statusCode);
    const wantsBody = body != null and body.?.len > 0;

    if (noBodyStatus or methodHead or opts.upgrade) {
        // Metadata only: explicit Content-Length allowed when caller
        // supplied it via headers (e.g., HEAD of a GET); nothing auto-added.
        out.appendSlice(allocator, "\r\n") catch return Error.OutOfMemory;

        return out.toOwnedSlice(allocator);
    }

    if (statusCode >= 200) {
        if (opts.chunked) {
            if (opts.minorVersion == 0) return Error.UnsupportedForVersion;
            try appendHeader(&out, allocator, headerName.transferEncoding, "chunked");
        } else {
            var declared = false;
            for (opts.headers) |h| {
                if (std.ascii.eqlIgnoreCase(h.name, "content-length")) declared = true;
            }
            if (!declared) {
                var numBuf: [24]u8 = undefined;
                const n = std.fmt.bufPrint(&numBuf, "{d}", .{if (wantsBody) body.?.len else 0}) catch return Error.OutOfMemory;
                try appendHeader(&out, allocator, headerName.contentLength, n);
            }
        }
    } else {
        // 1xx responses have no body and end at the blank line.
        out.appendSlice(allocator, "\r\n") catch return Error.OutOfMemory;
        return out.toOwnedSlice(allocator);
    }

    out.appendSlice(allocator, "\r\n") catch return Error.OutOfMemory;
    if (opts.chunked) {
        if (wantsBody) try writeChunk(&out, allocator, body.?);
        try finishChunked(&out, allocator, &.{});
    } else if (wantsBody) {
        out.appendSlice(allocator, body.?) catch return Error.OutOfMemory;
    }

    return out.toOwnedSlice(allocator);
}

fn containsHeader(headers: []const Header, name: []const u8) bool {
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return true;
    }
    return false;
}

/// Builds a bare informational response head (100 Continue, 103 Early Hints).
pub fn buildInformational(
    allocator: Allocator,
    statusCode: u16,
    headers: []const Header,
) Error![]u8 {
    if (!semantics.isInformational(statusCode)) return Error.InvalidStatus;
    return buildResponse(allocator, statusCode, "", null, .{ .headers = headers }, false);
}

/// CONNECT 2xx success head: no framing, tunnel begins after blank line.
pub fn buildConnectTunnelHead(
    allocator: Allocator,
    minorVersion: u8,
    statusCode: u16,
    headers: []const Header,
) Error![]u8 {
    if (statusCode < 200 or statusCode >= 300) return Error.InvalidStatus;
    if (containsHeader(headers, "content-length") or containsHeader(headers, "transfer-encoding")) {
        return Error.InvalidHeader;
    }
    var lineBuf: [64]u8 = undefined;
    const line = try fmtStatusLine(lineBuf[0..], minorVersion, statusCode, "");
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try writeHead(&out, allocator, line, headers, "");
    out.appendSlice(allocator, "\r\n") catch return Error.OutOfMemory;
    return out.toOwnedSlice(allocator);
}

// Chunked emission (streaming)

pub const TrailerField = Header;

/// Emits one complete chunk (size line + data + CRLF) into `out`.
pub fn writeChunk(out: *std.ArrayList(u8), gpa: Allocator, data: []const u8) Error!void {
    var sizeBuf: [24]u8 = undefined;
    const hex = std.fmt.bufPrint(&sizeBuf, "{x}\r\n", .{data.len}) catch return Error.OutOfMemory;
    out.appendSlice(gpa, hex) catch return Error.OutOfMemory;
    out.appendSlice(gpa, data) catch return Error.OutOfMemory;
    out.appendSlice(gpa, "\r\n") catch return Error.OutOfMemory;
}

/// Emits the terminating zero chunk plus validated trailers and final CRLF.
pub fn finishChunked(
    out: *std.ArrayList(u8),
    gpa: Allocator,
    trailers: []const TrailerField,
) Error!void {
    // Validate the complete trailer block before appending the terminating
    // chunk. Callers may stream `out` after this returns, so rejected
    // trailers must not leave a silently altered message in the buffer.
    for (trailers) |t| {
        if (!semantics.trailerAllowed(t.name) or !validToken(t.name) or !validHeaderValue(t.value)) {
            return Error.InvalidHeader;
        }
    }
    out.appendSlice(gpa, "0\r\n") catch return Error.OutOfMemory;
    for (trailers) |t| {
        try appendHeader(out, gpa, t.name, t.value);
    }
    out.appendSlice(gpa, "\r\n") catch return Error.OutOfMemory;
}

// Tests

test "request serialization 1.0 vs 1.1" {
    const a = std.testing.allocator;
    const r10 = try buildRequest(a, "GET", "/", null, .{ .minorVersion = 0 });
    defer a.free(r10);
    try std.testing.expect(std.mem.startsWith(u8, r10, "GET / HTTP/1.0\r\n"));
    // No Host auto-required for 1.0.
    try std.testing.expect(std.mem.indexOf(u8, r10, "Host:") == null);

    const r11 = try buildRequest(a, "GET", "/x", null, .{ .host = "ex.com" });
    defer a.free(r11);
    try std.testing.expect(std.mem.indexOf(u8, r11, "Host: ex.com\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, r11, "HTTP/1.1") != null);

    // HTTP/1.1 origin-form without Host must fail loudly.
    try std.testing.expectError(Error.InvalidHeader, buildRequest(a, "GET", "/x", null, .{}));
}

test "request methods and targets validated" {
    const a = std.testing.allocator;
    try std.testing.expectError(Error.InvalidMethod, buildRequest(a, "BAD METHOD", "/", null, .{}));
    try std.testing.expectError(Error.InvalidTarget, buildRequest(a, "GET", "* ", null, .{}));
    // Custom extension method is fine.
    const custom = try buildRequest(a, "PROPFIND", "/", null, .{ .host = "x" });
    defer a.free(custom);
    try std.testing.expect(std.mem.startsWith(u8, custom, "PROPFIND / HTTP/1.1"));
}

test "HTTP/1.1 request emits exactly one Host field" {
    const a = std.testing.allocator;
    const supplied = [_]Header{.{ .name = "hOsT", .value = "example.test" }};
    const req = try buildRequest(a, "GET", "/", null, .{ .headers = &supplied });
    defer a.free(req);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, req, "hOsT: example.test\r\n"));

    const duplicate = [_]Header{.{ .name = "Host", .value = "other.test" }};
    try std.testing.expectError(Error.InvalidHeader, buildRequest(a, "GET", "/", null, .{
        .host = "example.test",
        .headers = &duplicate,
    }));

    const repeated = [_]Header{
        .{ .name = "Host", .value = "one.test" },
        .{ .name = "host", .value = "two.test" },
    };
    try std.testing.expectError(Error.InvalidHeader, buildRequest(a, "GET", "/", null, .{ .headers = &repeated }));

    const malformed = [_]Header{.{ .name = "Host", .value = "example.test:bad" }};
    try std.testing.expectError(Error.InvalidHeader, buildRequest(a, "GET", "/", null, .{ .headers = &malformed }));
    try std.testing.expectError(Error.InvalidHeader, buildRequest(a, "GET", "/", null, .{ .host = "bad host" }));
}

test "request content-length and chunked selection" {
    const a = std.testing.allocator;
    const cl = try buildRequest(a, "POST", "/p", "hello", .{ .host = "x" });
    defer a.free(cl);
    try std.testing.expect(std.mem.indexOf(u8, cl, "Content-Length: 5\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, cl, "\r\n\r\nhello"));

    const te = try buildRequest(a, "POST", "/p", null, .{ .chunked = true, .host = "x" });
    defer a.free(te);
    try std.testing.expect(std.mem.indexOf(u8, te, "Transfer-Encoding: chunked\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, te, "\r\n\r\n0\r\n\r\n"));

    // HTTP/1.0 cannot use chunked.
    try std.testing.expectError(
        Error.UnsupportedForVersion,
        buildRequest(a, "POST", "/p", null, .{ .chunked = true, .minorVersion = 0, .host = "x" }),
    );
}

test "chunked request and response bodies have valid framing" {
    const a = std.testing.allocator;
    const req = try buildRequest(a, "POST", "/p", "hello", .{ .host = "x", .chunked = true });
    defer a.free(req);
    try std.testing.expect(std.mem.endsWith(u8, req, "\r\n\r\n5\r\nhello\r\n0\r\n\r\n"));

    const res = try buildResponse(a, 200, "", "hello", .{ .chunked = true }, false);
    defer a.free(res);
    try std.testing.expect(std.mem.indexOf(u8, res, "Transfer-Encoding: chunked\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, res, "\r\n\r\n5\r\nhello\r\n0\r\n\r\n"));
}

test "serializer rejects conflicting and mismatched framing headers" {
    const a = std.testing.allocator;
    const clTe = [_]Header{
        .{ .name = "Content-Length", .value = "5" },
        .{ .name = "Transfer-Encoding", .value = "chunked" },
    };
    try std.testing.expectError(Error.InvalidHeader, buildRequest(a, "POST", "/", "hello", .{ .host = "x", .headers = &clTe, .chunked = true }));
    try std.testing.expectError(Error.InvalidHeader, buildResponse(a, 200, "", "hello", .{ .headers = &clTe }, false));

    const wrongLength = [_]Header{.{ .name = "Content-Length", .value = "4" }};
    try std.testing.expectError(Error.InvalidHeader, buildRequest(a, "POST", "/", "hello", .{ .host = "x", .headers = &wrongLength }));
    try std.testing.expectError(Error.InvalidHeader, buildResponse(a, 200, "", "hello", .{ .headers = &wrongLength }, false));
    try std.testing.expectError(Error.InvalidHeader, buildResponse(a, 204, "", null, .{ .headers = &wrongLength }, false));
    try std.testing.expectError(Error.InvalidHeader, buildResponse(a, 200, "", "hello", .{ .chunked = true }, true));
}

test "response bodyless statuses and HEAD" {
    const a = std.testing.allocator;
    const b = "ignored";

    const r204 = try buildResponse(a, 204, "", b, .{}, false);
    defer a.free(r204);
    try std.testing.expect(std.mem.endsWith(u8, r204, "\r\n\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, r204, "Content-Length") == null);

    const head = try buildResponse(a, 200, "OK", b, .{}, true);
    defer a.free(head);
    try std.testing.expect(std.mem.endsWith(u8, head, "\r\n\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, head, b) == null); // no body

    const ok200 = try buildResponse(a, 200, "", b, .{}, false);
    defer a.free(ok200);
    try std.testing.expect(std.mem.indexOf(u8, ok200, "Content-Length: 7\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, ok200, "\r\n\r\n" ++ b));
}

test "205 Reset Content never emits a body or a positive length" {
    const a = std.testing.allocator;
    const r205 = try buildResponse(a, 205, "", "ignored", .{}, false);
    defer a.free(r205);
    try std.testing.expect(std.mem.startsWith(u8, r205, "HTTP/1.1 205 Reset Content\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, r205, "\r\n\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, r205, "ignored") == null);
    // No framing header is auto-generated for a bodyless status.
    try std.testing.expect(std.mem.indexOf(u8, r205, "Content-Length") == null);
    try std.testing.expect(std.mem.indexOf(u8, r205, "Transfer-Encoding") == null);

    // Zero is the only accepted explicit declaration.
    const zero = [_]Header{.{ .name = "Content-Length", .value = "0" }};
    const r205zero = try buildResponse(a, 205, "", null, .{ .headers = &zero }, false);
    defer a.free(r205zero);
    try std.testing.expect(std.mem.indexOf(u8, r205zero, "Content-Length: 0\r\n") != null);
    const zeroWithLeadingZeroes = [_]Header{.{ .name = "Content-Length", .value = "00" }};
    const r205paddedZero = try buildResponse(a, 205, "", null, .{ .headers = &zeroWithLeadingZeroes }, false);
    defer a.free(r205paddedZero);
    try std.testing.expect(std.mem.indexOf(u8, r205paddedZero, "Content-Length: 00\r\n") != null);

    const positive = [_]Header{.{ .name = "Content-Length", .value = "1" }};
    try std.testing.expectError(Error.InvalidHeader, buildResponse(a, 205, "", null, .{ .headers = &positive }, false));
    // Chunked framing is likewise forbidden on 205.
    try std.testing.expectError(Error.InvalidHeader, buildResponse(a, 205, "", "x", .{ .chunked = true }, false));
}

test "informational and connect heads" {
    const a = std.testing.allocator;
    const c100 = try buildInformational(a, 100, &.{});
    defer a.free(c100);
    try std.testing.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", c100);

    const hints = [_]Header{.{ .name = "Link", .value = "</style.css>; rel=preload" }};
    const e103 = try buildInformational(a, 103, hints[0..]);
    defer a.free(e103);
    try std.testing.expect(std.mem.indexOf(u8, e103, "103 Early Hints") != null);

    try std.testing.expectError(Error.InvalidStatus, buildInformational(a, 200, &.{}));

    const tun = try buildConnectTunnelHead(a, 1, 200, &.{});
    defer a.free(tun);
    try std.testing.expect(std.mem.startsWith(u8, tun, "HTTP/1.1 200\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, tun, "\r\n\r\n"));
}

test "chunked emission rejects prohibited trailers before termination" {
    const a = std.testing.allocator;
    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);

    try writeChunk(&out, a, "hello ");
    try writeChunk(&out, a, "world");
    const trailers = [_]TrailerField{
        .{ .name = "X-Sum", .value = "10" },
        .{ .name = "Content-Length", .value = "99" }, // filtered
    };
    try std.testing.expectError(Error.InvalidHeader, finishChunked(&out, a, trailers[0..]));
    try std.testing.expectEqualStrings("6\r\nhello \r\n5\r\nworld\r\n", out.items);

    out.clearRetainingCapacity();
    try writeChunk(&out, a, "hello world");
    try finishChunked(&out, a, trailers[0..1]);

    // Valid trailers round-trip through the parser's chunked decoder.
    const p = @import("parser.zig");
    var dec = p.ChunkedDecoder.init(.{});
    var buf: [128]u8 = undefined;
    @memcpy(buf[0..out.items.len], out.items);
    const tail = try dec.decode(buf[0..out.items.len]);
    try std.testing.expect(dec.isDone());
    try std.testing.expectEqual(@as(u64, 11), dec.totalDecoded);
    try std.testing.expectEqual(out.items.len, tail);
}

test "chunked writer rejects malformed trailers without emitting injection" {
    const a = std.testing.allocator;
    const badTrailers = [_]TrailerField{
        .{ .name = "X-Okay", .value = "safe\r\nInjected: yes" },
    };
    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    try std.testing.expectError(Error.InvalidHeader, finishChunked(&out, a, &badTrailers));
    try std.testing.expectEqualStrings("", out.items);
}

test "header injection attempts rejected" {
    const a = std.testing.allocator;
    const evilHeaders = [_]Header{
        .{ .name = "X-Evil", .value = "v\r\nInjected: yes" },
    };
    try std.testing.expectError(Error.InvalidHeader, buildRequest(a, "GET", "/", null, .{ .headers = evilHeaders[0..], .host = "h" }));

    try std.testing.expectError(Error.InvalidTarget, buildRequest(a, "GET", "/a\r\nX: y", null, .{}));
    try std.testing.expectError(Error.InvalidReason, buildResponse(a, 200, "OK\r\nEvil: x", null, .{}, false));
}

test "long but legal field names are accepted" {
    // Issue 47: the previous 32-byte cap rejected these real headers, so a
    // proxy forwarding them failed validation. RFC 9110 Section 5.6.2 puts
    // no length limit on a token.
    const a = std.testing.allocator;
    const longNames = [_][]const u8{
        "Content-Security-Policy-Report-Only",
        "Access-Control-Allow-Private-Network",
        "Access-Control-Expose-Headers",
        "Access-Control-Allow-Credentials",
        "Sec-WebSocket-Accept",
        "X-Forwarded-Proto",
    };
    for (longNames) |name| {
        try std.testing.expect(validToken(name));
        const raw = try buildResponse(a, 200, "OK", "x", .{
            .headers = &.{.{ .name = name, .value = "v" }},
        }, false);
        defer a.free(raw);
        try std.testing.expect(std.mem.indexOf(u8, raw, name) != null);
    }
}

test "field names stay bounded and stay token-shaped" {
    // The bound still exists, so an unbounded token cannot be allocated.
    var tooLong: [maxTokenLength + 1]u8 = undefined;
    @memset(&tooLong, 'a');
    try std.testing.expect(!validToken(&tooLong));

    // Exactly at the bound is still fine.
    var atLimit: [maxTokenLength]u8 = undefined;
    @memset(&atLimit, 'a');
    try std.testing.expect(validToken(&atLimit));

    // And the character grammar is unchanged: separators, whitespace and
    // control characters stay rejected however long the name is.
    try std.testing.expect(!validToken(""));
    try std.testing.expect(!validToken("has space"));
    try std.testing.expect(!validToken("has:colon"));
    try std.testing.expect(!validToken("has\r\nnewline"));
    try std.testing.expect(!validToken("Content-Security-Policy-Report-Only "));
    try std.testing.expect(validToken("X-a_b.c~d!e#f$g%h&i'j*k+l"));
}
