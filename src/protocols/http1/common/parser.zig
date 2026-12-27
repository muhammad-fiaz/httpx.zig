//! HTTP/1.0 + HTTP/1.1 message parsing (RFC 9112).
//!
//! Zero-copy single-pass head parsing modeled on picohttpparser's
//! algorithm: feed arbitrary network chunks into a caller-owned buffer,
//! parse returns consumed length or error.Incomplete. Body framing via
//! Content-Length or an incremental chunked decoder with trailers.
//!
//! Security posture:
//!   * CL+TE together -> error.AmbiguousFraming (request smuggling)
//!   * Transfer-Encoding other than one supported "chunked" coding -> error
//!   * conflicting duplicate Content-Length -> error
//!   * obs-fold (continuation lines) -> error.ObsFold
//!   * whitespace before header colon -> error.MalformedHeaderLine
//!   * control characters anywhere in tokens/values -> error
//!   * all lengths overflow-checked; configurable limits
//!
//! References:
//!   - RFC 9112 Section 2.1 — Request Line (method SP request-target SP HTTP-version)
//!   - RFC 9112 Section 2.2 — Status Line (HTTP-version SP status-code SP reason-phrase)
//!   - RFC 9112 Section 3 — Field Syntax (header fields)
//!   - RFC 9112 Section 5.1 — Message Body (Content-Length)
//!   - RFC 9112 Section 5.3 — Transfer-Encoding (chunked)
//!   - RFC 9112 Section 6.3 — Status Code Rules
//!   - RFC 9112 Section 7.1 — Transfer Encoding (obs-fold rejection)

const std = @import("std");
const Allocator = std.mem.Allocator;
const headerName = @import("../../../common/http/root.zig").headers.names;
const z = @import("zigantic");

/// Error set returned by the head, header-block, framing, and chunked
/// decoder parsers.
pub const ParseError = error{
    /// More input is required to decide the current construct.
    Incomplete,
    /// Request line is not `METHOD SP TARGET SP HTTP/1.x CRLF`.
    MalformedRequestLine,
    /// Status line is not `HTTP/1.x SP 3DIGIT [SP reason] CRLF`.
    MalformedStatusLine,
    /// Header line lacks a colon, has an empty or non-token name,
    /// whitespace before the colon, or a bare control character outside
    /// HTAB.
    MalformedHeaderLine,
    /// Version token is not `HTTP/1.0` or `HTTP/1.1`.
    UnsupportedHttpVersion,
    /// Header block exceeds the configured size cap.
    HeaderTooLarge,
    /// More header fields than the caller's slice holds.
    TooManyHeaders,
    /// Content-Length value is not a decimal literal.
    InvalidContentLength,
    /// Conflicting framing declarations: Content-Length combined with
    /// Transfer-Encoding, differing duplicate Content-Length values,
    /// repeated Transfer-Encoding, or Transfer-Encoding on HTTP/1.0.
    AmbiguousFraming,
    /// Malformed chunk size/extension line, chunk data terminator, or
    /// cumulative body over the configured chunk size cap.
    InvalidChunkSize,
    /// Continuation line (obs-fold) inside a header block.
    ObsFold,
    /// Trailer collection requested but no trailer allocator was supplied.
    MissingTrailerAllocator,
    /// Trailer field name is framing-sensitive.
    InvalidTrailer,
    /// Allocation failure while collecting trailers.
    OutOfMemory,
};

pub const DEFAULT_MAX_HEADER_BYTES: usize = 32 * 1024;
/// Maximum encoded chunk-size and extension line length, including its line ending.
pub const DEFAULT_MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_HEADERS: usize = 128;
pub const MAX_METHOD_LEN: usize = 16;
pub const MAX_TARGET_LEN: usize = 8192;

/// Validation schema for `Options`.
const OptionsSchema = z.objectOf(.{
    .allowLfLineEndings = z.withDefault(z.boolean(.{}), false),
}, .{});
/// Parser options for lenient line ending handling (issue #37).
pub const Options = OptionsSchema.Value;

const parseMod = @import("../../../common/root.zig").parse;
const isCtl = parseMod.isCtl;
const isTokenChar = parseMod.isTokenChar;

/// Finds the next LF starting from `pos`; rejects bare control chars
/// outside CR/LF/HTAB so malformed binary can't scan unbounded.
fn findEol(buf: []const u8, pos: usize) ParseError!usize {
    return findEolWithOptions(buf, pos, .{});
}

fn findEolWithOptions(buf: []const u8, pos: usize, opts: Options) ParseError!usize {
    var i = pos;
    while (i < buf.len) : (i += 1) {
        const c = buf[i];
        if (c == '\r') {
            if (i + 1 >= buf.len) return ParseError.Incomplete;
            if (buf[i + 1] != '\n') return ParseError.MalformedHeaderLine;
            continue;
        }
        if (c == '\n') {
            // In strict mode (allowLfLineEndings == false), line must end in \r\n
            if (!opts.allowLfLineEndings) {
                if (i == pos or buf[i - 1] != '\r') {
                    return ParseError.MalformedHeaderLine;
                }
            }
            return i;
        }
        // Bare control character check (excluding HTAB).
        if (isCtl(c) and c != '\t') return ParseError.MalformedHeaderLine;
    }
    return ParseError.Incomplete;
}

const HeadResultSchema = z.objectOf(.{
    .method = z.withDefault(z.string(.{}), ""),
    .path = z.withDefault(z.string(.{}), ""),
    .statusCode = z.withDefault(z.integer(u16, .{}), 0),
    .reason = z.withDefault(z.string(.{}), ""),
    .minorVersion = z.withDefault(z.integer(u8, .{ .max = 1 }), 1),
    .majorVersion = z.withDefault(z.integer(u8, .{ .max = 1 }), 1),
    // Offset one past the request/status line's LF.
    .headEnd = z.withDefault(z.integer(usize, .{}), 0),
}, .{});
/// Parsed HTTP/1 request or response head.
pub const HeadResult = HeadResultSchema.Value;

/// Parses a request line: METHOD SP TARGET SP HTTP/1.x CRLF.
/// Tolerates multiple SPs between tokens like picohttpparser.
pub fn parseRequestHead(buf: []const u8, opts: Options) ParseError!HeadResult {
    _ = opts;
    var r = HeadResult{};
    var pos: usize = 0;

    // Skip bounded leading empty line(s) (clients sometimes send CRLF after POST).
    const maxLeadingEmptyLines: usize = 8;
    var emptyLines: usize = 0;
    while (pos < buf.len) {
        if (buf[pos] == '\r') {
            if (pos + 1 >= buf.len) return ParseError.Incomplete;
            if (buf[pos + 1] != '\n') break;
            pos += 2;
        } else if (buf[pos] == '\n') {
            pos += 1;
        } else break;
        emptyLines += 1;
        if (emptyLines > maxLeadingEmptyLines) return ParseError.MalformedRequestLine;
    }
    if (pos >= buf.len) return ParseError.Incomplete;

    // Method token.
    var end = pos;
    while (end < buf.len and isTokenChar(buf[end])) end += 1;
    if (end == pos or end > pos + MAX_METHOD_LEN) return ParseError.MalformedRequestLine;
    r.method = buf[pos..end];

    if (end >= buf.len) return ParseError.Incomplete;
    if (buf[end] != ' ') return ParseError.MalformedRequestLine;
    while (end < buf.len and buf[end] == ' ') end += 1;
    if (end >= buf.len) return ParseError.Incomplete;

    // Target: no spaces or controls allowed inside.
    pos = end;
    end = pos;
    while (end < buf.len) {
        const c = buf[end];
        if (c == ' ') break;
        if (isCtl(c)) return ParseError.MalformedRequestLine;
        end += 1;
    }
    if (end == pos or end > pos + MAX_TARGET_LEN) return ParseError.MalformedRequestLine;
    r.path = buf[pos..end];
    if (end >= buf.len) return ParseError.Incomplete;

    while (end < buf.len and buf[end] == ' ') end += 1;

    // Version: exactly HTTP/1.x then CRLF/LF.
    if (buf.len < end + 8) return ParseError.Incomplete;
    if (!std.mem.eql(u8, buf[end..][0..7], "HTTP/1.")) return ParseError.UnsupportedHttpVersion;
    const minor = buf[end + 7];
    if (minor != '0' and minor != '1') return ParseError.UnsupportedHttpVersion;
    r.majorVersion = 1;
    r.minorVersion = minor - '0';
    end += 8;

    if (end >= buf.len) return ParseError.Incomplete;
    if (buf[end] == '\r') {
        end += 1;
        if (end >= buf.len) return ParseError.Incomplete;
        if (buf[end] != '\n') return ParseError.MalformedRequestLine;
        r.headEnd = end + 1;
        return r;
    }
    // Bare LF for request line is always strict (RFC 9112) — even with lenient flag
    return ParseError.MalformedRequestLine;
}

/// Parses response Head.
pub fn parseResponseHead(buf: []const u8, opts: Options) ParseError!HeadResult {
    var r = HeadResult{};
    var pos: usize = 0;

    while (pos < buf.len) {
        if (buf[pos] == '\r') {
            if (pos + 1 >= buf.len) return ParseError.Incomplete;
            if (buf[pos + 1] != '\n') break;
            pos += 2;
        } else if (buf[pos] == '\n') {
            if (!opts.allowLfLineEndings) break;
            pos += 1;
        } else break;
    }
    if (pos >= buf.len) return ParseError.Incomplete;

    if (buf.len < pos + 12) return ParseError.Incomplete;
    if (!std.mem.eql(u8, buf[pos..][0..7], "HTTP/1.")) return ParseError.UnsupportedHttpVersion;
    const minor = buf[pos + 7];
    if (minor != '0' and minor != '1') return ParseError.UnsupportedHttpVersion;
    r.majorVersion = 1;
    r.minorVersion = minor - '0';

    if (buf[pos + 8] != ' ') return ParseError.MalformedStatusLine;

    // Exactly three digits followed by space or EOL.
    const codeStart = pos + 9;
    r.statusCode = parseMod.parse3DigitStatus(buf[codeStart..][0..3]) orelse return ParseError.MalformedStatusLine;
    var end = codeStart + 3;

    if (end < buf.len and buf[end] != '\r' and buf[end] != '\n') {
        if (buf[end] != ' ') return ParseError.MalformedStatusLine;
        // Reason phrase runs to EOL (may contain SP/HTAB only as OWS-ish text).
        const le = findEolWithOptions(buf, end, opts) catch |e| switch (e) {
            ParseError.Incomplete => return ParseError.Incomplete,
            else => return ParseError.MalformedStatusLine,
        };
        var ve = le;
        if (ve > end and buf[ve - 1] == '\r') ve -= 1;
        r.reason = buf[end + 1 .. ve];
        end = le;
    }

    // Consume EOL: CRLF always allowed, bare LF only with flag.
    if (end >= buf.len) return ParseError.Incomplete;
    if (buf[end] == '\r') {
        if (end + 1 >= buf.len) return ParseError.Incomplete;
        if (buf[end + 1] != '\n') return ParseError.MalformedStatusLine;
        r.headEnd = end + 2;
        return r;
    }
    if (buf[end] == '\n') {
        // If previous is \r, this is actually CRLF where findEol returned \n index
        if (end > 0 and buf[end - 1] == '\r') {
            r.headEnd = end + 1;
            return r;
        }
        if (!opts.allowLfLineEndings) return ParseError.MalformedStatusLine;
        r.headEnd = end + 1;
        return r;
    }
    return ParseError.MalformedStatusLine;
}

/// Parsed HTTP/1 header field.
pub const Field = struct {
    name: []const u8,
    value: []const u8,
};

/// Trailer fields that could change message framing or connection semantics
/// are forbidden by RFC 9110/9112 and must never be exposed as ordinary fields.
pub fn trailerFieldAllowed(name: []const u8) bool {
    if (name.len == 0 or name[0] == ':') return false;
    const prohibited = [_][]const u8{
        "transfer-encoding", "content-length", "host",         "trailer",            "te",
        "upgrade",           "connection",     "expect",       "authorization",      "proxy-authorization",
        "cookie",            "set-cookie",     "content-type", "content-encoding",   "content-range",
        "www-authenticate",  "cache-control",  "max-forwards", "proxy-authenticate", "age",
        "expires",           "date",           "location",     "vary",
    };
    for (prohibited) |field| {
        if (std.ascii.eqlIgnoreCase(field, name)) return false;
    }
    return true;
}

/// Header block result result.
pub const HeaderBlockResult = struct { count: usize, end: usize };

/// Parses a header block starting at buf[start..] up to the empty line.
/// Returns field slices (into buf) and the offset past the blank line.
// Rejects: obs-fold continuation lines, whitespace before the colon,
// control chars in names/values, empty names.
/// Parses header Block.
pub fn parseHeaderBlock(buf: []const u8, start: usize, fields: []Field, opts: Options) ParseError!HeaderBlockResult {
    var pos = start;
    var n: usize = 0;

    while (true) {
        if (pos >= buf.len) return ParseError.Incomplete;
        if (pos - start > DEFAULT_MAX_HEADER_BYTES) return ParseError.HeaderTooLarge;
        // End of headers detection (empty line):
        // 1. CRLF empty line: \r\n
        // 2. LF empty line: \n (allowed only if opts.allowLfLineEndings)
        // Lone \r without \n is NOT end-of-headers; it is part of content or malformed line.
        if (buf[pos] == '\r') {
            if (pos + 1 >= buf.len) return ParseError.Incomplete;
            if (buf[pos + 1] == '\n') {
                if (pos + 2 - start > DEFAULT_MAX_HEADER_BYTES) return ParseError.HeaderTooLarge;
                return .{ .count = n, .end = pos + 2 };
            }
            // If lone \r is encountered at the start of a line, it's not a valid blank line.
            return ParseError.MalformedHeaderLine;
        }
        if (buf[pos] == '\n') {
            if (opts.allowLfLineEndings) {
                if (pos + 1 - start > DEFAULT_MAX_HEADER_BYTES) return ParseError.HeaderTooLarge;
                return .{ .count = n, .end = pos + 1 };
            }
            return ParseError.MalformedHeaderLine;
        }

        const lineEnd = findEolWithOptions(buf, pos, opts) catch |err| switch (err) {
            ParseError.Incomplete => {
                if (buf.len - start > DEFAULT_MAX_HEADER_BYTES) return ParseError.HeaderTooLarge;
                return ParseError.Incomplete;
            },
            else => return err,
        };
        if (lineEnd + 1 - start > DEFAULT_MAX_HEADER_BYTES) return ParseError.HeaderTooLarge;
        var valueEnd = lineEnd;
        if (lineEnd > pos and buf[lineEnd - 1] == '\r') valueEnd -= 1;

        // Whitespace before colon is forbidden (RFC 9112 Section 5.1).
        const colon = std.mem.indexOfScalar(u8, buf[pos..valueEnd], ':') orelse {
            // A line starting with SP/HTAB here is obs-fold.
            if (buf[pos] == ' ' or buf[pos] == '\t') return ParseError.ObsFold;
            return ParseError.MalformedHeaderLine;
        };
        if (colon == 0) return ParseError.MalformedHeaderLine;

        // Name must be a clean token with NO surrounding whitespace.
        const name = buf[pos..][0..colon];
        for (name) |ch| {
            if (!isTokenChar(ch)) return ParseError.MalformedHeaderLine;
        }

        // Value: strip leading/trailing SP/HTAB (OWS).
        var vs = pos + colon + 1;
        var ve = valueEnd;
        while (vs < ve and (buf[vs] == ' ' or buf[vs] == '\t')) vs += 1;
        while (ve > vs and (buf[ve - 1] == ' ' or buf[ve - 1] == '\t')) ve -= 1;
        for (buf[vs..ve]) |ch| {
            // Check for control characters (except HTAB).
            if (isCtl(ch) and ch != '\t') return ParseError.MalformedHeaderLine;
        }

        if (name.len > 256) return ParseError.HeaderTooLarge;
        if (colon + (ve - vs) > DEFAULT_MAX_HEADER_BYTES) return ParseError.HeaderTooLarge;

        if (n >= fields.len) return ParseError.TooManyHeaders;
        fields[n] = .{ .name = name, .value = buf[vs..ve] };
        n += 1;
        pos = lineEnd + 1;
    }
}

/// HTTP/1 message framing mode.
pub const Framing = enum { none, contentLength, chunked, tunnel };

const FramingDecisionSchema = z.objectOf(.{
    .framing = z.enumType(Framing, .{}),
    .length = z.withDefault(z.integer(usize, .{}), 0),
}, .{});
/// Chosen HTTP/1 message framing and body length.
pub const FramingDecision = FramingDecisionSchema.Value;

/// Determine body framing per RFC 9112 §6.3 with smuggling defenses.
/// Requests without CL/TE have no body. Responses may be close-delimited
/// (framing=none, length=0, caller decides) except 1xx/204/304 and HEAD.
/// CONNECT 2xx switches to tunnel semantics (pass `connectOk=true`).
pub fn decideFraming(
    fields: []const Field,
    isResponse: bool,
    status: u16,
    requestMethod: []const u8,
) ParseError!FramingDecision {
    return framingFull(fields, .{
        .isResponse = isResponse,
        .status = status,
        .requestMethod = requestMethod,
    });
}

const FramingContextSchema = z.objectOf(.{
    .isResponse = z.withDefault(z.boolean(.{}), false),
    .status = z.withDefault(z.integer(u16, .{}), 0),
    // Request method associated with a response. Only HEAD changes response
    // body framing; method length is insufficient because POST is also 4 bytes.
    .requestMethod = z.withDefault(z.string(.{}), ""),
    // Treat 2xx responses to CONNECT as tunnels.
    .connectOk = z.withDefault(z.boolean(.{}), false),
    // True for HTTP/1.0 where Transfer-Encoding chunked is forbidden (RFC 9112 smuggling).
    .isHttp10 = z.withDefault(z.boolean(.{}), false),
    // Upper bound applied to any declared content length.
    .maxBody = z.withDefault(z.integer(usize, .{}), DEFAULT_MAX_BODY_BYTES),
}, .{});
/// Inputs used to choose HTTP/1 message framing.
pub const FramingContext = FramingContextSchema.Value;

/// Determines message framing from complete header fields and context.
pub fn framingFull(fields: []const Field, ctx: FramingContext) ParseError!FramingDecision {
    var hasCl = false;
    var cl: usize = 0;
    var hasTe = false;

    for (fields) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, headerName.contentLength)) {
            // Digits only; reject "+5", " 5", "5 ", hex, empty.
            const v = parseMod.parseUint(usize, f.value) orelse return ParseError.InvalidContentLength;
            if (hasCl and cl != v) return ParseError.AmbiguousFraming; // differing duplicates
            hasCl = true;
            cl = v;
        } else if (std.ascii.eqlIgnoreCase(f.name, headerName.transferEncoding)) {
            // Only chunked is implemented. Accepting preceding or repeated
            // transfer codings would expose still-encoded bytes to callers.
            if (hasTe or !isChunkedOnly(f.value)) return ParseError.AmbiguousFraming;
            hasTe = true;
        }
    }

    if (hasTe and hasCl) return ParseError.AmbiguousFraming; // classic smuggling vector
    if (hasTe and ctx.isHttp10) return ParseError.AmbiguousFraming; // 1.0 must not use chunked

    // A bodyless response can ignore framing metadata for body consumption,
    // but framing declarations must still be syntactically valid and
    // unambiguous before the connection can be considered reusable.
    if (ctx.isResponse) {
        if (ctx.status < 200 or ctx.status == 204 or ctx.status == 205 or ctx.status == 304) {
            return .{ .framing = .none, .length = 0 };
        }
        // HEAD responses never carry a message body. Content-Length remains
        // representation metadata, but still must be a valid decimal value.
        if (std.ascii.eqlIgnoreCase(ctx.requestMethod, "HEAD")) {
            return .{ .framing = .none, .length = 0 };
        }
        if (ctx.connectOk and ctx.status < 300) {
            return .{ .framing = .tunnel, .length = 0 };
        }
    }

    if (hasCl and cl > ctx.maxBody) return ParseError.InvalidContentLength;
    if (hasTe) return .{ .framing = .chunked, .length = 0 };
    if (hasCl) return .{ .framing = .contentLength, .length = cl };

    // No framing info: read-until-close for responses (caller decides);
    // requests without CL/TE have no body.
    return .{ .framing = .none, .length = 0 };
}

/// True when the only transfer coding is the supported `chunked` coding.
fn isChunkedOnly(value: []const u8) bool {
    return std.ascii.eqlIgnoreCase(std.mem.trim(u8, value, " \t"), "chunked");
}

// Chunked transfer decoding (RFC 9112 section 7.1)

/// Incremental chunked decoder: in-place payload compaction, strict CRLF,
/// safe extension skipping, overflow guards, optional trailer collection.
/// Feed raw bytes; decoded payload compacts toward buffer start. On success
/// returns the offset of the first byte AFTER the terminating blank line
/// (pipelined tail), or error.Incomplete while more input is needed.
pub const ChunkedDecoder = struct {
    /// `extBws` accepts optional bad-whitespace between the size and a
    /// chunk extension. It only permits `;` (start of extension) or the
    /// line terminator, so `5 garbage` is rejected instead of being
    /// silently treated as an extension (RFC 9112 Section 7.1).
    pub const State = enum { size, sizeCr, extBws, ext, extCr, data, dataCr, dataLf, trailer, done };

    state: State = .size,
    /// Remaining in chunk. Defaults to `0`.
    remainingInChunk: u64 = 0,
    sizeAcc: u64 = 0,
    sizeDigits: usize = 0,
    chunkLineBytes: usize = 0,

    /// Maximum chunk size. Defaults to `DEFAULT_MAX_BODY_BYTES`.
    maxChunkSize: u64 = DEFAULT_MAX_BODY_BYTES,

    /// Total bytes of raw chunk overhead (framing/CRLF/extensions).
    totalOverhead: u64 = 0,
    /// Total bytes fed into the decoder.
    totalRead: u64 = 0,

    /// Accept bare LF as a chunk-line or chunk-data delimiter. Disabled by
    /// default; use only when the surrounding HTTP parser is configured for
    /// lenient LF line endings.
    allowLfLineEndings: bool = false,

    /// Optional sink for trailer fields. Field slices point into the most
    /// recent input buffer and are valid only until it is reused.
    /// When set, `trailerAllocator` must be set too (ArrayList is unmanaged).
    trailers: ?*std.ArrayList(Field) = null,
    trailerAllocator: ?Allocator = null,
    trailersSeen: usize = 0,

    totalDecoded: u64 = 0,

    /// Set when `InvalidChunkSize` is returned because a configured size limit
    /// was exceeded (rather than malformed chunk framing).
    limitExceeded: bool = false,

    /// Raw bytes consumed from the most recent decode() input. On
    /// error.Incomplete the caller drops this prefix, appends new data,
    /// and calls again (phrDecodeChunked-style).
    rawConsumed: usize = 0,

    /// Payload bytes produced by the most recent decode() call; they
    /// occupy buf[0..decodedLen]. Callers accumulating a streamed body
    /// must copy these out before dropping the consumed prefix.
    decodedLen: usize = 0,

    /// Creates a decoder. `.{}` keeps the default line-ending policy.
    pub fn init(options: ChunkedDecoderOptions) ChunkedDecoder {
        return .{ .allowLfLineEndings = options.allowLfLineEndings };
    }

    /// Returns true after the terminating zero-length chunk.
    pub fn isDone(self: *const ChunkedDecoder) bool {
        return self.state == .done;
    }

    /// Decodes chunked bytes in place and returns the decoded byte count.
    pub fn decode(self: *ChunkedDecoder, buf: []u8) ParseError!usize {
        var src: usize = 0;
        var dst: usize = 0;

        loop: while (src < buf.len) {
            if (self.state == .size or self.state == .sizeCr or self.state == .extBws or self.state == .ext or self.state == .extCr) {
                self.chunkLineBytes = std.math.add(usize, self.chunkLineBytes, 1) catch
                    return ParseError.InvalidChunkSize;
                if (self.chunkLineBytes > DEFAULT_MAX_CHUNK_LINE_BYTES) return ParseError.InvalidChunkSize;
            }
            switch (self.state) {
                .size => {
                    const c = buf[src];
                    src += 1;
                    switch (c) {
                        ';' => self.state = .ext,
                        '\t', ' ' => {
                            if (self.sizeDigits == 0) return ParseError.InvalidChunkSize;
                            self.state = .extBws;
                        },
                        '\r' => self.state = .sizeCr,
                        '\n' => {
                            if (!self.allowLfLineEndings) return ParseError.InvalidChunkSize;
                            try self.endSizeLine();
                        },
                        else => {
                            const d = parseMod.hexNibble(c) orelse return ParseError.InvalidChunkSize;
                            self.pushDigit(d);
                        },
                    }
                },
                .sizeCr => {
                    const c = buf[src];
                    src += 1;
                    if (c != '\n') return ParseError.InvalidChunkSize;
                    try self.endSizeLine();
                },
                .extBws => {
                    const c = buf[src];
                    src += 1;
                    switch (c) {
                        // BWS is only legal leading up to a chunk extension.
                        ';' => self.state = .ext,
                        '\t', ' ' => {},
                        '\r' => self.state = .extCr,
                        '\n' => {
                            if (!self.allowLfLineEndings) return ParseError.InvalidChunkSize;
                            try self.endSizeLine();
                        },
                        else => return ParseError.InvalidChunkSize,
                    }
                },
                .ext => {
                    // Skip chunk extensions to EOL; reject raw controls.
                    const c = buf[src];
                    src += 1;
                    switch (c) {
                        '\r' => self.state = .extCr,
                        '\n' => {
                            if (!self.allowLfLineEndings) return ParseError.InvalidChunkSize;
                            try self.endSizeLine();
                        },
                        '\t', ' ' => {},
                        else => if (isCtl(c)) return ParseError.InvalidChunkSize,
                    }
                },
                .extCr => {
                    const c = buf[src];
                    src += 1;
                    if (c != '\n') return ParseError.InvalidChunkSize;
                    try self.endSizeLine();
                },
                .data => {
                    const avail: u64 = @min(@as(u64, buf.len - src), self.remainingInChunk);
                    const n: usize = @intCast(avail);
                    if (dst != src) {
                        std.mem.copyForwards(u8, buf[dst..][0..n], buf[src..][0..n]);
                    }
                    dst += n;
                    src += n;
                    self.remainingInChunk -= avail;
                    self.totalDecoded += avail;
                    if (self.remainingInChunk == 0) self.state = .dataCr;
                },
                .dataCr => {
                    const c = buf[src];
                    src += 1;
                    if (c == '\r') {
                        self.state = .dataLf;
                    } else if (c == '\n' and self.allowLfLineEndings) {
                        self.enterSize();
                    } else return ParseError.InvalidChunkSize;
                },
                .dataLf => {
                    const c = buf[src];
                    src += 1;
                    if (c != '\n') return ParseError.InvalidChunkSize;
                    self.enterSize();
                },
                .trailer => {
                    var tfields: [DEFAULT_MAX_HEADERS]Field = undefined;
                    const res = parseHeaderBlock(buf[src..], 0, tfields[0..], .{
                        .allowLfLineEndings = self.allowLfLineEndings,
                    }) catch |err| switch (err) {
                        ParseError.Incomplete => break :loop,
                        ParseError.TooManyHeaders => return ParseError.InvalidChunkSize,
                        else => return err,
                    };
                    for (tfields[0..res.count]) |field| {
                        if (!trailerFieldAllowed(field.name)) return ParseError.InvalidTrailer;
                    }
                    if (self.trailers) |list| {
                        const allocator = self.trailerAllocator orelse return ParseError.MissingTrailerAllocator;
                        list.appendSlice(allocator, tfields[0..res.count]) catch return ParseError.OutOfMemory;
                    }
                    self.trailersSeen += res.count;
                    src += res.end;
                    self.state = .done;
                },
                .done => break :loop,
            }
        }

        self.rawConsumed = src;
        self.decodedLen = dst;
        const overhead = src - dst;
        const projectedRead = std.math.add(u64, self.totalRead, src) catch
            return ParseError.InvalidChunkSize;
        const projectedOverhead = std.math.add(u64, self.totalOverhead, overhead) catch
            return ParseError.InvalidChunkSize;
        self.totalRead = projectedRead;
        self.totalOverhead = projectedOverhead;

        // Anti-DoS overhead check modeled on picohttpparser:
        // if overhead >= 100KB and overhead accounts for > 75% of read bytes, abort.
        if (self.totalOverhead >= 100 * 1024 and self.totalRead - self.totalOverhead < self.totalRead / 4) {
            return ParseError.InvalidChunkSize;
        }

        if (self.state == .done) return src;
        return ParseError.Incomplete;
    }

    fn pushDigit(self: *ChunkedDecoder, d: u64) void {
        // Only distinguish 0..16 digits from "too many". Keep the sentinel
        // saturated so an incrementally supplied, unterminated size line
        // cannot wrap this counter after enough feeds.
        if (self.sizeDigits >= 17) {
            self.sizeDigits = 17;
        } else {
            self.sizeDigits += 1;
        }
        if (self.sizeDigits > 16) {
            // Saturate so endSizeLine rejects via maxChunkSize.
            self.sizeAcc = std.math.maxInt(u64);
            return;
        }
        self.sizeAcc = self.sizeAcc *% 16 +% d;
    }

    /// Enters the size-line state, resetting per-line accumulators.
    fn enterSize(self: *ChunkedDecoder) void {
        self.state = .size;
        self.sizeAcc = 0;
        self.sizeDigits = 0;
    }

    fn endSizeLine(self: *ChunkedDecoder) ParseError!void {
        if (self.sizeDigits == 0) return ParseError.InvalidChunkSize;
        if (self.sizeDigits > 16 or self.sizeAcc > self.maxChunkSize) {
            self.limitExceeded = true;
            return ParseError.InvalidChunkSize;
        }
        // The limit applies to the decoded message, not each individual
        // chunk. Per-chunk checks alone let an attacker stream an unbounded
        // number of individually small chunks and exhaust memory downstream.
        const projectedTotal = std.math.add(u64, self.totalDecoded, self.sizeAcc) catch {
            self.limitExceeded = true;
            return ParseError.InvalidChunkSize;
        };
        if (projectedTotal > self.maxChunkSize) {
            self.limitExceeded = true;
            return ParseError.InvalidChunkSize;
        }
        if (self.sizeAcc == 0) {
            self.state = .trailer;
        } else {
            self.remainingInChunk = self.sizeAcc;
            self.chunkLineBytes = 0;
            self.state = .data;
        }
    }
};

const ChunkedDecoderOptionsSchema = z.objectOf(.{
    .allowLfLineEndings = z.withDefault(z.boolean(.{}), false),
}, .{});
/// Chunked decoder options.
pub const ChunkedDecoderOptions = ChunkedDecoderOptionsSchema.Value;

// Tests

test "parse simple GET request head" {
    const req = "GET /path?q=1 HTTP/1.1\r\nHost: x\r\n\r\n";
    const r = try parseRequestHead(req, .{});
    try std.testing.expectEqualStrings("GET", r.method);
    try std.testing.expectEqualStrings("/path?q=1", r.path);
    try std.testing.expectEqual(@as(u8, 1), r.minorVersion);
}

test "request head split across arbitrary reads" {
    const req = "POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello";
    for (1..req.len) |cut| {
        var acc: [128]u8 = undefined;
        @memcpy(acc[0..cut], req[0..cut]);
        if (parseRequestHead(acc[0..cut], .{})) |h| {
            try std.testing.expect(h.headEnd <= cut);
        } else |e| {
            try std.testing.expectEqual(ParseError.Incomplete, e);
        }
    }
}

test "reject bad request lines" {
    try std.testing.expectError(ParseError.MalformedRequestLine, parseRequestHead("GET / HTTP/1.1 extra\r\n\r\n", .{}));
    try std.testing.expectError(ParseError.Incomplete, parseRequestHead("GET / HTTP/1.1\r", .{})); // truncated
    try std.testing.expectError(ParseError.UnsupportedHttpVersion, parseRequestHead("G / HTTP/2.0\r\n", .{}));
    try std.testing.expectError(ParseError.UnsupportedHttpVersion, parseRequestHead("GE T / HTTP/1.1\r\n", .{}));
    try std.testing.expectError(ParseError.Incomplete, parseRequestHead("GET / HTT", .{}));
}

test "parse response status line variants" {
    const r1 = try parseResponseHead("HTTP/1.1 200 OK\r\nServer: x\r\n\r\n", .{});
    try std.testing.expectEqual(@as(u16, 200), r1.statusCode);
    try std.testing.expectEqualStrings("OK", r1.reason);

    const r2 = try parseResponseHead("HTTP/1.0 404 Not Found with words\r\n\r\n", .{});
    try std.testing.expectEqual(@as(u16, 404), r2.statusCode);
    try std.testing.expectEqualStrings("Not Found with words", r2.reason);

    const r3 = try parseResponseHead("HTTP/1.1 204\r\n\r\n", .{});
    try std.testing.expectEqual(@as(u16, 204), r3.statusCode);
    try std.testing.expectEqualStrings("", r3.reason);
}

test "header block parsing and validation" {
    const msg = "Host: example.com\r\nX-A: spaced\r\nX-B: v2\r\n\r\nbody";
    var fields: [8]Field = undefined;
    const blk = try parseHeaderBlock(msg, 0, fields[0..], .{});
    try std.testing.expectEqual(@as(usize, 3), blk.count);
    try std.testing.expectEqualStrings("example.com", fields[0].value);
    try std.testing.expectEqualStrings("spaced", fields[1].value);
    try std.testing.expectEqualStrings("v2", fields[2].value);
}

test "header block enforces aggregate size including incomplete lines" {
    const a = std.testing.allocator;
    var complete = std.ArrayList(u8).empty;
    defer complete.deinit(a);
    for (0..4) |_| {
        try complete.appendSlice(a, "X: ");
        try complete.appendNTimes(a, 'a', 9000);
        try complete.appendSlice(a, "\r\n");
    }
    try complete.appendSlice(a, "\r\n");
    var fields: [8]Field = undefined;
    try std.testing.expectError(ParseError.HeaderTooLarge, parseHeaderBlock(complete.items, 0, fields[0..], .{}));

    var incomplete = std.ArrayList(u8).empty;
    defer incomplete.deinit(a);
    try incomplete.appendSlice(a, "X: ");
    try incomplete.appendNTimes(a, 'b', DEFAULT_MAX_HEADER_BYTES);
    try std.testing.expectError(ParseError.HeaderTooLarge, parseHeaderBlock(incomplete.items, 0, fields[0..], .{}));
}

test "header block rejects obs-fold and whitespace before colon" {
    const folded = "X-A: one\r\n  continued\r\n\r\n";
    var f1: [4]Field = undefined;
    try std.testing.expectError(ParseError.ObsFold, parseHeaderBlock(folded, 0, f1[0..], .{}));

    const wsc = "Host : x\r\n\r\n";
    var f2: [4]Field = undefined;
    try std.testing.expectError(ParseError.MalformedHeaderLine, parseHeaderBlock(wsc, 0, f2[0..], .{}));
}

test "framing decisions incl smuggling defenses" {
    // CL alone
    const cl = [_]Field{.{ .name = "Content-Length", .value = "10" }};
    const d1 = try decideFraming(&cl, false, 0, "");
    try std.testing.expectEqual(Framing.contentLength, d1.framing);
    try std.testing.expectEqual(@as(usize, 10), d1.length);

    // chunked alone
    const te = [_]Field{.{ .name = "Transfer-Encoding", .value = "chunked" }};
    const d2 = try decideFraming(&te, false, 0, "");
    try std.testing.expectEqual(Framing.chunked, d2.framing);
    try std.testing.expectError(ParseError.AmbiguousFraming, framingFull(&te, .{ .isHttp10 = true }));

    // CL+TE together -> ambiguous (smuggling defense)
    const both = [_]Field{
        .{ .name = "Content-Length", .value = "10" },
        .{ .name = "Transfer-Encoding", .value = "chunked" },
    };
    try std.testing.expectError(ParseError.AmbiguousFraming, decideFraming(&both, false, 0, ""));

    // TE whose final coding is not chunked -> ambiguous
    const badte = [_]Field{.{ .name = "Transfer-Encoding", .value = "gzip" }};
    try std.testing.expectError(ParseError.AmbiguousFraming, decideFraming(&badte, false, 0, ""));
    const gzipchunk = [_]Field{.{ .name = "Transfer-Encoding", .value = "gzip, chunked" }};
    try std.testing.expectError(ParseError.AmbiguousFraming, decideFraming(&gzipchunk, false, 0, ""));
    const repeatedTe = [_]Field{
        .{ .name = "Transfer-Encoding", .value = "chunked" },
        .{ .name = "Transfer-Encoding", .value = "chunked" },
    };
    try std.testing.expectError(ParseError.AmbiguousFraming, decideFraming(&repeatedTe, false, 0, ""));

    // conflicting duplicate CL
    const dupcl = [_]Field{
        .{ .name = "Content-Length", .value = "5" },
        .{ .name = "Content-Length", .value = "6" },
    };
    try std.testing.expectError(ParseError.AmbiguousFraming, decideFraming(&dupcl, false, 0, ""));

    // identical duplicate CL allowed (RFC 9112 section 6.3 rule 4)
    const samedup = [_]Field{
        .{ .name = "Content-Length", .value = "5" },
        .{ .name = "content-length", .value = "5" },
    };
    const d4 = try decideFraming(&samedup, false, 0, "");
    try std.testing.expectEqual(Framing.contentLength, d4.framing);

    // invalid CL forms
    try std.testing.expectError(ParseError.InvalidContentLength, decideFraming(&.{.{ .name = "Content-Length", .value = "+5" }}, false, 0, ""));
    try std.testing.expectError(ParseError.InvalidContentLength, decideFraming(&.{.{ .name = "Content-Length", .value = "0x10" }}, false, 0, ""));
    try std.testing.expectError(ParseError.InvalidContentLength, decideFraming(&.{.{ .name = "Content-Length", .value = "" }}, false, 0, ""));

    // CONNECT tunnel response
    const conn = try framingFull(&.{}, .{ .isResponse = true, .status = 200, .connectOk = true });
    try std.testing.expectEqual(Framing.tunnel, conn.framing);

    // 204 has no body even when CL present
    const r204 = try framingFull(&cl, .{ .isResponse = true, .status = 204 });
    try std.testing.expectEqual(Framing.none, r204.framing);
    try std.testing.expectError(ParseError.InvalidContentLength, framingFull(
        &.{.{ .name = "Content-Length", .value = "bad" }},
        .{ .isResponse = true, .status = 204 },
    ));
    try std.testing.expectError(ParseError.AmbiguousFraming, framingFull(
        &.{ .{ .name = "Content-Length", .value = "1" }, .{ .name = "Transfer-Encoding", .value = "chunked" } },
        .{ .isResponse = true, .status = 204 },
    ));

    // 205 is likewise terminated by the end of the header section; a stale
    // or hostile Content-Length must not make the client consume a body.
    const r205 = try framingFull(&cl, .{ .isResponse = true, .status = 205 });
    try std.testing.expectEqual(Framing.none, r205.framing);
    const te205 = [_]Field{.{ .name = "Transfer-Encoding", .value = "chunked" }};
    const r205te = try framingFull(&te205, .{ .isResponse = true, .status = 205 });
    try std.testing.expectEqual(Framing.none, r205te.framing);

    const headResponse = [_]Field{
        .{ .name = "Content-Length", .value = "42" },
        .{ .name = "Transfer-Encoding", .value = "chunked" },
    };
    // Conflicting framing metadata stays rejected even on a bodyless HEAD
    // response: the connection may still be reused afterwards.
    try std.testing.expectError(ParseError.AmbiguousFraming, framingFull(&headResponse, .{ .isResponse = true, .status = 200, .requestMethod = "hEaD" }));
    const headOnlyCl = [_]Field{.{ .name = "Content-Length", .value = "42" }};
    const rhead = try framingFull(&headOnlyCl, .{ .isResponse = true, .status = 200, .requestMethod = "hEaD" });
    try std.testing.expectEqual(Framing.none, rhead.framing);
    try std.testing.expectError(ParseError.AmbiguousFraming, framingFull(
        &.{ .{ .name = "Content-Length", .value = "1" }, .{ .name = "Content-Length", .value = "2" } },
        .{ .isResponse = true, .status = 200, .requestMethod = "HEAD" },
    ));
    const rpost = try framingFull(&cl, .{ .isResponse = true, .status = 200, .requestMethod = "POST" });
    try std.testing.expectEqual(Framing.contentLength, rpost.framing);
    try std.testing.expectEqual(@as(usize, 10), rpost.length);
}

test "chunked decoder basic and incremental feeding" {
    const input = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";

    var dec = ChunkedDecoder.init(.{});
    var buf: [64]u8 = undefined;
    @memcpy(buf[0..input.len], input);
    const tail = try dec.decode(buf[0..input.len]);
    try std.testing.expect(dec.isDone());
    try std.testing.expectEqualStrings("hello world", buf[0..11]);
    try std.testing.expectEqual(input.len, tail);

    // Byte-at-a-time feeding using the streaming contract: each call
    // gets only unconsumed bytes; produced payload (buf[0..decodedLen])
    // is collected; the consumed prefix is dropped.
    dec = ChunkedDecoder.init(.{});
    var keep: [64]u8 = undefined;
    var klen: usize = 0;
    var out: [64]u8 = undefined;
    var outLen: usize = 0;
    var done = false;
    for (input) |ch| {
        keep[klen] = ch;
        klen += 1;
        if (dec.decode(keep[0..klen])) |_| {
            done = true;
            outLen += dec.decodedLen;
            break;
        } else |e| {
            try std.testing.expectEqual(ParseError.Incomplete, e);
            const produced = dec.decodedLen;
            @memcpy(out[outLen..][0..produced], keep[0..produced]);
            outLen += produced;
            const used = dec.rawConsumed;
            std.mem.copyForwards(u8, keep[0 .. klen - used], keep[used..klen]);
            klen -= used;
        }
    }
    try std.testing.expect(done);
    try std.testing.expect(dec.isDone());
    try std.testing.expectEqualStrings("hello world", out[0..outLen]);
}

test "chunked decoder with extensions and trailers" {
    var trailerList = std.ArrayList(Field).empty;
    defer trailerList.deinit(std.testing.allocator);

    const input = "4;ext=1;x\r\nWiki\r\n0\r\nX-T: tv\r\nX-U: uv\r\n\r\nTAIL";
    var dec = ChunkedDecoder.init(.{});
    dec.trailers = &trailerList;
    dec.trailerAllocator = std.testing.allocator;
    var buf: [96]u8 = undefined;
    @memcpy(buf[0..input.len], input);
    const tail = try dec.decode(buf[0..input.len]);
    try std.testing.expect(dec.isDone());
    try std.testing.expectEqualStrings("Wiki", buf[0..4]);
    try std.testing.expectEqualStrings("TAIL", buf[tail..input.len]);
    try std.testing.expectEqual(@as(usize, 2), trailerList.items.len);
    try std.testing.expectEqualStrings("X-T", trailerList.items[0].name);
    try std.testing.expectEqualStrings("tv", trailerList.items[0].value);
}

test "chunked decoder rejects garbage after the size instead of treating it as an extension" {
    const malformed = [_][]const u8{
        "5 garbage\r\nhello\r\n0\r\n\r\n",
        "5\tgarbage\r\nhello\r\n0\r\n\r\n",
        "5;ok \r\nhello\r\n0\r\n\r\n", // valid extension structure
    };
    // The first two are invalid; the third uses a legal `;ext` and must decode.
    for (malformed[0..2]) |wire| {
        var decoder = ChunkedDecoder.init(.{});
        var buffer: [64]u8 = undefined;
        @memcpy(buffer[0..wire.len], wire);
        try std.testing.expectError(ParseError.InvalidChunkSize, decoder.decode(buffer[0..wire.len]));
    }

    const valid = "5 ;ok\r\nhello\r\n0\r\n\r\n";
    var decoder = ChunkedDecoder.init(.{});
    var buffer: [64]u8 = undefined;
    @memcpy(buffer[0..valid.len], valid);
    const tail = try decoder.decode(buffer[0..valid.len]);
    try std.testing.expect(decoder.isDone());
    try std.testing.expectEqualStrings("hello", buffer[0..5]);
    try std.testing.expectEqual(valid.len, tail);
}

test "chunked decoder rejects framing-sensitive trailer fields" {
    const invalid = [_][]const u8{
        "Content-Length: 0",
        "Transfer-Encoding: chunked",
        "Host: attacker.example",
        "Connection: close",
    };
    for (invalid) |field| {
        const wire = try std.fmt.allocPrint(std.testing.allocator, "0\r\n{s}\r\n\r\n", .{field});
        defer std.testing.allocator.free(wire);
        var decoder = ChunkedDecoder.init(.{});
        var buffer: [128]u8 = undefined;
        @memcpy(buffer[0..wire.len], wire);
        try std.testing.expectError(ParseError.InvalidTrailer, decoder.decode(buffer[0..wire.len]));
    }
}

test "chunked decoder bounds incomplete trailer blocks" {
    const a = std.testing.allocator;
    var wire = std.ArrayList(u8).empty;
    defer wire.deinit(a);
    try wire.appendSlice(a, "0\r\nX: ");
    try wire.appendNTimes(a, 'x', DEFAULT_MAX_HEADER_BYTES);
    var decoder = ChunkedDecoder.init(.{});
    try std.testing.expectError(ParseError.HeaderTooLarge, decoder.decode(wire.items));
}

test "chunked decoder bounds size and extension lines across input feeds" {
    var decoder = ChunkedDecoder.init(.{});
    const prefix = "1;";
    var first: [DEFAULT_MAX_CHUNK_LINE_BYTES]u8 = undefined;
    @memcpy(first[0..prefix.len], prefix);
    @memset(first[prefix.len..], 'x');
    try std.testing.expectError(ParseError.Incomplete, decoder.decode(&first));
    try std.testing.expectEqual(DEFAULT_MAX_CHUNK_LINE_BYTES, decoder.chunkLineBytes);

    var last: [2]u8 = .{ 'x', '\r' };
    try std.testing.expectError(ParseError.InvalidChunkSize, decoder.decode(&last));

    var overflow = ChunkedDecoder.init(.{});
    overflow.chunkLineBytes = std.math.maxInt(usize);
    try std.testing.expectError(ParseError.InvalidChunkSize, overflow.decode(&last));
}

test "chunked decoder rejects malformed sizes and terminators" {
    const huge = "FFFFFFFFFFFFFFFF01\r\n";
    var b1: [32]u8 = undefined;
    @memcpy(b1[0..huge.len], huge);
    var d1 = ChunkedDecoder.init(.{});
    try std.testing.expectError(ParseError.InvalidChunkSize, d1.decode(b1[0..huge.len]));

    const bad = "Z\r\nabc\r\n";
    var b2: [16]u8 = undefined;
    @memcpy(b2[0..bad.len], bad);
    var d2 = ChunkedDecoder.init(.{});
    try std.testing.expectError(ParseError.InvalidChunkSize, d2.decode(b2[0..bad.len]));

    const noterm = "3\r\nabcX";
    var b3: [16]u8 = undefined;
    @memcpy(b3[0..noterm.len], noterm);
    var d3 = ChunkedDecoder.init(.{});
    try std.testing.expectError(ParseError.InvalidChunkSize, d3.decode(b3[0..noterm.len]));

    // Empty size line (no digits).
    const nodigit = "\r\nabc";
    var b4: [16]u8 = undefined;
    @memcpy(b4[0..nodigit.len], nodigit);
    var d4 = ChunkedDecoder.init(.{});
    try std.testing.expectError(ParseError.InvalidChunkSize, d4.decode(b4[0..nodigit.len]));
}

test "chunked decoder saturates overlong chunk-size digit count" {
    var dec = ChunkedDecoder.init(.{});
    dec.sizeDigits = std.math.maxInt(usize);
    dec.sizeAcc = std.math.maxInt(u64);
    const input = "1\r\n";
    var buf: [8]u8 = undefined;
    @memcpy(buf[0..input.len], input);
    try std.testing.expectError(ParseError.InvalidChunkSize, dec.decode(buf[0..input.len]));
    try std.testing.expectEqual(@as(usize, 17), dec.sizeDigits);
}

test "chunked decoder enforces cumulative decoded body limit" {
    const input = "2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n";
    var buf: [64]u8 = undefined;
    @memcpy(buf[0..input.len], input);
    var dec = ChunkedDecoder.init(.{});
    dec.maxChunkSize = 3;
    try std.testing.expectError(ParseError.InvalidChunkSize, dec.decode(buf[0..input.len]));
}

test "chunked decoder rejects bare LF unless explicitly enabled" {
    const bareSizeLf = "5\nhello\r\n0\r\n\r\n";
    var strictSizeBuf: [32]u8 = undefined;
    @memcpy(strictSizeBuf[0..bareSizeLf.len], bareSizeLf);
    var strictSize = ChunkedDecoder.init(.{});
    try std.testing.expectError(ParseError.InvalidChunkSize, strictSize.decode(strictSizeBuf[0..bareSizeLf.len]));

    const bareDataLf = "1\r\na\n0\r\n\r\n";
    var strictDataBuf: [32]u8 = undefined;
    @memcpy(strictDataBuf[0..bareDataLf.len], bareDataLf);
    var strictData = ChunkedDecoder.init(.{});
    try std.testing.expectError(ParseError.InvalidChunkSize, strictData.decode(strictDataBuf[0..bareDataLf.len]));

    const lenientInput = "1\na\n0\nX-Ok: yes\n\n";
    var lenientBuf: [32]u8 = undefined;
    @memcpy(lenientBuf[0..lenientInput.len], lenientInput);
    var lenient = ChunkedDecoder.init(.{ .allowLfLineEndings = true });
    const tail = try lenient.decode(lenientBuf[0..lenientInput.len]);
    try std.testing.expect(lenient.isDone());
    try std.testing.expectEqualStrings("a", lenientBuf[0..lenient.decodedLen]);
    try std.testing.expectEqual(lenientInput.len, tail);
}

test "strict mode rejects bare LF in headers while lenient mode accepts it" {
    const raw = "HTTP/1.1 200 OK\nHost: example.com\nX-Test: value\n\n";
    var fields: [4]Field = undefined;

    // Strict mode (default) must reject bare LF in header lines
    try std.testing.expectError(ParseError.MalformedHeaderLine, parseHeaderBlock(raw, 16, fields[0..], .{}));

    // Lenient mode must parse bare LF lines successfully
    const res = try parseHeaderBlock(raw, 16, fields[0..], .{ .allowLfLineEndings = true });
    try std.testing.expectEqual(@as(usize, 2), res.count);
    try std.testing.expectEqualStrings("Host", fields[0].name);
    try std.testing.expectEqualStrings("example.com", fields[0].value);
    try std.testing.expectEqualStrings("X-Test", fields[1].name);
    try std.testing.expectEqualStrings("value", fields[1].value);
}

test "chunked decoder handles BWS whitespace after chunk size" {
    const input = "5 \r\nhello\r\n0\r\n\r\n";
    var dec = ChunkedDecoder.init(.{});
    var buf: [32]u8 = undefined;
    @memcpy(buf[0..input.len], input);
    _ = try dec.decode(buf[0..input.len]);
    try std.testing.expect(dec.isDone());
    try std.testing.expectEqualStrings("hello", buf[0..5]);
}

test "chunked decoder rejects excessive chunk overhead amplification" {
    var dec = ChunkedDecoder.init(.{});
    dec.totalOverhead = 101 * 1024;
    dec.totalRead = 102 * 1024; // overhead is > 75%
    const input = "1\r\na\r\n";
    var buf: [16]u8 = undefined;
    @memcpy(buf[0..input.len], input);
    try std.testing.expectError(ParseError.InvalidChunkSize, dec.decode(buf[0..input.len]));
}

test "chunked decoder rejects cumulative counter overflow" {
    const input = "0\r\n\r\n";
    var buf: [16]u8 = undefined;
    @memcpy(buf[0..input.len], input);

    var readOverflow = ChunkedDecoder.init(.{});
    readOverflow.totalRead = std.math.maxInt(u64) - 2;
    try std.testing.expectError(ParseError.InvalidChunkSize, readOverflow.decode(buf[0..input.len]));

    var overheadOverflow = ChunkedDecoder.init(.{});
    overheadOverflow.totalOverhead = std.math.maxInt(u64) - 2;
    try std.testing.expectError(ParseError.InvalidChunkSize, overheadOverflow.decode(buf[0..input.len]));
}

test "lone CR inside header value is rejected" {
    const raw = "Header: v\rX: y\r\n\r\n";
    var fields: [4]Field = undefined;
    try std.testing.expectError(ParseError.MalformedHeaderLine, parseHeaderBlock(raw, 0, fields[0..], .{}));

    const response = "HTTP/1.1 200 OK\rX: y\r\n\r\n";
    try std.testing.expectError(ParseError.MalformedStatusLine, parseResponseHead(response, .{}));
}

test "regression: truncation sweep over valid messages" {
    const writer = @import("writer.zig");
    _ = writer;
    const seeds = [_][]const u8{
        "GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: fuzz\r\n\r\n",
        "POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nabcd",
        "GET / HTTP/1.0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
        "HTTP/1.1 204 No Content\r\nServer: s\r\n\r\n",
        "HTTP/1.0 404 Not Found\r\n\r\nbody-until-close",
        "CONNECT host:443 HTTP/1.1\r\nHost: host:443\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    };

    var chunkBuf: [256]u8 = undefined;
    for (seeds) |s| {
        for (0..s.len + 1) |cut| {
            _ = parseRequestHead(s[0..cut], .{}) catch {};
            if (s.len >= 5) _ = parseResponseHead(s[0..cut], .{}) catch {};
        }
        @memcpy(chunkBuf[0..s.len], s);
        var dec = ChunkedDecoder.init(.{});
        _ = dec.decode(chunkBuf[0..s.len]) catch {};
        for (1..s.len) |cut| {
            var d = ChunkedDecoder.init(.{});
            _ = d.decode(chunkBuf[0..cut]) catch {};
        }
    }
}

test "regression: seeded mutation never panics" {
    const writer = @import("writer.zig");
    const seeds = [_][]const u8{
        "GET /path?q=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nX-A: b\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n",
        "PUT /x HTTP/1.1\r\nHost: y\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: v\r\n\r\n",
    };
    var prng = std.Random.DefaultPrng.init(0xF00D);
    const rng = prng.random();

    var buf: [256]u8 = undefined;

    for (seeds) |seed| {
        var round: usize = 0;
        while (round < 400) : (round += 1) {
            const len = @min(seed.len, buf.len);
            @memcpy(buf[0..len], seed[0..len]);

            var m: usize = 0;
            const mutations = 1 + rng.uintLessThan(usize, 4);
            while (m < mutations) : (m += 1) {
                const idx = rng.uintLessThan(usize, len);
                switch (rng.uintLessThan(u8, 4)) {
                    0 => buf[idx] = rng.int(u8),
                    1 => buf[idx] ^= @as(u8, 1) << @intCast(rng.uintLessThan(u8, 8)),
                    2 => buf[idx] = "\r\n\x00: \xff"[rng.uintLessThan(usize, 6)],
                    else => buf[idx] = rng.uintAtMost(u8, 0x7F),
                }
            }

            _ = parseRequestHead(buf[0..len], .{}) catch {};
            _ = parseResponseHead(buf[0..len], .{}) catch {};
            var dec = ChunkedDecoder.init(.{});
            _ = dec.decode(buf[0..len]) catch {};

            const evil = [_]writer.Header{
                .{ .name = if (len > 0) buf[0..1] else "x", .value = buf[0..@min(len, 16)] },
            };
            if (writer.buildResponse(std.heap.page_allocator, 200, "", null, .{ .headers = evil[0..] }, false)) |resp| {
                try std.testing.expect(std.mem.indexOf(u8, resp, "\r\nEvil") == null);
                std.heap.page_allocator.free(resp);
            } else |_| {}
            if (writer.buildInformational(std.heap.page_allocator, 100, &.{})) |info| {
                std.heap.page_allocator.free(info);
            } else |_| {}
        }
    }
}

test "regression: writer rejects smuggled CR/LF across many candidates" {
    const writer = @import("writer.zig");
    const candidates = [_][]const u8{
        "v\r\nEvil: 1",
        "v\nEvil: 1",
        "v\rEvil",
        "v\x00x",
        "v\x7f",
        "\r\n\r\nGET / HTTP/1.1",
    };
    for (candidates) |cand| {
        const evilHeaders = [_]writer.Header{
            .{ .name = "X-N", .value = cand },
        };
        if (writer.buildRequest(
            std.heap.page_allocator,
            "GET",
            "/",
            null,
            .{ .host = "h", .headers = evilHeaders[0..] },
        )) |maybe| {
            std.heap.page_allocator.free(maybe);
            try std.testing.expect(std.mem.indexOf(u8, maybe, "\r\nEvil") == null);
            try std.testing.expect(std.mem.indexOf(u8, maybe, "\r\n\r\nEvil") == null);
        } else |_| {}
    }
}
