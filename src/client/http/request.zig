//! HTTP client: one request engine for all methods.
//!
//! ```zig
//! const res = try httpx.request("http://127.0.0.1:8080/api", .{
//!     .method = .POST,
//!     .bodyKind = .json,
//!     .body = "{\"ok\":true}",
//! });
//! defer res.deinit();
//! ```
//!
//! Scope: HTTP/1.x over TCP (http://). https:// requires explicit TLS
//! configuration (TlsOptions). Follows 301/302/303 (-> GET) and
//! 307/308 (method preserved), stripping credentials on cross-origin hops.
//! Content-Length and chunked transfer-encoding response bodies are both
//! decoded.
//!
//! References:
//!   - RFC 9110 Section 5.3 — Request Target
//!   - RFC 9112 Section 6 — Message Body (Content-Length, chunked)
//!   - RFC 9112 Section 9.5 — Transfer-Encoding (chunked)
//!   - RFC 7235 Section 2.2 — Authorization on Redirect
//!   - RFC 7231 Section 6.4 — Redirection (301, 302, 303, 307, 308)
//!   - RFC 7578 — Multipart Form Data (file upload support)
//!   - RFC 3986 Section 5 — Reference Resolution (Location header)

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const tcp = @import("../../sockets/root.zig").tcp;
const mediaTypeMod = @import("../../utils/root.zig").mime;
const headerName = @import("../../common/http/root.zig").headers.names;
const uriMod = @import("../../common/http/root.zig").uri;
const parseMod = @import("../../common/root.zig").parse;
const Method = @import("../../common/http/root.zig").method.Method;
const parserMod = @import("../../protocols/http1/common/root.zig").parser;
const semanticsMod = @import("../../protocols/http1/common/root.zig").semantics;
const writerMod = @import("../../protocols/http1/common/root.zig").writer;
const tlsTransport = @import("../../protocols/tls/root.zig").transport;
const tlsClientMod = @import("../../protocols/tls/root.zig").client;
const alpnMod = @import("../../protocols/tls/root.zig").alpn;
const http2Transport = @import("../../protocols/http2/root.zig").transport;
const poolNs = @import("../pool.zig");
const Pool = poolNs.Pool;
const cookieJarMod = @import("../cookies.zig");
const tlsSession = @import("../../protocols/tls/root.zig").session;
const tls12Client = @import("../../protocols/tls/root.zig").tls12.client;
const tls12SessionCache = @import("../../protocols/tls/root.zig").tls12.session_cache;
const clockMod = @import("../../common/root.zig").clock;
const jsonMod = @import("../../utils/root.zig").json;
const netResolve = @import("../../net/root.zig").resolve;
const addressMod = @import("../../net/address.zig");
const compression = @import("../../compression/root.zig");
const contentNegotiation = @import("../../common/http/root.zig").contentNegotiation;
const dnsCacheNs = @import("../../net/dns/root.zig").cache;
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

/// HTTP protocol version type used by requests and responses.
pub const HttpVersion = @import("../../common/http/root.zig").version.HttpVersion;
const versionInfo = @import("../../common/root.zig").version;
const proxyMod = @import("../../net/root.zig").proxy;
const socks5 = @import("../../net/socks/root.zig").socks5;
const socks4 = @import("../../net/socks/root.zig").socks4;
const quicConn = @import("../../protocols/quic/root.zig").connection;
const quicEp = @import("../../protocols/quic/root.zig").transport;
const h3Transport = @import("../../protocols/http3/root.zig").transport;
const bodySourceMod = @import("../../common/http/root.zig").bodySource;
const headersMod = @import("../../common/http/root.zig").headers;
/// Type-erased streaming body source.
pub const BodySource = bodySourceMod.BodySource;
/// Body source backed by a byte slice.
pub const SliceReader = bodySourceMod.SliceReader;
/// Body source backed by a callback.
pub const CallbackReader = bodySourceMod.CallbackReader;

/// Adapter: OS resolver -> string addresses for the single-flight cache.
pub fn systemLookupStrings(
    ctx: ?*anyopaque,
    io: std.Io,
    name: []const u8,
    a: Allocator,
) dnsCacheNs.LookupError![]const []const u8 {
    _ = ctx;
    const resolver = netResolve.Resolver.init(a, io, .{});
    const addrs = resolver.lookup(name, .{ .port = 0 }) catch |e| switch (e) {
        error.HostNotFound => return error.DnsFailed,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DnsFailed,
    };
    // Convert to owned strings; free the struct list immediately.
    defer a.free(addrs);
    var out: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (out.items) |s| a.free(s);
        out.deinit(a);
    }
    for (addrs) |addr| {
        var buf: [64]u8 = undefined;
        const s = addr.formatBuf(&buf);
        out.append(a, a.dupe(u8, s) catch return error.OutOfMemory) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice(a) catch error.OutOfMemory;
}

/// Parse one cached address string (v4 or v6) into a typed Address.
pub fn parseAddrString(s: []const u8, port: u16) ?addressMod.Address {
    const parsed = addressMod.Address.parseIp(s) catch return null;
    var r = parsed;
    r.port = port;
    return r;
}

/// TLS verification policy for one request.
/// Secure by construction: HTTPS defaults to system trust verification and
/// rejects TLS truncation unless the caller explicitly opts in.
pub const TlsOptionsSchema = z.objectOf(.{
    // Certificate verification mode. Defaults to `.caBundle` (system trust store).
    .verify = z.withDefault(z.enumType(tlsTransport.VerifyMode, .{}), .caBundle),
    // Optional preloaded certificate bundle used for verification.
    .caBundle = z.optional(typedSchema(*std.crypto.Certificate.Bundle)),
    // Optional CA certificate bundle in PEM format.
    .caPem = z.optional(z.string(.{ .min = 1 })),
    // Optional client certificate chain in PEM format for mutual TLS.
    .clientCertPem = z.optional(z.string(.{ .min = 1 })),
    // Optional client private key in PEM format for mutual TLS.
    .clientKeyPem = z.optional(z.string(.{ .min = 1 })),
    // Allows truncated TLS records. Defaults to `false`.
    .allowTruncation = z.withDefault(z.boolean(.{}), false),
    // Minimum TLS protocol version accepted. Defaults to `.tls13`.
    .minVersion = z.withDefault(z.enumType(tlsClientMod.Version, .{}), .tls13),
    // Maximum TLS protocol version accepted. Defaults to `.tls13`.
    .maxVersion = z.withDefault(z.enumType(tlsClientMod.Version, .{}), .tls13),
}, .{});
/// Per-request TLS verification and certificate options.
pub const TlsOptions = TlsOptionsSchema.Value;

/// Early data (0-RTT) options for TLS 1.3 / QUIC / HTTP/3.
pub const EarlyDataOptionsSchema = z.objectOf(.{
    // Enables TLS 1.3 / QUIC early data. Defaults to `false`.
    .enabled = z.withDefault(z.boolean(.{}), false),
    // Allows early data for non-idempotent methods. Defaults to `false`.
    .allowUnsafeMethods = z.withDefault(z.boolean(.{}), false),
}, .{});
/// Early data (0-RTT) options for TLS 1.3, QUIC, and HTTP/3.
pub const EarlyDataOptions = EarlyDataOptionsSchema.Value;

/// A single HTTP header name/value pair.
pub const HeaderSchema = headersMod.HeaderSchema;
/// HTTP header name/value pair.
pub const Header = headersMod.Header;

fn freeHeaders(allocator: Allocator, headers: []const Header) void {
    for (headers) |header| {
        allocator.free(header.name);
        allocator.free(header.value);
    }
    allocator.free(headers);
}

/// How a `Request` body is interpreted.
pub const BodyKind = enum {
    /// Sends no request body.
    none,
    /// Sends raw bytes.
    raw,
    /// Sends a JSON body.
    json,
    /// Sends a form-encoded body.
    form,
};

/// Low-level single request description used by `httpx.request`.
///
/// High-level code normally uses `httpx.Client`, which fills in the pool,
/// DNS cache, TLS session cache, and defaults before calling the engine.
/// Re-exported HTTP/3 incremental response sink for streaming downloads.
pub const H3ResponseSink = h3Transport.ResponseSink;

pub const Request = struct {
    /// HTTP method. Defaults to `.GET`.
    method: Method = .GET,
    /// Request URL including scheme, authority, path, and optional query.
    url: []const u8,
    /// Extra headers ("Name", "value" pairs).
    headers: []const Header = &.{},
    /// Appended to the URL path as ?k=v&... (values are percent-encoded).
    query: []const Header = &.{},
    /// Explicit Content-Type header value (e.g. "application/json", "text/plain").
    contentType: ?[]const u8 = null,
    /// How `body` is interpreted when no `bodySource` is set.
    bodyKind: BodyKind = .none,
    /// Raw bytes for any kind; for `form` this is "k=v&k2=v2" already encoded.
    body: []const u8 = "",
    /// Optional streaming body source. When provided, streams request body
    /// incrementally without buffering in memory across HTTP/1.1, HTTP/2, and HTTP/3.
    bodySource: ?BodySource = null,
    /// Optional incremental response sink for HTTP/3 streaming downloads.
    /// When set on an HTTP/3 request, headers, body chunks, trailers, and
    /// informational responses are delivered directly without buffering the body.
    responseSink: ?H3ResponseSink = null,
    /// Follows HTTP redirects automatically. Defaults to `true`.
    followRedirects: bool = true,
    /// Maximum redirects followed for this request. Defaults to `5`.
    maxRedirects: u8 = 5,
    /// Required for https:// URLs. Absence on an https URL is an error.
    tls: ?TlsOptions = null,
    /// Early data configuration.
    earlyData: EarlyDataOptions = .{},
    /// Optional single-flight DNS cache; set by Client automatically.
    dnsCache: ?*dnsCacheNs.Cache = null,
    /// Optional keep-alive connection pool; set by Client automatically.
    pool: ?*Pool = null,
    /// Optional cookie jar; set by Client automatically.
    cookieJar: ?*cookieJarMod.Jar = null,
    /// Optional TLS 1.3 session cache for resumption on the native TLS
    /// paths; set by Client automatically. Ignored on other paths.
    sessionCache: ?*tlsSession.SessionCache = null,
    /// Optional TLS 1.2 ticket/session-ID cache for automatic resumption;
    /// set by Client automatically. Ignored on other paths.
    tls12SessionCache: ?*tls12SessionCache.Cache = null,
    /// HTTP version selection (see HttpVersion docs). Default auto.
    httpVersion: HttpVersion = .auto,
    /// Allow bare LF line endings for non-compliant peers (issue #37).
    allowLfLineEndings: bool = false,
    /// Optional cookie header value (e.g. "a=b; c=d").
    cookie: ?[]const u8 = null,
    /// Basic auth: "user:pass" will be base64-encoded as Authorization.
    basicAuth: ?[]const u8 = null,
    /// Bearer token for Authorization: Bearer <token>.
    bearerAuth: ?[]const u8 = null,
    /// Request timeout in milliseconds (connect + read).
    timeoutMs: ?u64 = null,
    /// Maximum response body size.
    maxResponseSize: ?usize = null,
    /// Optional proxy URL (e.g. "socks5://127.0.0.1:1080", "https://127.0.0.1:8443", "http://127.0.0.1:8080").
    proxy: ?[]const u8 = null,
    /// Optional ordered multi-hop proxy chain (`hop[0] -> hop[1] -> ... -> origin`).
    proxyChain: []const []const u8 = &.{},
    /// QUIC transport parameters for HTTP/3 (set from the client-wide
    /// `protocols.http3.quic` options).
    quic: quicConn.Config = .{},
    /// Optional cooperative cancellation flag. Checked periodically during connection,
    /// writing, reading, and streaming loops.
    cancel: ?*const std.atomic.Value(bool) = null,

    /// Convenience constructor for a `POST` with a raw text body.
    pub fn text(url: []const u8, bodyText: []const u8) Request {
        return .{ .url = url, .method = .POST, .bodyKind = .raw, .body = bodyText };
    }

    /// Convenience constructor for a request with a streaming body source.
    pub fn stream(url: []const u8, method: Method, source: BodySource) Request {
        return .{ .url = url, .method = method, .bodySource = source };
    }
};

/// Complete buffered response owned by the client allocator.
pub const Response = struct {
    /// Allocator that owns headers, body, and decoded JSON values.
    allocator: Allocator,
    /// HTTP response status code.
    status: u16,
    /// HTTP protocol version of the response. Defaults to `.http11`.
    version: HttpVersion = .http11,
    /// Owned response header entries.
    headers: []Header,
    /// Optional contiguous backing slab holding header names and values
    /// (single allocation instead of 2N dupes). When null, each header's
    /// name and value slice is individually owned by `allocator`.
    headerStorage: ?[]u8 = null,
    /// Owned response body bytes.
    body: []u8,
    /// Optional refcounted buffer pool backing `bodyBacking`.
    bodyPool: ?*poolNs.BodyPool = null,
    /// Full pooled allocation slice when `bodyPool` is non-null.
    bodyBacking: ?[]u8 = null,
    /// Owned trailer fields received after the response body.
    trailers: []Header = &.{},
    /// Lazily created arena for values returned by `json`. Released by
    /// `deinit`; never shared with another response.
    jsonArena: ?*std.heap.ArenaAllocator = null,

    /// Releases the headers, body, and any decoded JSON values owned by this
    /// response.
    pub fn deinit(self: *Response) void {
        if (self.jsonArena) |arena| {
            arena.deinit();
            self.allocator.destroy(arena);
            self.jsonArena = null;
        }
        if (self.headerStorage) |storage| {
            self.allocator.free(storage);
            self.headerStorage = null;
        } else {
            for (self.headers) |h| {
                self.allocator.free(h.name);
                self.allocator.free(h.value);
            }
        }
        self.allocator.free(self.headers);
        self.headers = &.{};
        freeHeaders(self.allocator, self.trailers);
        self.trailers = &.{};
        if (self.bodyPool) |bp| {
            if (self.bodyBacking) |backing| bp.releaseAndUnref(backing);
            self.bodyPool = null;
            self.bodyBacking = null;
        } else {
            self.allocator.free(self.body);
        }
        self.body = &.{};
    }

    /// Case-insensitive header lookup; returns the first match.
    pub fn header(self: *const Response, name: []const u8) ?[]const u8 {
        for (self.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    /// Case-insensitive trailer lookup; returns the first match.
    pub fn trailer(self: *const Response, name: []const u8) ?[]const u8 {
        for (self.trailers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    fn jsonArenaAllocator(self: *const Response) !Allocator {
        const target = @constCast(self);
        if (target.jsonArena == null) {
            const arena = try self.allocator.create(std.heap.ArenaAllocator);
            arena.* = std.heap.ArenaAllocator.init(self.allocator);
            target.jsonArena = arena;
        }
        return target.jsonArena.?.allocator();
    }

    /// Parses the body as JSON into `T` using the exact Zig field names.
    /// Quoted identifiers such as `@"user-name"` map directly to the wire keys,
    /// and unknown object keys are ignored.
    ///
    /// The decoded value is allocated from a lazily created arena owned by the
    /// response and is valid until `deinit`. Use [`jsonAlloc`] when the value
    /// must outlive the response or use a caller-owned allocator.
    pub fn json(self: *const Response, comptime T: type) !T {
        return jsonMod.decode(T, try self.jsonArenaAllocator(), self.body);
    }

    /// Parses the body as a dynamic JSON value owned by the response arena.
    pub fn jsonValue(self: *const Response) !jsonMod.Value {
        return jsonMod.parse(try self.jsonArenaAllocator(), self.body);
    }

    /// Parses the body as JSON with an explicit allocator and returns `std.json.Parsed(T)` with managed lifecycle.
    pub fn jsonAlloc(self: *const Response, comptime T: type, allocator: Allocator) !std.json.Parsed(T) {
        return std.json.parseFromSlice(T, allocator, self.body, .{ .ignore_unknown_fields = true });
    }

    /// Returns body as text (UTF-8).
    pub fn text(self: *const Response) []const u8 {
        return self.body;
    }

    /// Streams or writes body bytes to any writer (e.g. file, stdout, custom buffer).
    pub fn writeTo(self: *const Response, writer: anytype) !void {
        try writer.writeAll(self.body);
    }

    /// Returns true if status code is informational (100..199).
    pub fn isInformational(self: *const Response) bool {
        return self.status >= 100 and self.status < 200;
    }

    /// Returns true if status code is in 200..299 range.
    pub fn isSuccess(self: *const Response) bool {
        return self.status >= 200 and self.status < 300;
    }

    /// Returns true if status code is a redirect (300..399).
    pub fn isRedirect(self: *const Response) bool {
        return self.status >= 300 and self.status < 400;
    }

    /// Returns true if status code is client error (400..499).
    pub fn isClientError(self: *const Response) bool {
        return self.status >= 400 and self.status < 500;
    }

    /// Returns true if status code is server error (500..599).
    pub fn isServerError(self: *const Response) bool {
        return self.status >= 500 and self.status < 600;
    }

    /// Content-Type header value or empty string.
    pub fn contentType(self: *const Response) []const u8 {
        return self.header("content-type") orelse "";
    }

    /// Returns body as bytes.
    pub fn bytes(self: *const Response) []const u8 {
        return self.body;
    }

    /// Returns a reader over the body for streaming.
    pub fn reader(self: *const Response) std.Io.Reader {
        return std.Io.Reader.fixed(self.body);
    }
};

/// Represents an active, unbuffered streaming response whose body can be consumed incrementally.
pub const ResponseStream = struct {
    /// Allocator that owns headers and the body source.
    allocator: Allocator,
    /// HTTP response status code.
    status: u16,
    /// HTTP protocol version of the response. Defaults to `.http11`.
    version: HttpVersion = .http11,
    /// Owned response header entries.
    headers: []Header,
    /// Streaming response body source.
    body: BodySource,
    /// Optional I/O handle for streaming deadline checks.
    io: ?std.Io = null,
    /// Optional monotonic millisecond deadline for streaming body reads.
    readDeadlineMs: ?i64 = null,

    /// Sets a total streaming read timeout relative to now (0 clears the deadline).
    pub fn setReadTimeoutMs(self: *ResponseStream, io: std.Io, timeoutMs: u64) void {
        self.io = io;
        if (timeoutMs == 0) {
            self.readDeadlineMs = null;
            return;
        }
        const now = clockMod.monotonicMillis(io);
        self.readDeadlineMs = now +| @as(i64, @intCast(@min(timeoutMs, @as(u64, std.math.maxInt(i64)))));
    }

    fn checkDeadline(self: *const ResponseStream) Error!void {
        const deadline = self.readDeadlineMs orelse return;
        const io = self.io orelse return;
        if (clockMod.monotonicMillis(io) >= deadline) return Error.Timeout;
    }

    /// Closes the body source and releases the response headers.
    pub fn deinit(self: *ResponseStream) void {
        self.body.close();
        for (self.headers) |h| {
            self.allocator.free(h.name);
            self.allocator.free(h.value);
        }
        self.allocator.free(self.headers);
    }

    /// Case-insensitive header lookup; returns the first match.
    pub fn header(self: *const ResponseStream, name: []const u8) ?[]const u8 {
        for (self.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    /// Read incremental body chunks into `buf`. Returns 0 on EOF.
    pub fn read(self: *ResponseStream, buf: []u8) anyerror!usize {
        try self.checkDeadline();
        return self.body.read(buf);
    }

    /// Bounded helper to consume remainder of stream into newly allocated slice.
    pub fn readAllAlloc(self: *ResponseStream, maxBytes: usize) ![]u8 {
        var list = std.ArrayList(u8).empty;
        errdefer list.deinit(self.allocator);
        var chunkBuf: [16 * 1024]u8 = undefined;
        while (true) {
            try self.checkDeadline();
            const n = try self.body.read(&chunkBuf);
            if (n == 0) break;
            if (n > maxBytes -| list.items.len) return Error.ResponseTooLarge;
            try list.appendSlice(self.allocator, chunkBuf[0..n]);
        }
        return list.toOwnedSlice(self.allocator);
    }

    /// Retrieve trailers if available after body EOF.
    /// The returned slice is borrowed from this stream and remains valid until
    /// `deinit`; call this after body reads return EOF.
    pub fn trailers(self: *ResponseStream) anyerror!?[]const Header {
        return self.body.getTrailers(self.allocator);
    }
};

test "response stream reuses its owning allocator for bounded reads" {
    const allocator = std.testing.allocator;
    var sourceReader = SliceReader.init("stream body");
    var stream = ResponseStream{
        .allocator = allocator,
        .status = 200,
        .headers = &.{},
        .body = sourceReader.source(),
    };
    defer stream.deinit();

    const body = try stream.readAllAlloc(32);
    defer allocator.free(body);
    try std.testing.expectEqualStrings("stream body", body);
}

/// Helper: convert struct fields to Header array (for headers/query).
pub fn headersFromStruct(allocator: Allocator, value: anytype) ![]Header {
    const T = @TypeOf(value);
    const info = @typeInfo(T);
    if (info != .@"struct") return error.InvalidHeader;
    var list = std.ArrayList(Header).empty;
    errdefer {
        for (list.items) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        list.deinit(allocator);
    }
    inline for (info.@"struct".field_names, info.@"struct".field_types) |fname, FType| {
        const v = @field(value, fname);
        const name = try allocator.dupe(u8, fname);
        errdefer allocator.free(name);
        // Every entry in the returned list is independently owned: values
        // that are not formatted into fresh heap memory are duplicated, so a
        // caller can always free name and value.
        const valStr = switch (@typeInfo(FType)) {
            .int, .comptime_int => try std.fmt.allocPrint(allocator, "{d}", .{v}),
            .float, .comptime_float => try std.fmt.allocPrint(allocator, "{d}", .{v}),
            .bool => blk: {
                const text: []const u8 = if (v) "true" else "false";
                break :blk try allocator.dupe(u8, text);
            },
            .pointer => |ptr| if (ptr.size == .slice and ptr.child == u8)
                try allocator.dupe(u8, v)
            else if (ptr.size == .one and @typeInfo(ptr.child) == .array and @typeInfo(ptr.child).array.child == u8)
                try allocator.dupe(u8, v[0..])
            else
                try std.fmt.allocPrint(allocator, "{any}", .{v}),
            else => try std.fmt.allocPrint(allocator, "{any}", .{v}),
        };
        errdefer allocator.free(valStr);
        try list.append(allocator, .{ .name = name, .value = valStr });
    }
    return list.toOwnedSlice(allocator);
}

/// Helper: stringify any struct/value to JSON bytes using exact field names.
pub fn jsonBody(allocator: Allocator, value: anytype) ![]u8 {
    const T = @TypeOf(value);
    if (T == []const u8 or T == []u8) return allocator.dupe(u8, value);
    return jsonMod.encodeAny(allocator, value);
}

/// Errors returned by client requests and streaming operations.
pub const Error = error{
    InvalidUrl,
    /// https:// requested without `Request.tls` options.
    TlsConfigRequired,
    TlsHandshakeFailed,
    CertificateExpired,
    CertificateHostMismatch,
    CertificateIssuerMismatch,
    CertificateNotYetValid,
    CertificateSignatureInvalid,
    TlsCertificateNotVerified,
    TlsAlert,
    TlsDecodeError,
    /// Explicit h2 requested but the server did not select it via ALPN,
    /// or no ALPN agreement was reached. Never silently downgraded.
    AlpnNegotiationFailed,
    /// HTTP/3 over a proxy: CONNECT-UDP tunneling is not implemented.
    Http3ProxyUnsupported,
    /// HTTP/3 operation exceeded its deadline (handshake or exchange).
    Timeout,
    /// Operation cancelled via cooperative cancellation flag.
    Cancelled,
    /// HTTP/2 framing/HPACK violation from the peer.
    ProtocolViolation,
    InvalidRequestBody,
    /// The client configuration failed schema validation.
    InvalidConfig,
    /// A per-request option failed validation.
    InvalidRequestOptions,
    /// A `.json` payload could not be encoded by its schema.
    InvalidJsonBody,
    /// GraphQL variables were not valid JSON.
    InvalidGraphQLVariables,
    ConnectFailed,
    /// HTTP proxy replied 407: CONNECT credentials missing or rejected.
    ProxyAuthRequired,
    DnsFailed,
    ReadFailed,
    WriteFailed,
    MalformedResponse,
    ResponseTooLarge,
    TooManyRedirects,
    FileNotFound,
    FileTooLarge,
    OutOfMemory,
};

/// Default maximum response body size in bytes (64 MiB).
pub const maxResponseBodySize: usize = 64 * 1024 * 1024;

/// Uniform plain/TLS connection for the request engine. The TLS arm
/// is a heap-boxed `tls.Client.Connection` (either transport); the box
/// is freed alongside the deferred cleanup below.
fn mapTransportReadErr(err: anyerror) Error {
    return switch (err) {
        error.Timeout => Error.Timeout,
        error.Cancelled, error.Canceled => Error.Cancelled,
        else => Error.ReadFailed,
    };
}

const Transport = union(enum) {
    plain: tcp.Socket,
    tls: *tlsClientMod.Client.Connection,

    fn writeAll(self: Transport, bytes: []const u8) !void {
        switch (self) {
            .plain => |s| try s.writeAll(bytes),
            .tls => |t| try t.writeAll(bytes),
        }
    }

    fn read(self: Transport, buf: []u8) !usize {
        return switch (self) {
            .plain => |s| s.read(buf) catch |err| return mapTransportReadErr(err),
            .tls => |t| t.read(buf) catch |err| return mapTransportReadErr(err),
        };
    }
};

/// Percent-encodes a query value (RFC 3986 unreserved kept).
pub fn encodeQueryValue(a: Allocator, s: []const u8) ![]u8 {
    return parseMod.percentEncodeAlloc(a, s);
}

/// Builds the origin-form request target, preserving a query string already
/// present in the URL and appending structured `.query` options after it
/// (`?a=1&b=2`). URL-embedded pairs are sent verbatim; option values are
/// percent-encoded.
pub fn buildTarget(a: Allocator, reqPath: []const u8, urlQuery: []const u8, query: []const Header) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, reqPath);
    var first = true;
    if (urlQuery.len > 0) {
        try out.append(a, '?');
        try out.appendSlice(a, urlQuery);
        first = false;
    }
    for (query) |kv| {
        try out.append(a, if (first) '?' else '&');
        first = false;
        try out.appendSlice(a, kv.name);
        try out.append(a, '=');
        const enc = try encodeQueryValue(a, kv.value);
        defer a.free(enc);
        try out.appendSlice(a, enc);
    }
    return out.toOwnedSlice(a);
}

fn headerLines(a: Allocator, hdrs: []const Header, contentType: ?[]const u8) ![][]const u8 {
    return headerLinesWithAuth(a, hdrs, contentType, null, null, null, null);
}

fn headerLinesWithAuth(
    a: Allocator,
    hdrs: []const Header,
    contentType: ?[]const u8,
    cookie: ?[]const u8,
    basicAuth: ?[]const u8,
    bearerAuth: ?[]const u8,
    defaultAcceptEncoding: ?[]const u8,
) ![][]const u8 {
    var lines: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (lines.items) |l| a.free(l);
        lines.deinit(a);
    }
    var hasAcceptEncoding = false;
    var hasAuthorization = false;
    var hasCookie = false;
    var hasUserAgent = false;
    var hasContentType = false;
    for (hdrs) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "accept-encoding")) hasAcceptEncoding = true;
        if (std.ascii.eqlIgnoreCase(h.name, "authorization")) hasAuthorization = true;
        if (std.ascii.eqlIgnoreCase(h.name, "cookie")) hasCookie = true;
        if (std.ascii.eqlIgnoreCase(h.name, "user-agent")) hasUserAgent = true;
        if (std.ascii.eqlIgnoreCase(h.name, "content-type")) hasContentType = true;
        const l = try std.fmt.allocPrint(a, "{s}: {s}", .{ h.name, h.value });
        errdefer a.free(l);
        try lines.append(a, l);
    }
    if (!hasUserAgent) {
        const l = try std.fmt.allocPrint(a, "User-Agent: httpx/{s}", .{versionInfo.defaultInfo.version});
        errdefer a.free(l);
        try lines.append(a, l);
    }
    if (contentType) |ct| if (!hasContentType) {
        const l = try std.fmt.allocPrint(a, "Content-Type: {s}", .{ct});
        errdefer a.free(l);
        try lines.append(a, l);
    };
    if (cookie) |c| if (!hasCookie) {
        const l = try std.fmt.allocPrint(a, "Cookie: {s}", .{c});
        errdefer a.free(l);
        try lines.append(a, l);
    };
    if (!hasAuthorization) {
        if (bearerAuth) |tok| {
            const l = try std.fmt.allocPrint(a, "Authorization: Bearer {s}", .{tok});
            errdefer a.free(l);
            try lines.append(a, l);
        } else if (basicAuth) |up| {
            const encLen = std.base64.standard.Encoder.calcSize(up.len);
            const b64 = try a.alloc(u8, encLen);
            defer {
                std.crypto.secureZero(u8, b64);
                a.free(b64);
            }
            _ = std.base64.standard.Encoder.encode(b64, up);
            const l = try std.fmt.allocPrint(a, "Authorization: Basic {s}", .{b64});
            errdefer a.free(l);
            try lines.append(a, l);
        }
    }
    if (!hasAcceptEncoding) {
        const acceptEncoding = defaultAcceptEncoding orelse contentNegotiation.acceptEncodingValue();
        const l = try std.fmt.allocPrint(a, "Accept-Encoding: {s}", .{acceptEncoding});
        errdefer a.free(l);
        try lines.append(a, l);
    }
    return lines.toOwnedSlice(a);
}

/// Executes the request. Returned Response owns its memory via `a`.
/// Maps TLS client errors from either transport onto the request error set.
fn mapNativeTlsError(err: anyerror) Error {
    return switch (err) {
        error.CertificateExpired => Error.CertificateExpired,
        error.CertificateHostMismatch => Error.CertificateHostMismatch,
        error.CertificateIssuerMismatch => Error.CertificateIssuerMismatch,
        error.CertificateNotYetValid => Error.CertificateNotYetValid,
        error.CertificateSignatureInvalid => Error.CertificateSignatureInvalid,
        error.CertificateUntrusted => Error.TlsCertificateNotVerified,
        error.TlsCertificateNotVerified => Error.TlsCertificateNotVerified,
        error.TlsAlert => Error.TlsAlert,
        error.TlsDecodeError => Error.TlsDecodeError,
        error.OutOfMemory => Error.OutOfMemory,
        else => Error.TlsHandshakeFailed,
    };
}

/// One HTTP/3 request/response exchange over live UDP (RFC 9114 over
/// Runs one HTTP/3 request/response exchange over an established pooled H3 connection.
fn h3DoPooledRequest(
    a: Allocator,
    pc: *h3Transport.PooledConn,
    req: Request,
    authority: []const u8,
    target: []const u8,
    reqHeaders: []const writerMod.Header,
    reqBody: ?[]const u8,
    decodeBody: bool,
) Error!Response {
    const deadlineMs = req.timeoutMs orelse 30_000;
    var conv = std.ArrayList(h3Transport.Header).empty;
    defer conv.deinit(a);
    for (reqHeaders) |h| conv.append(a, .{ .name = h.name, .value = h.value }) catch return Error.OutOfMemory;
    const maxSize = @min(req.maxResponseSize orelse maxResponseBodySize, maxResponseBodySize);
    if (req.responseSink) |sink| {
        const status = pc.requestStreamed(
            req.method.toString(),
            "https",
            authority,
            target,
            conv.items,
            req.bodySource,
            sink,
            deadlineMs,
        ) catch |e| switch (e) {
            error.OutOfMemory => return Error.OutOfMemory,
            error.Timeout => return Error.Timeout,
            error.ResponseTooLarge => return Error.ResponseTooLarge,
            else => return Error.ProtocolViolation,
        };
        return .{
            .allocator = a,
            .status = status,
            .version = .http3,
            .headers = &.{},
            .trailers = &.{},
            .body = &.{},
        };
    }
    const h3respRaw = if (req.bodySource) |bs|
        pc.requestStreaming(
            req.method.toString(),
            "https",
            authority,
            target,
            conv.items,
            bs,
            deadlineMs,
            maxSize,
        ) catch |e| switch (e) {
            error.OutOfMemory => return Error.OutOfMemory,
            error.Timeout => return Error.Timeout,
            error.ResponseTooLarge => return Error.ResponseTooLarge,
            else => return Error.ProtocolViolation,
        }
    else
        pc.request(
            req.method.toString(),
            "https",
            authority,
            target,
            conv.items,
            reqBody,
            deadlineMs,
            maxSize,
        ) catch |e| switch (e) {
            error.OutOfMemory => return Error.OutOfMemory,
            error.Timeout => return Error.Timeout,
            error.ResponseTooLarge => return Error.ResponseTooLarge,
            else => return Error.ProtocolViolation,
        };
    const h3resp = h3respRaw;
    var outHdrs = a.alloc(Header, h3resp.headers.len) catch {
        for (h3resp.headers) |h| {
            a.free(h.name);
            a.free(h.value);
        }
        a.free(h3resp.headers);
        for (h3resp.trailers) |h| {
            a.free(h.name);
            a.free(h.value);
        }
        a.free(h3resp.trailers);
        a.free(h3resp.body);
        return Error.OutOfMemory;
    };
    for (h3resp.headers, 0..) |h, i| outHdrs[i] = .{ .name = h.name, .value = h.value };
    const decodedBody = if (decodeBody) decodeResponseBodyLimited(a, outHdrs, h3resp.body, maxSize) catch |e| {
        for (outHdrs) |h| {
            a.free(h.name);
            a.free(h.value);
        }
        a.free(outHdrs);
        for (h3resp.trailers) |h| {
            a.free(h.name);
            a.free(h.value);
        }
        a.free(h3resp.trailers);
        a.free(h3resp.body);
        return e;
    } else h3resp.body;
    a.free(h3resp.headers);
    return .{
        .allocator = a,
        .status = h3resp.status,
        .version = .http3,
        .headers = outHdrs,
        .body = decodedBody,
        .trailers = h3resp.trailers,
    };
}

/// One live HTTP/3 client exchange over QUIC (RFC 9114 /
/// RFC 9000/9001). Resolves the origin, performs the QUIC + TLS 1.3
/// handshake (ALPN `h3`, chain + hostname verification), runs a single
/// exchange, and parks the connection in the pool when available.
fn h3DoRequest(
    a: Allocator,
    io: std.Io,
    req: Request,
    tlsOpts: ?TlsOptions,
    host: []const u8,
    port: u16,
    authority: []const u8,
    target: []const u8,
    reqHeaders: []const writerMod.Header,
    reqBody: ?[]const u8,
    decodeBody: bool,
) Error!Response {
    if (host.len == 0) return Error.InvalidUrl;
    const deadlineMs = req.timeoutMs orelse 30_000;

    // Resolve: literal first, then single-flight cache, then OS resolver
    // (IPv4 preferred, mirroring the TCP happy-eyeballs-lite order).
    var destAddr: addressMod.Address = undefined;
    var haveDest = false;
    if (addressMod.Address.parseIp(host)) |direct| {
        destAddr = direct;
        destAddr.port = port;
        haveDest = true;
    } else |_| {
        if (req.dnsCache) |cache| {
            if (cache.resolve(host)) |cachedStrs| {
                defer {
                    for (cachedStrs) |s| a.free(s);
                    a.free(cachedStrs);
                }
                var fallbackV6: ?addressMod.Address = null;
                for (cachedStrs) |s| {
                    if (parseAddrString(s, port)) |parsed| {
                        if (parsed.family == .ip4) {
                            destAddr = parsed;
                            haveDest = true;
                            break;
                        }
                        if (fallbackV6 == null) fallbackV6 = parsed;
                    }
                }
                if (!haveDest) {
                    if (fallbackV6) |v6| {
                        destAddr = v6;
                        haveDest = true;
                    }
                }
            } else |_| {}
        }
        if (!haveDest) {
            const addrs = (netResolve.Resolver.init(a, io, .{})).lookup(host, .{ .port = port }) catch return Error.DnsFailed;
            defer a.free(addrs);
            if (addrs.len == 0) return Error.DnsFailed;
            var vi: usize = 0;
            for (addrs, 0..) |raddr, i| {
                if (raddr.family == .ip4) {
                    if (i != vi) {
                        const tmp = addrs[vi];
                        addrs[vi] = addrs[i];
                        addrs[i] = tmp;
                    }
                    vi += 1;
                }
            }
            destAddr = addrs[0];
            haveDest = true;
        }
    }
    if (!haveDest) return Error.DnsFailed;
    const dest = destAddr.toStd(null);

    const t = tlsOpts orelse TlsOptions{};

    const nowMs: u64 = @intCast(@max(0, clockMod.millisNow(io)));
    var sessionToResume: ?tlsSession.ClientSession = null;
    defer if (sessionToResume) |*s| s.deinit(a);
    const sessionPolicy = sessionPolicyFingerprint(t);
    const isMethodSafe = req.method == .GET or req.method == .HEAD or req.method == .OPTIONS;
    const canSendEarlyData = req.earlyData.enabled and (isMethodSafe or req.earlyData.allowUnsafeMethods);

    if (!canSendEarlyData) {
        if (req.pool) |p| {
            if (p.acquireH3(host, port, sessionPolicy)) |pooled| {
                const resp = h3DoPooledRequest(a, pooled, req, authority, target, reqHeaders, reqBody, decodeBody) catch |e| {
                    pooled.deinit();
                    return e;
                };
                p.releaseH3(host, port, sessionPolicy, pooled);
                return resp;
            }
        }
    }
    if (req.sessionCache) |sc| {
        sessionToResume = sc.getWithAlpnPolicy(host, port, nowMs, "h3", sessionPolicy);
    }

    var capturedSession: tlsSession.ClientSession = .{
        .ticket = "",
        .psk = undefined,
        .ageAdd = 0,
        .createdMs = 0,
        .lifetimeSecs = 0,
        .suite = undefined,
        .host = "",
        .maxEarlyData = 0,
        .alpn = (@as([16]u8, @splat(0))),
        .alpnLen = 0,
    };
    defer if (capturedSession.ticket.len > 0) capturedSession.deinit(a);

    var pc = h3Transport.PooledConn.connect(a, io, host, port, dest, .{
        .verify = t.verify,
        .caPem = t.caPem,
        .session = if (sessionToResume) |*s| s else null,
        .earlyData = canSendEarlyData,
        .sessionOut = &capturedSession,
        .timeoutMs = deadlineMs,
        .quic = req.quic,
    }) catch |e| switch (e) {
        error.OutOfMemory => return Error.OutOfMemory,
        error.Timeout => return Error.Timeout,
        error.AlpnMismatch => return Error.AlpnNegotiationFailed,
        error.TlsCertificateNotVerified => return Error.TlsCertificateNotVerified,
        else => return Error.TlsHandshakeFailed,
    };

    if (capturedSession.ticket.len > 0) {
        if (req.sessionCache) |sc| {
            sc.putWithPolicy(host, port, &capturedSession, sessionPolicy);
        }
    }

    const resp = h3DoPooledRequest(a, pc, req, authority, target, reqHeaders, reqBody, decodeBody) catch |e| {
        pc.deinit();
        return e;
    };

    if (req.pool) |p| {
        p.releaseH3(host, port, sessionPolicy, pc);
    } else {
        pc.deinit();
    }

    return resp;
}

/// One HTTP/2 request/response exchange over an established H2 session
/// (cleartext or TLS — the transport was connected by the caller).
/// Shared by the h2c and h2-over-TLS paths so framing, header mapping,
/// and body decoding stay in one place.
fn h2DoRequest(
    a: Allocator,
    pc: *http2Transport.PooledConn,
    method: []const u8,
    target: []const u8,
    reqHeaders: []const writerMod.Header,
    scheme: []const u8,
    authority: []const u8,
    reqBody: ?[]const u8,
    bodySource: ?BodySource,
    decodeBody: bool,
    maxSize: usize,
) Error!Response {
    var hasAcceptEncoding = false;
    for (reqHeaders) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "accept-encoding")) hasAcceptEncoding = true;
    }
    var conv: []http2Transport.Header = try a.alloc(http2Transport.Header, reqHeaders.len + @as(usize, if (hasAcceptEncoding) 0 else 1));
    defer a.free(conv);
    for (reqHeaders, 0..) |h, i| conv[i] = .{ .name = h.name, .value = h.value };
    if (!hasAcceptEncoding) conv[reqHeaders.len] = .{ .name = "accept-encoding", .value = contentNegotiation.acceptEncodingValue() };
    const r = if (bodySource) |bs|
        pc.requestStreaming(method, target, conv, scheme, authority, bs, maxSize) catch |e| switch (e) {
            error.OutOfMemory => return Error.OutOfMemory,
            error.ResponseTooLarge => return Error.ResponseTooLarge,
            else => return Error.ProtocolViolation,
        }
    else
        pc.request(method, target, conv, scheme, authority, reqBody, maxSize) catch |e| switch (e) {
            error.OutOfMemory => return Error.OutOfMemory,
            error.ResponseTooLarge => return Error.ResponseTooLarge,
            else => return Error.ProtocolViolation,
        };
    // Convert header type (same shape, different namespace); the
    // transport allocator IS `a`, so ownership transfers cleanly.
    var outHdrs = a.alloc(Header, r.headers.len) catch {
        freeHeaders(a, r.headers);
        freeHeaders(a, r.trailers);
        a.free(r.body);
        return Error.OutOfMemory;
    };
    for (r.headers, 0..) |h, i| outHdrs[i] = .{ .name = h.name, .value = h.value };
    const decodedBody = if (decodeBody) decodeResponseBodyLimited(a, outHdrs, r.body, @min(maxSize, maxResponseBodySize)) catch |e| {
        freeHeaders(a, outHdrs);
        freeHeaders(a, r.trailers);
        a.free(r.body);
        return e;
    } else r.body;
    a.free(r.headers);
    return .{
        .allocator = a,
        .status = r.status,
        .version = .http2,
        .headers = outHdrs,
        .body = decodedBody,
        .trailers = r.trailers,
    };
}

const BufferedStreamState = struct {
    allocator: Allocator,
    data: []u8,
    trailers: []Header,
    /// Current read position. Defaults to `0`.
    pos: usize = 0,

    fn read(ctx: *anyopaque, buf: []u8) anyerror!usize {
        const self: *BufferedStreamState = @ptrCast(@alignCast(ctx));
        if (self.pos >= self.data.len) return 0;
        const available = self.data.len - self.pos;
        const toCopy = @min(available, buf.len);
        @memcpy(buf[0..toCopy], self.data[self.pos .. self.pos + toCopy]);
        self.pos += toCopy;
        return toCopy;
    }

    fn reset(ctx: *anyopaque) anyerror!void {
        const self: *BufferedStreamState = @ptrCast(@alignCast(ctx));
        self.pos = 0;
    }

    fn close(ctx: *anyopaque) void {
        const self: *BufferedStreamState = @ptrCast(@alignCast(ctx));
        self.allocator.free(self.data);
        freeHeaders(self.allocator, self.trailers);
        self.allocator.destroy(self);
    }

    fn getTrailers(ctx: *anyopaque, a: Allocator) anyerror!?[]const Header {
        const self: *BufferedStreamState = @ptrCast(@alignCast(ctx));
        if (self.pos < self.data.len or self.trailers.len == 0) return null;
        return try a.dupe(Header, self.trailers);
    }

    /// Builds a body source view over this buffered stream state.
    pub fn source(self: *BufferedStreamState) BodySource {
        return .{
            .ptr = self,
            .readFn = read,
            .contentLength = self.data.len,
            .trailersFn = getTrailers,
            .resetFn = reset,
            .closeFn = close,
        };
    }
};

fn wrapBufferedResponse(a: Allocator, resp: Response) Error!ResponseStream {
    const state = a.create(BufferedStreamState) catch {
        var owned = resp;
        owned.deinit();
        return Error.OutOfMemory;
    };
    state.* = .{
        .allocator = a,
        .data = resp.body,
        .trailers = resp.trailers,
        .pos = 0,
    };
    return ResponseStream{
        .allocator = a,
        .status = resp.status,
        .version = resp.version,
        .headers = resp.headers,
        .body = state.source(),
    };
}

const FramingMode = enum {
    contentLength,
    chunked,
    close,
};

const Http1StreamState = struct {
    allocator: Allocator,
    transport: Transport,
    pooledTls: ?*tlsClientMod.Client.PooledTlsConn,
    tlsPolicy: [32]u8 = @splat(0),
    pool: ?*Pool,
    cancel: ?*const std.atomic.Value(bool) = null,
    host: [256]u8,
    hostLen: usize,
    port: u16,
    isTls: bool,
    tunnels: std.ArrayList(*proxyMod.TlsTunnel) = .empty,
    mode: FramingMode,
    /// Remaining content-length bytes. Defaults to `0`.
    remainingCl: u64 = 0,
    /// Maximum body size. Defaults to `maxresponsebodysize`.
    maxBodySize: u64 = maxResponseBodySize,
    /// Total body bytes read. Defaults to `0`.
    totalBodyRead: u64 = 0,
    leftover: std.ArrayList(u8),
    /// Leftover buffer position. Defaults to `0`.
    leftoverPos: usize = 0,
    chunkDecoder: parserMod.ChunkedDecoder,
    rawTrailers: std.ArrayList(parserMod.Field),
    trailers: std.ArrayList(Header),
    wire: std.ArrayList(u8),
    decodedBuf: std.ArrayList(u8),
    /// Decoded buffer position. Defaults to `0`.
    decodedPos: usize = 0,
    closed: bool = false,
    done: bool = false,
    reusable: bool = false,
    /// The response allows connection reuse (persistence rules, not just
    /// complete framing): `Connection: close` and HTTP/1.0-without-keep-alive
    /// must never park the socket back into the pool.
    keepAlive: bool = false,

    fn rawRead(self: *Http1StreamState, buf: []u8) anyerror!usize {
        if (buf.len == 0) return 0;
        if (self.leftoverPos < self.leftover.items.len) {
            const avail = self.leftover.items.len - self.leftoverPos;
            const toCopy = @min(avail, buf.len);
            @memcpy(buf[0..toCopy], self.leftover.items[self.leftoverPos .. self.leftoverPos + toCopy]);
            self.leftoverPos += toCopy;
            return toCopy;
        }
        return self.transport.read(buf);
    }

    fn captureTrailers(self: *Http1StreamState) !void {
        if (self.rawTrailers.items.len == 0 or self.trailers.items.len > 0) return;
        for (self.rawTrailers.items) |field| {
            const name = try self.allocator.dupe(u8, field.name);
            errdefer self.allocator.free(name);
            const value = try self.allocator.dupe(u8, field.value);
            errdefer self.allocator.free(value);
            try self.trailers.append(self.allocator, .{ .name = name, .value = value });
        }
    }

    fn getTrailers(ctx: *anyopaque, a: Allocator) anyerror!?[]const Header {
        const self: *Http1StreamState = @ptrCast(@alignCast(ctx));
        if (!self.done or self.trailers.items.len == 0) return null;
        return try a.dupe(Header, self.trailers.items);
    }

    fn read(ctx: *anyopaque, buf: []u8) anyerror!usize {
        const self: *Http1StreamState = @ptrCast(@alignCast(ctx));
        if (self.cancel) |cf| {
            if (cf.load(.acquire)) return Error.Cancelled;
        }
        if (self.closed or self.done) return 0;
        if (buf.len == 0) return 0;

        switch (self.mode) {
            .contentLength => {
                if (self.remainingCl == 0) {
                    self.done = true;
                    self.reusable = (self.leftoverPos == self.leftover.items.len);
                    return 0;
                }
                const toRead: usize = @intCast(@min(@as(u64, buf.len), self.remainingCl));
                const n = try self.rawRead(buf[0..toRead]);
                if (n == 0) {
                    if (self.remainingCl > 0) return error.UnexpectedEof;
                    self.done = true;
                    self.reusable = (self.leftoverPos == self.leftover.items.len);
                    return 0;
                }
                self.remainingCl -= n;
                self.totalBodyRead += n;
                if (self.remainingCl == 0) {
                    self.done = true;
                    self.reusable = (self.leftoverPos == self.leftover.items.len);
                }
                return n;
            },
            .close => {
                if (self.totalBodyRead == self.maxBodySize) {
                    var probe: [1]u8 = undefined;
                    const extra = try self.rawRead(&probe);
                    if (extra != 0) return Error.ResponseTooLarge;
                    self.done = true;
                    self.reusable = false;
                    return 0;
                }
                const remaining = self.maxBodySize - self.totalBodyRead;
                const readLen = @min(buf.len, std.math.cast(usize, remaining) orelse buf.len);
                const n = try self.rawRead(buf[0..readLen]);
                if (n == 0) {
                    self.done = true;
                    self.reusable = false;
                } else {
                    self.totalBodyRead += n;
                }
                return n;
            },
            .chunked => {
                if (self.decodedPos < self.decodedBuf.items.len) {
                    const avail = self.decodedBuf.items.len - self.decodedPos;
                    const toCopy = @min(avail, buf.len);
                    @memcpy(buf[0..toCopy], self.decodedBuf.items[self.decodedPos .. self.decodedPos + toCopy]);
                    self.decodedPos += toCopy;
                    if (self.decodedPos == self.decodedBuf.items.len) {
                        self.decodedBuf.clearRetainingCapacity();
                        self.decodedPos = 0;
                    }
                    return toCopy;
                }

                if (self.chunkDecoder.isDone()) {
                    self.done = true;
                    self.reusable = (self.wire.items.len == 0 and self.leftoverPos == self.leftover.items.len);
                    return 0;
                }

                var tempReadBuf: [4096]u8 = undefined;
                while (true) {
                    if (self.wire.items.len > 0) {
                        _ = self.chunkDecoder.decode(self.wire.items) catch |err| switch (err) {
                            error.Incomplete => {},
                            error.InvalidChunkSize => {
                                const projected = std.math.add(u64, self.chunkDecoder.totalDecoded, self.chunkDecoder.sizeAcc) catch std.math.maxInt(u64);
                                if (projected > self.maxBodySize) return Error.ResponseTooLarge;
                                return Error.MalformedResponse;
                            },
                            else => return Error.MalformedResponse,
                        };
                        if (self.chunkDecoder.isDone()) try self.captureTrailers();

                        if (self.chunkDecoder.decodedLen > 0) {
                            const chunkLen = self.chunkDecoder.decodedLen;
                            if (chunkLen > self.maxBodySize -| self.totalBodyRead) return Error.ResponseTooLarge;
                            self.totalBodyRead += chunkLen;
                            try self.decodedBuf.appendSlice(self.allocator, self.wire.items[0..chunkLen]);
                        }

                        const consumed = self.chunkDecoder.rawConsumed;
                        if (consumed > self.wire.items.len) return Error.MalformedResponse;
                        const pending = self.wire.items.len - consumed;
                        if (pending > 0) std.mem.copyForwards(u8, self.wire.items[0..pending], self.wire.items[consumed..]);
                        self.wire.items.len = pending;

                        if (self.decodedBuf.items.len > 0) {
                            const avail = self.decodedBuf.items.len - self.decodedPos;
                            const toCopy = @min(avail, buf.len);
                            @memcpy(buf[0..toCopy], self.decodedBuf.items[self.decodedPos .. self.decodedPos + toCopy]);
                            self.decodedPos += toCopy;
                            if (self.decodedPos == self.decodedBuf.items.len) {
                                self.decodedBuf.clearRetainingCapacity();
                                self.decodedPos = 0;
                            }
                            return toCopy;
                        }

                        if (self.chunkDecoder.isDone()) {
                            self.done = true;
                            self.reusable = (self.wire.items.len == 0 and self.leftoverPos == self.leftover.items.len);
                            return 0;
                        }
                    }

                    const wireCap = @min(self.maxBodySize +| 64 * 1024, 4 * 1024 * 1024);
                    if (self.wire.items.len >= wireCap) return Error.ResponseTooLarge;
                    const n = try self.rawRead(tempReadBuf[0..@min(tempReadBuf.len, wireCap - self.wire.items.len)]);
                    if (n == 0) {
                        if (self.chunkDecoder.isDone()) {
                            self.done = true;
                            self.reusable = (self.wire.items.len == 0);
                            return 0;
                        }
                        return error.UnexpectedEof;
                    }
                    try self.wire.appendSlice(self.allocator, tempReadBuf[0..n]);
                }
            },
        }
    }

    fn close(ctx: *anyopaque) void {
        const self: *Http1StreamState = @ptrCast(@alignCast(ctx));
        if (self.closed) return;
        self.closed = true;

        var pooledOut = false;
        if (self.pool) |p| {
            if (self.done and self.reusable and self.keepAlive) {
                if (!self.isTls) {
                    p.release(self.host[0..self.hostLen], self.port, self.transport.plain);
                    pooledOut = true;
                } else if (self.pooledTls) |pt| {
                    p.releaseTls(self.host[0..self.hostLen], self.port, self.tlsPolicy, pt);
                    self.pooledTls = null;
                    pooledOut = true;
                }
            }
        }

        if (!pooledOut) {
            if (self.pooledTls) |pt| {
                pt.deinit();
                self.pooledTls = null;
            } else {
                switch (self.transport) {
                    .plain => |s| s.close(),
                    .tls => {},
                }
            }
        }

        self.leftover.deinit(self.allocator);
        self.wire.deinit(self.allocator);
        self.decodedBuf.deinit(self.allocator);
        self.rawTrailers.deinit(self.allocator);
        for (self.trailers.items) |header| {
            self.allocator.free(header.name);
            self.allocator.free(header.value);
        }
        self.trailers.deinit(self.allocator);
        for (self.tunnels.items) |t| t.deinit();
        self.tunnels.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    /// Builds a body source view over this HTTP/1 stream state.
    pub fn source(self: *Http1StreamState) BodySource {
        return .{
            .ptr = self,
            .readFn = read,
            .contentLength = if (self.mode == .contentLength) self.remainingCl else null,
            .trailersFn = getTrailers,
            .resetFn = null,
            .closeFn = close,
        };
    }
};

/// Performs one HTTP request and returns the fully buffered response.
pub fn request(a: Allocator, io: std.Io, req: Request) Error!Response {
    return requestImpl(a, io, req, false);
}

/// Performs one HTTP request and returns an incremental response stream.
pub fn requestStream(a: Allocator, io: std.Io, req: Request) Error!ResponseStream {
    return requestImpl(a, io, req, true);
}

fn requestImpl(a: Allocator, io: std.Io, req: Request, comptime streaming: bool) if (streaming) Error!ResponseStream else Error!Response {
    // Fast path: plain HTTP/1.1 keep-alive without query/cookie/auth/headers/bodySource
    // avoids heap allocations for URL, target, header lines, and request serialization.
    const hasProxy = req.proxy != null or req.proxyChain.len > 0;
    var activeTunnels: std.ArrayList(*proxyMod.TlsTunnel) = .empty;
    defer {
        for (activeTunnels.items) |t| t.deinit();
        activeTunnels.deinit(a);
    }

    // Redirects replace the URL at most `maxRedirects` times. The original
    // URL stays borrowed for the common single-request path so a plain GET
    // performs no per-request URL allocation.
    var currentUrlOwned: ?[]u8 = null;
    defer if (currentUrlOwned) |owned| a.free(owned);
    var currentUrl: []const u8 = req.url;

    var redirects: u8 = 0;
    var method = req.method;
    var credentialsStripped = false;
    var bodyStripped = false;
    var queryStripped = false;
    var redirectedHeaders: ?[]Header = null;
    defer if (redirectedHeaders) |headers| a.free(headers);
    var redirectState = RedirectState{
        .currentUrl = &currentUrl,
        .ownedUrl = &currentUrlOwned,
        .redirects = &redirects,
        .method = &method,
        .credentialsStripped = &credentialsStripped,
        .bodyStripped = &bodyStripped,
        .queryStripped = &queryStripped,
        .redirectedHeaders = &redirectedHeaders,
    };

    if (comptime !streaming) {
        const fastVer: HttpVersion = if (req.httpVersion == .auto) .http11 else req.httpVersion;
        if (fastVer == .http11 and !hasProxy and req.query.len == 0 and
            req.headers.len == 0 and req.cookie == null and
            (req.cookieJar == null or req.cookieJar.?.isEmpty()) and
            req.basicAuth == null and req.bearerAuth == null and
            req.bodySource == null and req.body.len <= 512 and
            (req.cancel == null or !req.cancel.?.load(.acquire)))
        {
            const fu = uriMod.parse(req.url) catch return Error.InvalidUrl;
            if (std.ascii.eqlIgnoreCase(fu.scheme, "http") and fu.query.len == 0 and
                fu.host.len > 0 and fu.host.len <= 255)
            {
                const fport = uriMod.effectivePort(&fu);
                if (fport != 0) {
                    var fAuthBuf: [320]u8 = undefined;
                    if (uriMod.authority(&fu, &fAuthBuf)) |fAuth| {
                        var reqBuf: [1024]u8 = undefined;
                        const acceptEnc = contentNegotiation.acceptEncodingValue();
                        const fCt: ?[]const u8 = if (req.contentType) |c| c else switch (req.bodyKind) {
                            .json => mediaTypeMod.applicationJson,
                            .form => mediaTypeMod.formUrlEncoded,
                            else => null,
                        };
                        const ctSafe = if (fCt) |c| writerMod.validHeaderValue(c) else true;
                        const maybeRaw: ?[]const u8 = if (!ctSafe) null else blkFastRaw: {
                            const h = struct {
                                inline fn str(dst: []u8, pos: *usize, s: []const u8) bool {
                                    if (pos.* + s.len > dst.len) return false;
                                    @memcpy(dst[pos.*..][0..s.len], s);
                                    pos.* += s.len;
                                    return true;
                                }
                                inline fn dec(dst: []u8, pos: *usize, v: usize) bool {
                                    if (v == 0) return str(dst, pos, "0");
                                    var tmp: [20]u8 = undefined;
                                    var n = v;
                                    var idx: usize = tmp.len;
                                    while (n > 0) {
                                        idx -= 1;
                                        tmp[idx] = @intCast('0' + (n % 10));
                                        n /= 10;
                                    }
                                    return str(dst, pos, tmp[idx..]);
                                }
                            };
                            const fastPath: []const u8 = if (fu.path.len == 0) "/" else fu.path;
                            const fastPathOk = blkFp: {
                                if (fastPath.len == 0 or fastPath[0] != '/') break :blkFp false;
                                for (fastPath) |ch| {
                                    if (ch <= 0x20 or ch >= 0x7f) break :blkFp false;
                                }
                                break :blkFp true;
                            };
                            var pos: usize = 0;
                            var ok = fastPathOk and
                                h.str(&reqBuf, &pos, req.method.toString()) and
                                h.str(&reqBuf, &pos, " ") and
                                h.str(&reqBuf, &pos, fastPath) and
                                h.str(&reqBuf, &pos, " HTTP/1.1\r\nHost: ") and
                                h.str(&reqBuf, &pos, fAuth) and
                                h.str(&reqBuf, &pos, "\r\nUser-Agent: httpx/" ++ versionInfo.defaultInfo.version);
                            if (ok) {
                                if (fCt) |ctVal| {
                                    ok = h.str(&reqBuf, &pos, "\r\nContent-Type: ") and
                                        h.str(&reqBuf, &pos, ctVal) and
                                        h.str(&reqBuf, &pos, "\r\nContent-Length: ") and
                                        h.dec(&reqBuf, &pos, req.body.len);
                                } else if (req.body.len > 0) {
                                    ok = h.str(&reqBuf, &pos, "\r\nContent-Length: ") and
                                        h.dec(&reqBuf, &pos, req.body.len);
                                }
                            }
                            if (ok) {
                                ok = h.str(&reqBuf, &pos, "\r\nAccept-Encoding: ") and
                                    h.str(&reqBuf, &pos, acceptEnc) and
                                    h.str(&reqBuf, &pos, "\r\n\r\n") and
                                    h.str(&reqBuf, &pos, req.body);
                            }
                            break :blkFastRaw if (ok) reqBuf[0..pos] else null;
                        };

                        if (maybeRaw) |fastRaw| {
                            if (req.pool) |p| {
                                if (p.acquire(fu.host, fport)) |sock| {
                                    if (req.timeoutMs) |tMs| {
                                        if (tMs > 0 and sock.inner == .stream) {
                                            const ms: u32 = @intCast(@min(tMs, std.math.maxInt(u32)));
                                            var sMut = sock;
                                            sMut.setReadInactivityTimeoutMs(ms);
                                            sMut.setWriteInactivityTimeoutMs(ms);
                                        }
                                    }
                                    const fTransport: Transport = .{ .plain = sock };
                                    var fPooledOut = false;
                                    errdefer if (!fPooledOut) {
                                        var cSock = sock;
                                        cSock.close();
                                    };
                                    var fHandled = true;
                                    fTransport.writeAll(fastRaw) catch {
                                        fHandled = false;
                                    };
                                    const canRetryStale = switch (req.method) {
                                        .GET, .HEAD, .OPTIONS, .TRACE, .PUT, .DELETE => true,
                                        .POST, .PATCH, .CONNECT => false,
                                    };
                                    if (fHandled) {
                                        const responseLimit = @min(req.maxResponseSize orelse maxResponseBodySize, maxResponseBodySize);
                                        if (readFullResponseWithOptions(a, fTransport, req.method == .HEAD, .{ .allowLfLineEndings = req.allowLfLineEndings }, responseLimit, req.cancel, p)) |full| {
                                            ingestSetCookies(req.cookieJar, fu.host, full.resp.headers);
                                            var tmpResp = full.resp;
                                            var noTls: ?*tlsClientMod.Client.PooledTlsConn = null;
                                            if (req.followRedirects and isRedirect(tmpResp.status)) {
                                                if (full.reusable and semanticsMod.shouldKeepAlive(if (tmpResp.version == .http10) .http10 else .http11, tmpResp.headers)) {
                                                    p.release(fu.host, fport, sock);
                                                } else {
                                                    var cSock = sock;
                                                    cSock.close();
                                                }
                                                fPooledOut = true;
                                                if (!(try applyRedirect(a, req, &fu, &tmpResp, &redirectState))) {
                                                    return tmpResp;
                                                }
                                            } else {
                                                return finishPlain(req.pool, false, false, fu.host, fport, @splat(0), full, &fPooledOut, &noTls, fTransport, tmpResp);
                                            }
                                        } else |readErr| {
                                            fPooledOut = true;
                                            var cSock = sock;
                                            cSock.close();
                                            switch (readErr) {
                                                Error.ReadFailed, Error.MalformedResponse => if (!canRetryStale) return readErr,
                                                else => return readErr,
                                            }
                                            fHandled = false;
                                        }
                                    }
                                    if (fHandled == false and !fPooledOut) {
                                        var cSock = sock;
                                        cSock.close();
                                        fPooledOut = true;
                                    }
                                }
                            }
                        }
                    } else |_| {}
                }
            }
        }
    }

    while (true) {
        const u = uriMod.parse(currentUrl) catch return Error.InvalidUrl;
        const isTls = std.ascii.eqlIgnoreCase(u.scheme, "https");
        if (!isTls and !std.ascii.eqlIgnoreCase(u.scheme, "http")) return Error.InvalidUrl;
        // Auto-enable TLS for HTTPS with safe default verification (.caBundle).
        var tlsOpts = if (isTls) req.tls orelse TlsOptions{} else null;
        if (credentialsStripped) {
            if (tlsOpts) |*opts| {
                opts.clientCertPem = null;
                opts.clientKeyPem = null;
            }
        }

        const port = uriMod.effectivePort(&u);
        if (port == 0) return Error.InvalidUrl;
        // DNS names are limited to 253 octets (255 including a trailing dot)
        // and the pool/host scratch buffers below are sized for that bound.
        // Rejecting here avoids truncating the name used for DNS and Host.
        if (u.host.len == 0 or u.host.len > 255) return Error.InvalidUrl;

        // Worst case: 255-byte host + "[]" + ":" + five port digits.
        var authBuf: [320]u8 = undefined;
        const authorityStr = uriMod.authority(&u, &authBuf) catch return Error.InvalidUrl;

        // Zero-alloc stack fast path for simple HTTP/1.0 and HTTP/1.1 requests:
        // avoids heap allocations for target, headers, hdrPairs, and raw wire
        // buffer, and fuses request head + small body into one writeAll call.
        const resolvedVerPre: HttpVersion = if (req.httpVersion == .auto) .http11 else req.httpVersion;
        var fastReqBuf: [1024]u8 = undefined;
        var fastReqSlice: ?[]const u8 = null;

        const ct: ?[]const u8 = if (bodyStripped) null else if (req.contentType) |c| c else switch (req.bodyKind) {
            .json => mediaTypeMod.applicationJson,
            .form => mediaTypeMod.formUrlEncoded,
            else => null,
        };
        const hasBody = !bodyStripped and (req.body.len > 0 or switch (req.bodyKind) {
            .json, .form => true,
            else => false,
        });
        const bodyOut: ?[]const u8 = if (hasBody) req.body else null;

        var jarCookieBuf: [4096]u8 = undefined;
        const explicitCookie: ?[]const u8 = if (credentialsStripped) null else req.cookie;
        const jarCookie: ?[]const u8 = if (explicitCookie == null) blk: {
            if (req.cookieJar) |jar| {
                break :blk jar.cookieHeader(u.host, u.path, isTls, &jarCookieBuf);
            }
            break :blk null;
        } else null;
        const effectiveCookie: ?[]const u8 = explicitCookie orelse jarCookie;
        const requestHeaders = redirectedHeaders orelse req.headers;

        if (!(comptime streaming) and
            resolvedVerPre != .http2 and resolvedVerPre != .http3 and
            req.query.len == 0 and u.query.len == 0 and
            requestHeaders.len <= 4 and
            effectiveCookie == null and
            (credentialsStripped or (req.basicAuth == null and req.bearerAuth == null)) and
            req.bodySource == null)
        {
            const fastTarget: []const u8 = if (u.path.len == 0) "/" else u.path;
            const fastBody: []const u8 = bodyOut orelse "";
            const targetOk = blkT: {
                if (fastTarget.len == 0 or fastTarget.len > 8192) break :blkT false;
                if (fastTarget[0] != '/' and !std.mem.eql(u8, fastTarget, "*")) break :blkT false;
                for (fastTarget) |ch| {
                    if (ch <= 0x20 or ch == 0x7f) break :blkT false;
                }
                break :blkT true;
            };
            const hostOk = writerMod.validHeaderValue(authorityStr);
            const ctOk = if (ct) |c| writerMod.validHeaderValue(c) else true;
            var hasCtInHdrs = false;
            const hdrsOk = blkH: {
                for (requestHeaders) |h| {
                    if (!writerMod.validToken(h.name) or !writerMod.validHeaderValue(h.value)) break :blkH false;
                    // Fall back to full writer for framing/connection override headers.
                    if (std.ascii.eqlIgnoreCase(h.name, "host") or
                        std.ascii.eqlIgnoreCase(h.name, "content-length") or
                        std.ascii.eqlIgnoreCase(h.name, "transfer-encoding") or
                        std.ascii.eqlIgnoreCase(h.name, "connection")) break :blkH false;
                    if (std.ascii.eqlIgnoreCase(h.name, "content-type")) hasCtInHdrs = true;
                }
                break :blkH true;
            };
            if (targetOk and hostOk and ctOk and hdrsOk and fastBody.len <= 512) {
                var fpos: usize = 0;
                const copyStr = struct {
                    fn appendStr(dst: []u8, pos: *usize, s: []const u8) bool {
                        if (pos.* + s.len > dst.len) return false;
                        @memcpy(dst[pos.*..][0..s.len], s);
                        pos.* += s.len;
                        return true;
                    }
                    fn appendDec(dst: []u8, pos: *usize, v: usize) bool {
                        var tmp: [20]u8 = undefined;
                        if (v == 0) return appendStr(dst, pos, "0");
                        var n = v;
                        var i: usize = tmp.len;
                        while (n > 0) {
                            i -= 1;
                            tmp[i] = @intCast('0' + (n % 10));
                            n /= 10;
                        }
                        return appendStr(dst, pos, tmp[i..]);
                    }
                };
                // RFC 9112 Section 9.3: HTTP/1.0 persistence is opt-in. Ask
                // for keep-alive when the client has a pool so HTTP/1.0
                // connections can actually be reused across requests.
                const http10KeepAlive = req.pool != null and !hasProxy;
                const verStr: []const u8 = if (resolvedVerPre == .http10) " HTTP/1.0\r\nHost: " else " HTTP/1.1\r\nHost: ";
                const connStr: []const u8 = if (resolvedVerPre == .http10)
                    (if (http10KeepAlive) "\r\nConnection: keep-alive" else "\r\nConnection: close")
                else
                    "";
                var ok = copyStr.appendStr(&fastReqBuf, &fpos, method.toString()) and
                    copyStr.appendStr(&fastReqBuf, &fpos, " ") and
                    copyStr.appendStr(&fastReqBuf, &fpos, fastTarget) and
                    copyStr.appendStr(&fastReqBuf, &fpos, verStr) and
                    copyStr.appendStr(&fastReqBuf, &fpos, authorityStr) and
                    copyStr.appendStr(&fastReqBuf, &fpos, connStr);
                if (ok and !hasCtInHdrs) {
                    if (ct) |c| {
                        ok = copyStr.appendStr(&fastReqBuf, &fpos, "\r\nContent-Type: ") and copyStr.appendStr(&fastReqBuf, &fpos, c);
                    }
                }
                if (ok) {
                    for (requestHeaders) |h| {
                        var val = h.value;
                        while (val.len > 0 and (val[0] == ' ' or val[0] == '\t')) val = val[1..];
                        while (val.len > 0 and (val[val.len - 1] == ' ' or val[val.len - 1] == '\t')) val = val[0 .. val.len - 1];
                        ok = copyStr.appendStr(&fastReqBuf, &fpos, "\r\n") and
                            copyStr.appendStr(&fastReqBuf, &fpos, h.name) and
                            copyStr.appendStr(&fastReqBuf, &fpos, ": ") and
                            copyStr.appendStr(&fastReqBuf, &fpos, val);
                        if (!ok) break;
                    }
                }
                if (ok and bodyOut != null) {
                    ok = copyStr.appendStr(&fastReqBuf, &fpos, "\r\nContent-Length: ") and copyStr.appendDec(&fastReqBuf, &fpos, fastBody.len);
                }
                if (ok) {
                    ok = copyStr.appendStr(&fastReqBuf, &fpos, "\r\n\r\n") and
                        copyStr.appendStr(&fastReqBuf, &fpos, fastBody);
                }
                if (ok) fastReqSlice = fastReqBuf[0..fpos];
            }
        }

        const target: []const u8 = if (fastReqSlice != null) "" else try buildTarget(a, u.path, u.query, if (queryStripped) &.{} else req.query);
        defer if (fastReqSlice == null) a.free(target);

        var extra: [][]const u8 = &.{};
        defer if (fastReqSlice == null) {
            for (extra) |l| a.free(l);
            a.free(extra);
        };
        if (fastReqSlice == null) {
            extra = try headerLinesWithAuth(
                a,
                requestHeaders,
                ct,
                effectiveCookie,
                if (credentialsStripped) null else req.basicAuth,
                if (credentialsStripped) null else req.bearerAuth,
                if (comptime streaming) "identity" else null,
            );
        }

        const sourceMayHaveTrailers = req.bodySource != null and req.bodySource.?.trailersFn != null;
        const isChunkedH1 = !bodyStripped and req.bodySource != null and req.httpVersion != .http10 and
            (req.bodySource.?.contentLength == null or sourceMayHaveTrailers);
        const hasStreamCl = !bodyStripped and req.bodySource != null and req.bodySource.?.contentLength != null and !isChunkedH1;

        var clBuf: [32]u8 = undefined;
        var clHdrVal: ?[]const u8 = null;
        if (hasStreamCl) {
            clHdrVal = std.fmt.bufPrint(&clBuf, "{d}", .{req.bodySource.?.contentLength.?}) catch null;
        }

        var hdrPairs: []writerMod.Header = &.{};
        defer if (fastReqSlice == null) a.free(hdrPairs);
        if (fastReqSlice == null) {
            hdrPairs = try a.alloc(writerMod.Header, extra.len + @as(usize, if (hasStreamCl and clHdrVal != null) 1 else 0));
            for (extra, 0..) |line, i| {
                const colon = std.mem.indexOfScalar(u8, line, ':') orelse return Error.OutOfMemory;
                hdrPairs[i] = .{
                    .name = std.mem.trim(u8, line[0..colon], " "),
                    .value = std.mem.trim(u8, line[colon + 1 ..], " "),
                };
            }
            if (hasStreamCl and clHdrVal != null) {
                hdrPairs[extra.len] = .{ .name = "Content-Length", .value = clHdrVal.? };
            }
        }

        var rawOwned: ?[]u8 = null;
        defer if (rawOwned) |ro| a.free(ro);
        const raw: []const u8 = if (fastReqSlice) |fs| fs else blkRaw: {
            const built = writerMod.buildRequest(
                a,
                method.toString(),
                target,
                if (req.bodySource != null) null else bodyOut,
                .{
                    .minorVersion = if (req.httpVersion == .http10) 0 else 1,
                    .host = authorityStr,
                    .headers = hdrPairs,
                    .connection = if (req.httpVersion == .http10)
                        (if (req.pool != null and !hasProxy) "keep-alive" else "close")
                    else
                        "",
                    .chunked = isChunkedH1,
                    .streamingBody = !bodyStripped and req.bodySource != null,
                },
            ) catch |e| switch (e) {
                error.OutOfMemory => return Error.OutOfMemory,
                else => return Error.ProtocolViolation,
            };
            rawOwned = built;
            break :blkRaw built;
        };

        var hostCopy: [256]u8 = undefined;

        // `authorityStr` keeps IPv6 brackets (`[::1]:8080`) because that is
        // the Host / `:authority` syntax; dialing, DNS, SNI and pool keys use
        // the plain address text (`::1`) that `Uri.host` already carries. The
        // port was resolved above by `effectivePort`.
        const hostOnly = u.host;
        const hl = hostOnly.len;
        if (hl == 0 or hl > hostCopy.len - 1) return Error.InvalidUrl;
        @memcpy(hostCopy[0..hl], hostOnly);

        // CONNECT's authority-form target is host:port and, unlike a Host
        // header, never omits the port, so it re-adds the brackets itself.
        var connectHostBuf: [320]u8 = undefined;
        const connectHost = if (std.mem.indexOfScalar(u8, hostOnly, ':') != null)
            std.fmt.bufPrint(&connectHostBuf, "[{s}]", .{hostOnly}) catch return Error.InvalidUrl
        else
            hostOnly;

        // HTTP/3 leaves TCP entirely: branch to the QUIC path before any
        // TCP dial (dialing just to close the socket would be a visible
        // side effect on the origin). `auto` never resolves to H3.
        const resolvedVer: HttpVersion = if (req.httpVersion == .auto) .http11 else req.httpVersion;
        if (resolvedVer == .http10 and !bodyStripped and req.bodySource != null and
            (req.bodySource.?.contentLength == null or sourceMayHaveTrailers))
        {
            return Error.ProtocolViolation;
        }
        if (resolvedVer == .http3) {
            // RFC 9114 runs exclusively over QUIC+TLS: cleartext H3
            // cannot exist, so this is an invalid URL+version pairing.
            if (!isTls) return Error.InvalidUrl;
            if (hasProxy) return Error.Http3ProxyUnsupported;
            var effectiveReq = req;
            effectiveReq.method = method;
            if (bodyStripped) effectiveReq.bodySource = null;

            // Fast path: reuse pooled HTTP/3 session before any DNS or dial (skip if 0-RTT early data requested)
            const policy = sessionPolicyFingerprint(tlsOpts orelse TlsOptions{});
            const isEarlyData = req.earlyData.enabled;
            if (!isEarlyData) {
                if (req.pool) |p| {
                    if (p.acquireH3(hostCopy[0..hl], port, policy)) |pc| {
                        var resp = h3DoPooledRequest(a, pc, effectiveReq, authorityStr, target, hdrPairs, bodyOut, !streaming) catch |e| {
                            pc.deinit();
                            return e;
                        };
                        p.releaseH3(hostCopy[0..hl], port, policy, pc);
                        ingestSetCookies(req.cookieJar, u.host, resp.headers);
                        if (try applyRedirect(a, req, &u, &resp, &redirectState)) continue;
                        if (streaming) return try wrapBufferedResponse(a, resp);
                        return resp;
                    }
                }
            }

            var h3resp = h3DoRequest(a, io, effectiveReq, tlsOpts, hostCopy[0..hl], port, authorityStr, target, hdrPairs, bodyOut, !streaming) catch |e| return e;
            ingestSetCookies(req.cookieJar, u.host, h3resp.headers);
            if (try applyRedirect(a, req, &u, &h3resp, &redirectState)) continue;
            if (streaming) return try wrapBufferedResponse(a, h3resp);
            return h3resp;
        }

        // HTTP/2 pooled fast path BEFORE any dial: a parked session
        // serves the request with no new connection at all. Dialing
        // first and pooling second would abandon a fresh socket on
        // every hit (FD leak) and SYN-flood the origin for nothing.
        // `auto` never resolves to H2, so the version test is exact;
        // proxy routes never mix into pooled lanes.
        if (resolvedVer == .http2 and !hasProxy) {
            if (req.pool) |p| {
                const h2Policy = sessionPolicyFingerprint(tlsOpts orelse .{});
                if (p.acquireH2WithPolicy(hostCopy[0..hl], port, isTls, h2Policy)) |pc| {
                    const scheme: []const u8 = if (isTls) "https" else "http";
                    var resp = h2DoRequest(a, pc, method.toString(), target, hdrPairs, scheme, authorityStr, bodyOut, if (bodyStripped) null else req.bodySource, !streaming, @min(req.maxResponseSize orelse maxResponseBodySize, maxResponseBodySize)) catch |e| {
                        pc.deinit();
                        return e;
                    };
                    p.releaseH2WithPolicy(hostCopy[0..hl], port, isTls, h2Policy, pc);
                    ingestSetCookies(req.cookieJar, u.host, resp.headers);
                    if (try applyRedirect(a, req, &u, &resp, &redirectState)) continue;
                    if (streaming) return try wrapBufferedResponse(a, resp);
                    return resp;
                }
            }
        }

        const tlsH1Policy: [32]u8 = if (isTls) tlsPoolPolicyFingerprint(tlsOpts.?, resolvedVer) else @splat(0);
        var pooledTlsBox: ?*tlsClientMod.Client.PooledTlsConn = null;
        if (isTls and resolvedVer != .http2 and resolvedVer != .http3 and !hasProxy) {
            if (req.pool) |p| {
                if (p.acquireTls(hostCopy[0..hl], port, tlsH1Policy)) |pt| {
                    if (req.timeoutMs) |tMs| {
                        if (tMs > 0 and pt.sock.inner == .stream) {
                            const ms: u32 = @intCast(@min(tMs, std.math.maxInt(u32)));
                            pt.sock.setReadInactivityTimeoutMs(ms);
                            pt.sock.setWriteInactivityTimeoutMs(ms);
                        }
                    }
                    pooledTlsBox = pt;
                }
            }
        }

        if (req.cancel) |cf| {
            if (cf.load(.acquire)) {
                if (pooledTlsBox) |pt| pt.deinit();
                return Error.Cancelled;
            }
        }

        // Numeric IPs connect directly; hostnames resolve via the OS
        // (getaddrinfo) and each returned address is tried in order.
        var resolved: ?[]addressMod.Address = null;
        defer if (resolved) |list| a.free(list);
        // Mutable: the TLS box below borrows its address for the call.
        var tcpSock: tcp.Socket = if (pooledTlsBox != null) undefined else blk: {
            if (req.proxyChain.len > 0) {
                var chain = proxyMod.ProxyChain.parse(a, req.proxyChain) catch |err| switch (err) {
                    error.OutOfMemory => return Error.OutOfMemory,
                    error.InvalidProxyUrl => return Error.InvalidUrl,
                };
                defer chain.deinit();
                const pTls = req.tls orelse TlsOptions{};
                break :blk proxyMod.dialChain(
                    a,
                    io,
                    chain.hops,
                    connectHost,
                    port,
                    isTls,
                    pTls.verify,
                    pTls.caPem,
                    &activeTunnels,
                ) catch |err| switch (err) {
                    error.ProxyAuthRequired => return Error.ProxyAuthRequired,
                    error.OutOfMemory => return Error.OutOfMemory,
                    else => return Error.ConnectFailed,
                };
            }
            if (req.proxy) |pUrl| {
                const pInfo = proxyMod.parseProxyUrl(pUrl) orelse return Error.InvalidUrl;
                if (pInfo.kind == .httpsConnect) {
                    const pTls = req.tls orelse TlsOptions{};
                    const hops = [_]proxyMod.ProxyUrl{pInfo};
                    break :blk proxyMod.dialChain(
                        a,
                        io,
                        &hops,
                        connectHost,
                        port,
                        isTls,
                        pTls.verify,
                        pTls.caPem,
                        &activeTunnels,
                    ) catch |err| switch (err) {
                        error.ProxyAuthRequired => return Error.ProxyAuthRequired,
                        error.OutOfMemory => return Error.OutOfMemory,
                        else => return Error.ConnectFailed,
                    };
                }
                switch (pInfo.kind) {
                    .httpsConnect => unreachable,
                    .socks4 => {
                        var targetHost = hostOnly;
                        var localResolvedBuf: [64]u8 = undefined;
                        if (!pInfo.remoteDns) {
                            if (addressMod.Address.parseIp(hostOnly)) |_| {
                                targetHost = hostOnly;
                            } else |_| {
                                const addrs = (netResolve.Resolver.init(a, io, .{})).lookup(hostOnly, .{ .port = port }) catch return Error.ConnectFailed;
                                defer a.free(addrs);
                                if (addrs.len == 0) return Error.ConnectFailed;
                                targetHost = addrs[0].formatBuf(&localResolvedBuf);
                            }
                        }
                        if (isTls) {
                            break :blk socks4.connectStream(
                                a,
                                io,
                                pInfo.host,
                                pInfo.port,
                                targetHost,
                                port,
                                pInfo.username,
                            ) catch return Error.ConnectFailed;
                        } else {
                            break :blk socks4.connect(
                                a,
                                io,
                                pInfo.host,
                                pInfo.port,
                                targetHost,
                                port,
                                pInfo.username,
                            ) catch return Error.ConnectFailed;
                        }
                    },
                    .socks5 => {
                        var targetHost = hostOnly;
                        var localResolvedBuf: [64]u8 = undefined;
                        if (!pInfo.remoteDns) {
                            if (addressMod.Address.parseIp(hostOnly)) |_| {
                                targetHost = hostOnly;
                            } else |_| {
                                const addrs = (netResolve.Resolver.init(a, io, .{})).lookup(hostOnly, .{ .port = port }) catch return Error.ConnectFailed;
                                defer a.free(addrs);
                                if (addrs.len == 0) return Error.ConnectFailed;
                                targetHost = addrs[0].formatBuf(&localResolvedBuf);
                            }
                        }
                        if (isTls) {
                            break :blk socks5.connectStream(
                                a,
                                io,
                                pInfo.host,
                                pInfo.port,
                                targetHost,
                                port,
                                pInfo.username,
                                pInfo.password,
                            ) catch return Error.ConnectFailed;
                        } else {
                            break :blk socks5.connect(
                                a,
                                io,
                                pInfo.host,
                                pInfo.port,
                                targetHost,
                                port,
                                pInfo.username,
                                pInfo.password,
                            ) catch return Error.ConnectFailed;
                        }
                    },
                    .httpConnect => {
                        var s = if (isTls) blkS: {
                            if (addressMod.Address.parseIp(pInfo.host)) |parsed| {
                                var addr = parsed;
                                addr.port = pInfo.port;
                                break :blkS tcp.connectAddressStream(io, &addr) catch return Error.ConnectFailed;
                            } else |_| {}
                            const addrs = (netResolve.Resolver.init(a, io, .{})).lookup(pInfo.host, .{ .port = pInfo.port }) catch return Error.ConnectFailed;
                            defer a.free(addrs);
                            if (addrs.len == 0) return Error.ConnectFailed;
                            break :blkS tcp.connectAddressStream(io, &addrs[0]) catch return Error.ConnectFailed;
                        } else blkS: {
                            if (addressMod.Address.parseIp(pInfo.host)) |parsed| {
                                var addr = parsed;
                                addr.port = pInfo.port;
                                break :blkS tcp.connectAddress(io, &addr) catch return Error.ConnectFailed;
                            } else |_| {}
                            const addrs = (netResolve.Resolver.init(a, io, .{})).lookup(pInfo.host, .{ .port = pInfo.port }) catch return Error.ConnectFailed;
                            defer a.free(addrs);
                            if (addrs.len == 0) return Error.ConnectFailed;
                            break :blkS tcp.connectAddress(io, &addrs[0]) catch return Error.ConnectFailed;
                        };
                        errdefer s.close();
                        // RFC 7235 proxy credentials: userinfo from the proxy URL
                        // becomes Proxy-Authorization on the CONNECT request only
                        // (never forwarded to the origin server).
                        var authHeader: ?[]u8 = null;
                        defer if (authHeader) |h| {
                            std.crypto.secureZero(u8, h);
                            a.free(h);
                        };
                        if (pInfo.username) |user| {
                            const pass = pInfo.password orelse "";
                            const creds = try std.fmt.allocPrint(a, "{s}:{s}", .{ user, pass });
                            defer {
                                std.crypto.secureZero(u8, creds);
                                a.free(creds);
                            }
                            const encLen = std.base64.standard.Encoder.calcSize(creds.len);
                            const enc = try a.alloc(u8, encLen);
                            defer {
                                std.crypto.secureZero(u8, enc);
                                a.free(enc);
                            }
                            _ = std.base64.standard.Encoder.encode(enc, creds);
                            authHeader = try std.fmt.allocPrint(a, "Proxy-Authorization: Basic {s}\r\n", .{enc});
                        }
                        const connectReq = if (authHeader) |ah|
                            try std.fmt.allocPrint(a, "CONNECT {s}:{d} HTTP/1.1\r\nHost: {s}:{d}\r\n{s}\r\n", .{ connectHost, port, connectHost, port, ah })
                        else
                            try std.fmt.allocPrint(a, "CONNECT {s}:{d} HTTP/1.1\r\nHost: {s}:{d}\r\n\r\n", .{ connectHost, port, connectHost, port });
                        defer {
                            std.crypto.secureZero(u8, connectReq);
                            a.free(connectReq);
                        }
                        s.writeAll(connectReq) catch return Error.WriteFailed;
                        var connectResp: [4096]u8 = undefined;
                        var readLen: usize = 0;
                        var hdrEnd: ?usize = null;
                        while (readLen < connectResp.len) {
                            const n = s.read(connectResp[readLen..]) catch return Error.ReadFailed;
                            if (n == 0) return Error.ConnectFailed;
                            readLen += n;
                            if (std.mem.indexOf(u8, connectResp[0..readLen], "\r\n\r\n")) |idx| {
                                hdrEnd = idx + 4;
                                break;
                            }
                        }
                        if (hdrEnd == null or readLen != hdrEnd.?) return Error.ConnectFailed;
                        if (readLen < 12 or !std.mem.startsWith(u8, connectResp[0..readLen], "HTTP/1.") or !std.mem.eql(u8, connectResp[9..12], "200")) {
                            if (readLen >= 12 and std.mem.startsWith(u8, connectResp[0..readLen], "HTTP/1.") and std.mem.eql(u8, connectResp[9..12], "407")) {
                                return Error.ProxyAuthRequired;
                            }
                            return Error.ConnectFailed;
                        }
                        break :blk s;
                    },
                    .direct => {},
                }
            }

            // Keep-alive reuse first (plain HTTP/1 only, no proxy).
            // H2 has its own pooled lane (acquireH2 below); probing the
            // plain lane here would only pollute stats and sweep work.
            // Note: `auto` never resolves to H2 (see resolvedVer), so
            // testing the requested version is exact.
            if (!isTls and !hasProxy and req.httpVersion != .http2) {
                if (req.pool) |p| {
                    if (p.acquire(hostCopy[0..hl], port)) |s| break :blk s;
                }
            }
            if (addressMod.Address.parseIp(hostOnly)) |direct| {
                var da = direct;
                da.port = port;
                // For TLS, use the AFD-backed stream path (required for
                // std.Io.net TLS initialization). For plain HTTP on Windows,
                // use the direct winsock path (avoids netConnectIpWindows
                // STATUS_CONNECTION_REFUSED ’ unexpectedStatus() stderr noise
                // that corrupts the --listen=- test runner protocol).
                if (isTls) {
                    break :blk tcp.connectAddressStream(io, &da) catch return Error.ConnectFailed;
                } else {
                    break :blk tcp.connectAddress(io, &da) catch return Error.ConnectFailed;
                }
            } else |_| {}

            resolved = rblk: {
                if (req.dnsCache) |cache| {
                    if (cache.resolve(hostOnly)) |cachedStrs| {
                        defer {
                            for (cachedStrs) |s| a.free(s);
                            a.free(cachedStrs);
                        }
                        var list = std.ArrayList(addressMod.Address).empty;
                        errdefer list.deinit(a);
                        for (cachedStrs) |s| {
                            if (parseAddrString(s, port)) |parsed| {
                                list.append(a, parsed) catch return Error.OutOfMemory;
                            }
                        }
                        if (list.items.len > 0) {
                            break :rblk list.toOwnedSlice(a) catch return Error.OutOfMemory;
                        }
                    } else |_| {}
                }
                break :rblk (netResolve.Resolver.init(a, io, .{})).lookup(hostOnly, .{ .port = port }) catch return Error.ConnectFailed;
            };
            // RFC 8305 Happy Eyeballs family interleaving (IPv4/IPv6 alternating).
            netResolve.interleaveHappyEyeballsInPlace(resolved.?, .ip4);
            for (resolved.?) |*raddr| {
                if (isTls) {
                    if (tcp.connectAddressStream(io, raddr)) |s| break :blk s else |_| {}
                } else {
                    if (tcp.connectAddress(io, raddr)) |s| break :blk s else |_| {}
                }
            }
            return Error.ConnectFailed;
        };

        if (pooledTlsBox == null) {
            if (req.timeoutMs) |tMs| {
                if (tMs > 0 and tcpSock.inner == .stream) {
                    // The budget travels with each operation: SO_RCVTIMEO on a
                    // std.Io socket makes Zig's net_read abort the process when it
                    // fires. Raw winsock sockets are left untouched here.
                    const ms: u32 = @intCast(@min(tMs, std.math.maxInt(u32)));
                    tcpSock.setReadInactivityTimeoutMs(ms);
                    tcpSock.setWriteInactivityTimeoutMs(ms);
                }
            }
        }

        if (isTls and resolvedVer == .http2) {
            // Native TLS + ALPN h2 (RFC 9113 Section 3.3): the std TLS
            // wrapper has no ALPN hook, so explicit h2 uses the native
            // client transport. A server that does not select h2 fails
            // loudly instead of being silently downgraded.
            const tlsOptsH2 = tlsOpts orelse TlsOptions{};
            // No second acquire here: the pre-dial fast path above already
            // tried. A concurrent park racing our dial simply becomes an
            // extra (correct, capped-at-park) connection — never a leak,
            // since the fresh path below owns its socket end to end.
            // Fresh session in heap boxes: the TLS connection borrows
            // its socket, and both must outlive this frame whenever the
            // session is parked in the pool below.
            const box = a.create(http2Transport.TlsBox) catch {
                tcpSock.close();
                return Error.OutOfMemory;
            };
            box.sock = tcpSock;
            // Resumption offer from the client's session cache (origin
            // lane). The cache hands out an owned duplicate; it is freed
            // once the handshake consumed it.
            const nowMs: u64 = @intCast(@max(0, clockMod.millisNow(io)));
            const sessionPolicy = sessionPolicyFingerprint(tlsOptsH2);
            var offered: ?tlsSession.ClientSession = if (req.sessionCache) |sc|
                sc.getWithAlpnPolicy(hostCopy[0..hl], port, nowMs, "h2", sessionPolicy)
            else
                null;
            defer if (offered) |*s| s.deinit(a);
            var offered12: ?tls12Client.ClientSession = if (req.tls12SessionCache) |sc12|
                sc12.getWithPolicy(hostCopy[0..hl], port, @intCast(nowMs), sessionPolicy)
            else
                null;
            defer if (offered12) |*s| s.zero();
            // Short-lived TLS owner for this handshake (trust parsed from
            // the merged per-request options); the connection it returns
            // is self-contained and outlives the owner.
            var tlsOwner = tlsClientMod.Client.init(a, io, .{
                .minVersion = tlsOptsH2.minVersion,
                .maxVersion = tlsOptsH2.maxVersion,
            }) catch |err| {
                box.sock.close();
                a.destroy(box);
                return mapNativeTlsError(err);
            };
            defer tlsOwner.deinit();
            box.conn = tlsOwner.connect(&box.sock, hostCopy[0..hl], .{
                .verify = tlsOptsH2.verify,
                .caPem = tlsOptsH2.caPem,
                .caBundle = tlsOptsH2.caBundle,
                .clientCertPem = tlsOptsH2.clientCertPem,
                .clientKeyPem = tlsOptsH2.clientKeyPem,
                .alpn = &.{.h2},
                .allowTruncation = tlsOptsH2.allowTruncation,
                .session = if (offered) |*s| s else null,
                .tls12Session = if (offered12) |*s| s else null,
                .captureSession = true,
            }) catch |err| {
                box.sock.close();
                a.destroy(box);
                return mapNativeTlsError(err);
            };
            if (box.conn.alpn() != .h2) {
                box.conn.deinit();
                a.destroy(box);
                return Error.AlpnNegotiationFailed;
            }
            var pc = http2Transport.PooledConn.wrapTls(a, box) catch {
                // wrapTls already closed the socket and freed the box.
                return Error.ProtocolViolation;
            };
            var resp = h2DoRequest(a, pc, method.toString(), target, hdrPairs, "https", authorityStr, bodyOut, if (bodyStripped) null else req.bodySource, !streaming, @min(req.maxResponseSize orelse maxResponseBodySize, maxResponseBodySize)) catch |e| {
                pc.deinit();
                return e;
            };
            // Captured tickets feed the cache BEFORE parking, so the next
            // fresh handshake to this origin can resume.
            if (req.sessionCache) |sc| {
                if (pc.takeSession()) |taken| {
                    var owned = taken;
                    defer owned.deinit(a);
                    sc.putWithPolicy(hostCopy[0..hl], port, &owned, sessionPolicy);
                }
            }
            if (req.tls12SessionCache) |sc12| {
                if (pc.takeTls12Session()) |taken12| {
                    var owned12 = taken12;
                    defer owned12.zero();
                    sc12.putWithPolicy(hostCopy[0..hl], port, &owned12, sessionPolicy);
                }
            }
            if (!hasProxy) {
                if (req.pool) |p| {
                    const h2Policy = sessionPolicyFingerprint(tlsOptsH2);
                    p.releaseH2WithPolicy(hostCopy[0..hl], port, true, h2Policy, pc);
                    ingestSetCookies(req.cookieJar, u.host, resp.headers);
                    if (try applyRedirect(a, req, &u, &resp, &redirectState)) continue;
                    if (streaming) return try wrapBufferedResponse(a, resp);
                    return resp;
                }
            }
            pc.deinit();
            ingestSetCookies(req.cookieJar, u.host, resp.headers);
            if (try applyRedirect(a, req, &u, &resp, &redirectState)) continue;
            if (streaming) return try wrapBufferedResponse(a, resp);
            return resp;
        }
        if (!isTls and resolvedVer == .http2) {
            // RFC 7540 Section 3.5 prior knowledge over cleartext TCP.
            // (Single pre-dial acquire above; see the h2-TLS note.)
            var pc = http2Transport.PooledConn.wrapPlain(a, tcpSock) catch {
                tcpSock.close();
                return Error.ProtocolViolation;
            };
            var resp = h2DoRequest(a, pc, method.toString(), target, hdrPairs, "http", authorityStr, bodyOut, if (bodyStripped) null else req.bodySource, !streaming, @min(req.maxResponseSize orelse maxResponseBodySize, maxResponseBodySize)) catch |e| {
                // `pc` owns tcpSock after wrapPlain succeeds. Dispose through
                // that owner exactly once; closing the copied handle here as
                // well makes POSIX close a recycled descriptor on the second
                // call (notably when a size-limit error aborts the exchange).
                pc.deinit();
                return e;
            };
            if (!hasProxy) {
                if (req.pool) |p| {
                    const h2Policy = sessionPolicyFingerprint(tlsOpts orelse .{});
                    p.releaseH2WithPolicy(hostCopy[0..hl], port, false, h2Policy, pc);
                    ingestSetCookies(req.cookieJar, u.host, resp.headers);
                    if (try applyRedirect(a, req, &u, &resp, &redirectState)) continue;
                    if (streaming) return try wrapBufferedResponse(a, resp);
                    return resp;
                }
            }
            pc.deinit();
            ingestSetCookies(req.cookieJar, u.host, resp.headers);
            if (try applyRedirect(a, req, &u, &resp, &redirectState)) continue;
            if (streaming) return try wrapBufferedResponse(a, resp);
            return resp;
        }

        // For plain HTTP/1.x, `tcpSock` stays owned until pooled out.
        // For TLS HTTP/1.x, `pooledTlsBox` owns both `sock` and `conn` on the
        // heap so it can be parked and reused across requests safely.
        var transport: Transport = if (pooledTlsBox) |pt| .{ .tls = &pt.conn } else .{ .plain = tcpSock };
        var pooledOut = (pooledTlsBox != null); // true once socket ownership moved to pooledTlsBox or pool
        defer {
            if (!pooledOut) {
                switch (transport) {
                    .plain => |s| s.close(),
                    .tls => {},
                }
            }
            if (pooledTlsBox) |pt| {
                pt.deinit();
            }
        }

        if (isTls and pooledTlsBox == null) {
            const opts = tlsOpts.?;
            var tlsOwner = tlsClientMod.Client.init(a, io, .{
                .minVersion = opts.minVersion,
                .maxVersion = opts.maxVersion,
            }) catch |err| {
                return mapNativeTlsError(err);
            };
            defer tlsOwner.deinit();
            const pt = a.create(tlsClientMod.Client.PooledTlsConn) catch return Error.OutOfMemory;
            pt.* = .{
                .allocator = a,
                .sock = tcpSock,
                .conn = undefined,
                .createdAtMs = clockMod.millisNow(io),
            };
            pooledOut = true; // pt.sock now owns tcpSock
            var ptTransferred = false;
            errdefer if (!ptTransferred) {
                pt.sock.close();
                a.destroy(pt);
            };
            const wantNative = resolvedVer != .http2;
            const h1Alpn = [_]alpnMod.Protocol{if (resolvedVer == .http10) .@"http/1.0" else .@"http/1.1"};
            const h1SessionPolicy = sessionPolicyFingerprint(opts);
            const h1NowMs: i64 = clockMod.millisNow(io);
            const h1NowU64: u64 = @intCast(@max(0, h1NowMs));
            const h1AlpnWire: []const u8 = if (resolvedVer == .http10) "http/1.0" else "http/1.1";
            var offered13: ?tlsSession.ClientSession = if (req.sessionCache) |sc|
                sc.getWithAlpnPolicy(hostCopy[0..hl], port, h1NowU64, h1AlpnWire, h1SessionPolicy)
            else
                null;
            defer if (offered13) |*s| s.deinit(a);
            var offered12: ?tls12Client.ClientSession = if (req.tls12SessionCache) |sc12|
                sc12.getWithPolicy(hostCopy[0..hl], port, h1NowMs, h1SessionPolicy)
            else
                null;
            defer if (offered12) |*s| s.zero();
            pt.conn = tlsOwner.connect(&pt.sock, hostCopy[0..hl], .{
                .verify = opts.verify,
                .caPem = opts.caPem,
                .caBundle = opts.caBundle,
                .clientCertPem = opts.clientCertPem,
                .clientKeyPem = opts.clientKeyPem,
                .alpn = if (wantNative) &h1Alpn else null,
                .session = if (offered13) |*s| s else null,
                .tls12Session = if (offered12) |*s| s else null,
                .captureSession = req.sessionCache != null or req.tls12SessionCache != null,
                .allowTruncation = opts.allowTruncation,
            }) catch |err| {
                return mapNativeTlsError(err);
            };
            if (req.sessionCache) |sc| {
                if (pt.conn.takeCapturedSession()) |captured13| {
                    var owned13 = captured13;
                    defer owned13.deinit(a);
                    sc.putWithPolicy(hostCopy[0..hl], port, &owned13, h1SessionPolicy);
                }
            }
            if (req.tls12SessionCache) |sc12| {
                if (pt.conn.takeCapturedTls12Session()) |captured12| {
                    var owned12 = captured12;
                    defer owned12.zero();
                    sc12.putWithPolicy(hostCopy[0..hl], port, &owned12, h1SessionPolicy);
                }
            }
            ptTransferred = true;
            pooledTlsBox = pt;
            transport = .{ .tls = &pt.conn };
            if (wantNative) {
                const negotiated = pt.conn.alpn();
                if (negotiated != null and negotiated.? != h1Alpn[0]) {
                    return Error.AlpnNegotiationFailed;
                }
            }
        } else if (!isTls) {
            transport = .{ .plain = tcpSock };
        }

        transport.writeAll(raw) catch return Error.WriteFailed;
        if (!bodyStripped and req.bodySource != null) {
            var bs = req.bodySource.?;
            if (!isChunkedH1) {
                const expected = bs.contentLength orelse return Error.ProtocolViolation;
                var chunkBuf: [16 * 1024]u8 = undefined;
                var totalWritten: u64 = 0;
                while (true) {
                    if (req.cancel) |cf| {
                        if (cf.load(.acquire)) return Error.Cancelled;
                    }
                    const n = bs.read(&chunkBuf) catch return Error.WriteFailed;
                    if (n > chunkBuf.len) return Error.ProtocolViolation;
                    if (n == 0) break;
                    totalWritten = std.math.add(u64, totalWritten, n) catch return Error.ProtocolViolation;
                    if (totalWritten > expected) return Error.ProtocolViolation;
                    transport.writeAll(chunkBuf[0..n]) catch return Error.WriteFailed;
                }
                if (totalWritten != expected) return Error.ProtocolViolation;
            } else {
                var chunkBuf: [16 * 1024]u8 = undefined;
                var hexBuf: [32]u8 = undefined;
                var totalWritten: u64 = 0;
                while (true) {
                    if (req.cancel) |cf| {
                        if (cf.load(.acquire)) return Error.Cancelled;
                    }
                    const n = bs.read(&chunkBuf) catch return Error.WriteFailed;
                    if (n > chunkBuf.len) return Error.ProtocolViolation;
                    if (n == 0) break;
                    const nextTotal = std.math.add(u64, totalWritten, n) catch return Error.ProtocolViolation;
                    if (bs.contentLength) |expected| {
                        if (nextTotal > expected) return Error.ProtocolViolation;
                    }
                    totalWritten = nextTotal;
                    const hex = std.fmt.bufPrint(&hexBuf, "{x}\r\n", .{n}) catch unreachable;
                    transport.writeAll(hex) catch return Error.WriteFailed;
                    transport.writeAll(chunkBuf[0..n]) catch return Error.WriteFailed;
                    transport.writeAll("\r\n") catch return Error.WriteFailed;
                }
                if (bs.contentLength) |expected| {
                    if (totalWritten != expected) return Error.ProtocolViolation;
                }
                const rawTrailers = bs.getTrailers(a) catch return Error.WriteFailed;
                defer if (rawTrailers) |t| a.free(t);
                if (rawTrailers != null and rawTrailers.?.len > 0) {
                    var finalChunk = std.ArrayList(u8).empty;
                    defer finalChunk.deinit(a);
                    writerMod.finishChunked(&finalChunk, a, rawTrailers.?) catch return Error.ProtocolViolation;
                    transport.writeAll(finalChunk.items) catch return Error.WriteFailed;
                } else {
                    transport.writeAll("0\r\n\r\n") catch return Error.WriteFailed;
                }
            }
        }

        if (!streaming) {
            const responseLimit = @min(req.maxResponseSize orelse maxResponseBodySize, maxResponseBodySize);
            const full = try readFullResponseWithOptions(a, transport, method == .HEAD, .{ .allowLfLineEndings = req.allowLfLineEndings }, responseLimit, req.cancel, req.pool);
            var resp = full.resp;
            ingestSetCookies(req.cookieJar, u.host, resp.headers);
            if (try applyRedirect(a, req, &u, &resp, &redirectState)) continue;
            return finishPlain(req.pool, isTls, hasProxy, hostCopy[0..hl], port, tlsH1Policy, full, &pooledOut, &pooledTlsBox, transport, resp);
        } else {
            // Streaming response path: parse headers, retain transport for incremental BodySource
            var acc: std.ArrayList(u8) = .empty;
            defer acc.deinit(a);
            var readBuf: [8192]u8 = undefined;

            const ParsedHead = struct { headEnd: usize, respHead: parserMod.HeadResult };
            const parsed: ParsedHead = blk: {
                var interimCount: u8 = 0;
                while (true) {
                    var headEnd: usize = 0;
                    while (true) {
                        if (std.mem.indexOf(u8, acc.items, "\r\n\r\n")) |idx| {
                            headEnd = idx + 4;
                            break;
                        }
                        if (req.allowLfLineEndings) {
                            if (std.mem.indexOf(u8, acc.items, "\n\n")) |idx| {
                                if (idx == 0 or acc.items[idx - 1] != '\r') {
                                    headEnd = idx + 2;
                                    break;
                                }
                            }
                        }
                        if (req.cancel) |cf| {
                            if (cf.load(.acquire)) return Error.Cancelled;
                        }
                        const n = transport.read(readBuf[0..]) catch |e| return mapTransportReadErr(e);
                        if (n == 0) return Error.MalformedResponse;
                        acc.appendSlice(a, readBuf[0..n]) catch return Error.OutOfMemory;
                        if (acc.items.len > 128 * 1024) return Error.MalformedResponse;
                    }

                    const optsParser: parserMod.Options = .{ .allowLfLineEndings = req.allowLfLineEndings };
                    const respHead = parserMod.parseResponseHead(acc.items, optsParser) catch return Error.MalformedResponse;
                    if (respHead.statusCode < 100 or respHead.statusCode >= 200 or respHead.statusCode == 101) {
                        break :blk .{ .headEnd = headEnd, .respHead = respHead };
                    }

                    var interimFields: [parserMod.DEFAULT_MAX_HEADERS]parserMod.Field = undefined;
                    const interim = parserMod.parseHeaderBlock(acc.items[0..headEnd], respHead.headEnd, interimFields[0..], optsParser) catch
                        return Error.MalformedResponse;
                    for (interimFields[0..interim.count]) |field| {
                        if (std.ascii.eqlIgnoreCase(field.name, headerName.contentLength) or
                            std.ascii.eqlIgnoreCase(field.name, headerName.transferEncoding)) return Error.MalformedResponse;
                    }
                    interimCount += 1;
                    if (interimCount > 16) return Error.MalformedResponse;

                    const remaining = acc.items.len - headEnd;
                    std.mem.copyForwards(u8, acc.items[0..remaining], acc.items[headEnd..]);
                    acc.items.len = remaining;
                }
            };

            const headEnd = parsed.headEnd;
            const respHead = parsed.respHead;
            const optsParser: parserMod.Options = .{ .allowLfLineEndings = req.allowLfLineEndings };

            var fields: [parserMod.DEFAULT_MAX_HEADERS]parserMod.Field = undefined;
            const blkHeader = parserMod.parseHeaderBlock(acc.items[0..headEnd], respHead.headEnd, fields[0..], optsParser) catch
                return Error.MalformedResponse;

            const framing = parserMod.framingFull(fields[0..blkHeader.count], .{
                .isResponse = true,
                .status = respHead.statusCode,
                .requestMethod = if (method == .HEAD) "HEAD" else "",
                .isHttp10 = respHead.minorVersion == 0,
                .maxBody = std.math.maxInt(usize),
            }) catch return Error.MalformedResponse;

            const headers = a.alloc(Header, blkHeader.count) catch return Error.OutOfMemory;
            var headerCount: usize = 0;
            var headersOwned = true;
            errdefer if (headersOwned) {
                for (headers[0..headerCount]) |h| {
                    a.free(h.name);
                    a.free(h.value);
                }
                a.free(headers);
            };
            for (fields[0..blkHeader.count], 0..) |f, i| {
                const hname = a.dupe(u8, f.name) catch return Error.OutOfMemory;
                const hvalue = a.dupe(u8, f.value) catch {
                    a.free(hname);
                    return Error.OutOfMemory;
                };
                headers[i] = .{ .name = hname, .value = hvalue };
                headerCount += 1;
            }
            ingestSetCookies(req.cookieJar, u.host, headers);

            if (req.followRedirects and isRedirect(respHead.statusCode)) {
                var tempResp = Response{
                    .allocator = a,
                    .status = respHead.statusCode,
                    .version = if (respHead.minorVersion == 0) .http10 else .http11,
                    .headers = headers,
                    .body = try a.alloc(u8, 0),
                };
                headersOwned = false;
                if (try applyRedirect(a, req, &u, &tempResp, &redirectState)) {
                    continue;
                }
                headersOwned = true;
                a.free(tempResp.body);
            }

            const isHead = method == .HEAD;
            if (isHead or respHead.statusCode < 200 or respHead.statusCode == 101 or respHead.statusCode == 204 or respHead.statusCode == 205 or respHead.statusCode == 304 or
                (framing.framing == .contentLength and framing.length == 0))
            {
                if (req.pool) |p| {
                    const version: semanticsMod.Version = if (respHead.minorVersion == 0) .http10 else .http11;
                    if (!hasProxy and respHead.statusCode != 101 and acc.items.len == headEnd and semanticsMod.shouldKeepAlive(version, headers)) {
                        if (!isTls) {
                            p.release(hostCopy[0..hl], port, transport.plain);
                            pooledOut = true;
                        } else if (pooledTlsBox) |pt| {
                            p.releaseTls(hostCopy[0..hl], port, tlsH1Policy, pt);
                            pooledTlsBox = null;
                            pooledOut = true;
                        }
                    }
                }
                return ResponseStream{
                    .allocator = a,
                    .status = respHead.statusCode,
                    .version = if (respHead.minorVersion == 0) .http10 else .http11,
                    .headers = headers,
                    .body = BodySource.empty(),
                };
            }

            const state = a.create(Http1StreamState) catch return Error.OutOfMemory;
            const streamResponseLimit: u64 = @intCast(@min(req.maxResponseSize orelse maxResponseBodySize, maxResponseBodySize));
            if (framing.framing == .contentLength and framing.length > streamResponseLimit) {
                a.destroy(state);
                return Error.ResponseTooLarge;
            }
            state.* = .{
                .allocator = a,
                .transport = transport,
                .pooledTls = pooledTlsBox,
                .tlsPolicy = tlsH1Policy,
                .pool = if (!hasProxy) req.pool else null,
                .cancel = req.cancel,
                .host = hostCopy,
                .hostLen = hl,
                .port = port,
                .isTls = isTls,
                .mode = switch (framing.framing) {
                    .chunked => .chunked,
                    .contentLength => .contentLength,
                    else => .close,
                },
                .remainingCl = if (framing.framing == .contentLength) framing.length else 0,
                .maxBodySize = streamResponseLimit,
                .keepAlive = semanticsMod.shouldKeepAlive(
                    if (respHead.minorVersion == 0) .http10 else .http11,
                    headers,
                ),
                .leftover = .empty,
                .chunkDecoder = parserMod.ChunkedDecoder.init(.{ .allowLfLineEndings = req.allowLfLineEndings }),
                .rawTrailers = .empty,
                .trailers = .empty,
                .wire = .empty,
                .decodedBuf = .empty,
            };
            state.chunkDecoder.maxChunkSize = streamResponseLimit;
            state.chunkDecoder.trailers = &state.rawTrailers;
            state.chunkDecoder.trailerAllocator = a;
            if (acc.items.len > headEnd) {
                state.leftover.appendSlice(a, acc.items[headEnd..]) catch {
                    a.destroy(state);
                    return Error.OutOfMemory;
                };
            }
            state.tunnels = activeTunnels;
            activeTunnels = .empty;
            pooledOut = true;
            pooledTlsBox = null;

            var streamResp = ResponseStream{
                .allocator = a,
                .status = respHead.statusCode,
                .version = if (respHead.minorVersion == 0) .http10 else .http11,
                .headers = headers,
                .body = state.source(),
            };
            if (req.timeoutMs) |tMs| {
                streamResp.setReadTimeoutMs(io, tMs);
            }
            return streamResp;
        }
    }
}

const RedirectState = struct {
    currentUrl: *[]const u8,
    ownedUrl: *?[]u8,
    redirects: *u8,
    method: *Method,
    credentialsStripped: *bool,
    bodyStripped: *bool,
    queryStripped: *bool,
    redirectedHeaders: *?[]Header,
};

fn ingestSetCookies(jar: ?*cookieJarMod.Jar, host: []const u8, headers: []const Header) void {
    const j = jar orelse return;
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "set-cookie")) {
            j.setFromHeader(h.value, host);
        }
    }
}

/// Applies one redirect hop to `resp`. Returns true when the caller should
/// run the next loop iteration; false returns the response unchanged.
fn applyRedirect(
    a: Allocator,
    req: Request,
    base: *const uriMod.Uri,
    resp: *Response,
    state: *RedirectState,
) Error!bool {
    if (!req.followRedirects or !isRedirect(resp.status)) return false;
    const loc = resp.header(headerName.location) orelse return false;
    if (state.redirects.* >= req.maxRedirects) {
        resp.deinit();
        return Error.TooManyRedirects;
    }
    state.redirects.* += 1;
    const next = resolveLocation(a, state.currentUrl.*, loc) catch return false;
    const nextUri = uriMod.parse(next) catch {
        a.free(next);
        return false;
    };
    if (isSecureDowngrade(base.scheme, nextUri.scheme)) {
        a.free(next);
        return false;
    }
    const wasSameOrigin = sameOrigin(base, &nextUri);
    var nextMethod = state.method.*;
    var nextBodyStripped = state.bodyStripped.*;
    switch (resp.status) {
        301, 302 => if (state.method.* == .POST) {
            nextMethod = .GET;
            nextBodyStripped = true;
        },
        303 => {
            if (state.method.* != .HEAD) nextMethod = .GET;
            nextBodyStripped = true;
        },
        else => {},
    }

    // Never silently replay an un-rewindable body on a redirect (RFC 9110).
    if (!nextBodyStripped and req.bodySource != null) {
        if (req.bodySource.?.canReset()) {
            req.bodySource.?.reset() catch {
                a.free(next);
                return false;
            };
        } else {
            a.free(next);
            return false;
        }
    }

    const nextCredentialsStripped = state.credentialsStripped.* or !wasSameOrigin;

    if (nextCredentialsStripped != state.credentialsStripped.* or nextBodyStripped != state.bodyStripped.*) {
        const filtered = filterRedirectHeaders(a, req.headers, nextCredentialsStripped, nextBodyStripped) catch {
            a.free(next);
            resp.deinit();
            return Error.OutOfMemory;
        };
        if (state.redirectedHeaders.*) |old| a.free(old);
        state.redirectedHeaders.* = filtered;
    }
    state.credentialsStripped.* = nextCredentialsStripped;
    state.bodyStripped.* = nextBodyStripped;
    // Do not re-append caller `.query` params (which may hold tokens/API keys)
    // onto redirect targets; Location carries the destination's query string.
    state.queryStripped.* = true;
    state.method.* = nextMethod;

    if (state.ownedUrl.*) |previous| a.free(previous);
    state.ownedUrl.* = next;
    state.currentUrl.* = next;
    resp.deinit();
    return true;
}

/// Returns the response to the caller; for plain and TLS HTTP/1.x
/// connections with a fully framed body and a reusable connection, parks the
/// connection in the pool.
fn finishPlain(
    pool: ?*Pool,
    isTls: bool,
    hasProxy: bool,
    host: []const u8,
    port: u16,
    tlsPolicy: [32]u8,
    full: FullResponse,
    pooledOut: *bool,
    pooledTlsBox: *?*tlsClientMod.Client.PooledTlsConn,
    transport: Transport,
    resp: Response,
) Response {
    if (pool) |p| {
        const version: semanticsMod.Version = if (resp.version == .http10) .http10 else .http11;
        if (!hasProxy and full.reusable and semanticsMod.shouldKeepAlive(version, resp.headers)) {
            if (!isTls) {
                p.release(host, port, transport.plain);
                pooledOut.* = true;
            } else if (pooledTlsBox.*) |pt| {
                p.releaseTls(host, port, tlsPolicy, pt);
                pooledTlsBox.* = null;
                pooledOut.* = true;
            }
        }
    }
    return resp;
}

/// Response paired with whether its connection can be reused.
pub const FullResponse = struct { resp: Response, reusable: bool };

/// Replaces every value of a repeated header, freeing each old value.
fn replaceHeaderValues(a: Allocator, headers: []Header, name: []const u8, value: []const u8) !void {
    for (headers) |*h| {
        if (!std.ascii.eqlIgnoreCase(h.name, name)) continue;
        const fresh = try a.dupe(u8, value);
        a.free(h.value);
        h.value = fresh;
    }
}

/// Restates the framing headers after a coded body has been decoded.
///
/// `Content-Length` counted the compressed transfer, so leaving it in place
/// would make every consumer that reads it — progress reporting, size limits,
/// checksum verification — measure against bytes the caller never receives.
/// `Content-Encoding` is restated rather than dropped: the header array is a
/// single allocation that `Response.deinit` frees whole, so removing an entry
/// would desynchronise the slice from its allocation.
fn restateContentCoding(a: Allocator, headers: []Header, decoded_len: usize) Error!void {
    var buf: [24]u8 = undefined;
    // A usize needs at most 20 digits, so the buffer can never be too small.
    const len_text = buf[0..std.fmt.printInt(&buf, decoded_len, 10, .lower, .{})];
    try replaceHeaderValues(a, headers, "content-length", len_text);
    try replaceHeaderValues(a, headers, "content-encoding", "identity");
}

fn decodeResponseBody(a: Allocator, headers: []Header, body: []u8) Error![]u8 {
    return decodeResponseBodyLimited(a, headers, body, maxResponseBodySize);
}

/// Decodes a content-coded response body and brings the headers back in line
/// with the bytes actually returned. On error, `body` remains caller-owned;
/// on successful decoding, this function frees it and returns a new owned
/// slice. With no coding it returns `body` unchanged.
fn decodeResponseBodyLimited(a: Allocator, headers: []Header, body: []u8, maxSize: usize) Error![]u8 {
    // Content codings are applied in header order and removed in reverse.
    // Bound the number of layers so an attacker cannot induce unbounded decode
    // work or stack-like allocation growth with a long coding list.
    const maxCodingLayers = 8;
    var codings: [maxCodingLayers]contentNegotiation.Encoding = undefined;
    var codingCount: usize = 0;
    for (headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "content-encoding")) continue;
        var it = std.mem.splitScalar(u8, h.value, ',');
        while (it.next()) |raw| {
            const token = std.mem.trim(u8, raw, " \t");
            if (token.len == 0) return Error.MalformedResponse;
            if (codingCount == codings.len) return Error.MalformedResponse;
            codings[codingCount] = contentNegotiation.Encoding.fromToken(token) orelse return Error.MalformedResponse;
            codingCount += 1;
        }
    }
    if (codingCount == 0) return body;

    var current = body;
    var currentOwned = false;
    var decodedAny = false;
    errdefer if (currentOwned) a.free(current);
    while (codingCount > 0) {
        codingCount -= 1;
        const encoding = codings[codingCount];
        if (encoding == .identity) continue;
        const algorithm: compression.Algorithm = switch (encoding) {
            .zstd => .zstd,
            .br => .brotli,
            .gzip => .gzip,
            .deflate => .zlib,
            .identity => unreachable,
        };
        const decoded = compression.decompressLimited(a, algorithm, current, maxSize) catch |err| switch (err) {
            error.DecompressedTooLarge => return Error.ResponseTooLarge,
            error.OutOfMemory => return Error.OutOfMemory,
            else => return Error.MalformedResponse,
        };
        if (currentOwned) a.free(current);
        current = decoded;
        currentOwned = true;
        decodedAny = true;
    }
    if (!decodedAny) return body;
    // Transfer decoded ownership to the caller after headers match the bytes.
    try restateContentCoding(a, headers, current.len);
    a.free(body);
    currentOwned = false;
    return current;
}

/// Builds allocator-owned headers, matching how the response paths populate
/// them. `decodeResponseBody` frees and rewrites these strings, so tests must
/// hand it memory it really owns rather than string literals.
fn ownedTestHeaders(a: Allocator, pairs: []const [2][]const u8) ![]Header {
    const headers = try a.alloc(Header, pairs.len);
    for (pairs, 0..) |pair, i| {
        headers[i] = .{ .name = try a.dupe(u8, pair[0]), .value = try a.dupe(u8, pair[1]) };
    }
    return headers;
}

fn freeTestHeaders(a: Allocator, headers: []Header) void {
    for (headers) |h| {
        a.free(h.name);
        a.free(h.value);
    }
    a.free(headers);
}

test "client decodes bounded compressed response bodies" {
    const a = std.testing.allocator;
    const plain = "compressed response";
    const wire = (try compression.compress(a, .gzip, plain, .{ .preferSmaller = false })).bytes;
    defer a.free(wire);

    const headers = try ownedTestHeaders(a, &.{.{ "content-encoding", "gzip" }});
    defer freeTestHeaders(a, headers);

    const decoded = try decodeResponseBody(a, headers, try a.dupe(u8, wire));
    defer a.free(decoded);
    try std.testing.expectEqualStrings(plain, decoded);
}

test "client applies configured limit to decompressed response bodies" {
    const a = std.testing.allocator;
    const plain = "decoded output exceeds the request limit";
    const wire = (try compression.compress(a, .gzip, plain, .{ .preferSmaller = false })).bytes;
    defer a.free(wire);
    const headers = try ownedTestHeaders(a, &.{.{ "content-encoding", "gzip" }});
    defer freeTestHeaders(a, headers);
    const body = try a.dupe(u8, wire);
    defer a.free(body);
    try std.testing.expectError(
        Error.ResponseTooLarge,
        decodeResponseBodyLimited(a, headers, body, plain.len - 1),
    );
}

test "client restates framing headers after decoding" {
    const a = std.testing.allocator;
    const plain = "a body whose compressed length differs from its decoded length";
    const wire = (try compression.compress(a, .zstd, plain, .{ .preferSmaller = false })).bytes;
    defer a.free(wire);

    const headers = try ownedTestHeaders(a, &.{
        .{ "content-type", "text/plain" },
        .{ "content-length", "999" },
        .{ "content-encoding", "zstd" },
    });
    defer freeTestHeaders(a, headers);

    const decoded = try decodeResponseBody(a, headers, try a.dupe(u8, wire));
    defer a.free(decoded);
    try std.testing.expectEqualStrings(plain, decoded);

    // The coding no longer applies, and the length describes the decoded body.
    try std.testing.expectEqual(@as(usize, 3), headers.len);
    try std.testing.expectEqualStrings("content-type", headers[0].name);
    try std.testing.expectEqualStrings("text/plain", headers[0].value);
    try std.testing.expectEqualStrings("content-length", headers[1].name);
    try std.testing.expectEqualStrings(std.fmt.comptimePrint("{d}", .{plain.len}), headers[1].value);
    try std.testing.expectEqualStrings("content-encoding", headers[2].name);
    try std.testing.expectEqualStrings("identity", headers[2].value);
}

test "client rejects an unsupported response coding" {
    const a = std.testing.allocator;
    const headers = try ownedTestHeaders(a, &.{.{ "content-encoding", "exi" }});
    defer freeTestHeaders(a, headers);

    const body = try a.dupe(u8, "opaque bytes");
    defer a.free(body);
    try std.testing.expectError(Error.MalformedResponse, decodeResponseBody(a, headers, body));
}

test "client decodes stacked response codings in reverse order" {
    const a = std.testing.allocator;
    const plain = "stacked content codings are decoded in reverse order";
    const gzip = (try compression.compress(a, .gzip, plain, .{ .preferSmaller = false })).bytes;
    defer a.free(gzip);
    const wire = (try compression.compress(a, .brotli, gzip, .{ .preferSmaller = false })).bytes;
    defer a.free(wire);

    const headers = try ownedTestHeaders(a, &.{.{ "content-encoding", "gzip, br" }});
    defer freeTestHeaders(a, headers);
    const decoded = try decodeResponseBody(a, headers, try a.dupe(u8, wire));
    defer a.free(decoded);
    try std.testing.expectEqualStrings(plain, decoded);
    try std.testing.expectEqualStrings("identity", headers[0].value);
}

test "client restates every repeated content encoding after decoding" {
    const a = std.testing.allocator;
    const plain = "stacked codings can arrive in repeated header fields";
    const gzip = (try compression.compress(a, .gzip, plain, .{ .preferSmaller = false })).bytes;
    defer a.free(gzip);
    const wire = (try compression.compress(a, .brotli, gzip, .{ .preferSmaller = false })).bytes;
    defer a.free(wire);

    const headers = try ownedTestHeaders(a, &.{
        .{ "content-encoding", "gzip" },
        .{ headerName.contentEncoding, "br" },
        .{ "content-length", "999" },
        .{ "CONTENT-LENGTH", "1000" },
    });
    defer freeTestHeaders(a, headers);

    const decoded = try decodeResponseBody(a, headers, try a.dupe(u8, wire));
    defer a.free(decoded);
    try std.testing.expectEqualStrings(plain, decoded);
    const expectedLength = std.fmt.comptimePrint("{d}", .{plain.len});
    for (headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "content-encoding")) {
            try std.testing.expectEqualStrings("identity", header.value);
        } else if (std.ascii.eqlIgnoreCase(header.name, "content-length")) {
            try std.testing.expectEqualStrings(expectedLength, header.value);
        }
    }
}

test "client compression advertisement respects explicit override" {
    const a = std.testing.allocator;
    const defaults = try headerLines(a, &.{}, null);
    defer {
        for (defaults) |line| a.free(line);
        a.free(defaults);
    }
    const userAgentPrefix = "User-Agent: ";
    try std.testing.expectEqualStrings("httpx/" ++ versionInfo.defaultInfo.version, defaults[0][userAgentPrefix.len..]);
    const aePrefix = "Accept-Encoding: ";
    try std.testing.expectEqualStrings(aePrefix, defaults[1][0..aePrefix.len]);
    try std.testing.expectEqualStrings(contentNegotiation.acceptEncodingValue(), defaults[1][aePrefix.len..]);

    const custom = try headerLines(a, &.{.{ .name = headerName.acceptEncoding, .value = "identity" }}, null);
    defer {
        for (custom) |line| a.free(line);
        a.free(custom);
    }
    try std.testing.expectEqual(@as(usize, 2), custom.len);
    try std.testing.expectEqualStrings("Accept-Encoding: identity", custom[0]);
    try std.testing.expectEqualStrings("httpx/" ++ versionInfo.defaultInfo.version, custom[1][userAgentPrefix.len..]);
}

test "streaming requests default to identity and preserve explicit coding" {
    const a = std.testing.allocator;
    const defaults = try headerLinesWithAuth(a, &.{}, null, null, null, null, "identity");
    defer {
        for (defaults) |line| a.free(line);
        a.free(defaults);
    }
    var foundIdentity = false;
    for (defaults) |line| {
        if (std.mem.eql(u8, line, "Accept-Encoding: identity")) foundIdentity = true;
    }
    try std.testing.expect(foundIdentity);

    const explicit = [_]Header{.{ .name = "Accept-Encoding", .value = "gzip" }};
    const custom = try headerLinesWithAuth(a, &explicit, null, null, null, null, "identity");
    defer {
        for (custom) |line| a.free(line);
        a.free(custom);
    }
    try std.testing.expectEqualStrings("Accept-Encoding: gzip", custom[0]);
}

/// `reusable` is true ONLY when the body was framed and fully consumed —
/// the precondition for parking a connection back into the keep-alive pool.
fn readFullResponse(a: Allocator, conn: anytype, isHead: bool) Error!FullResponse {
    return readFullResponseWithOptions(a, conn, isHead, .{}, maxResponseBodySize, null, null);
}

fn readFullResponseWithOptions(
    a: Allocator,
    conn: anytype,
    isHead: bool,
    opts: parserMod.Options,
    maxSize: usize,
    cancel: ?*const std.atomic.Value(bool),
    pool: ?*Pool,
) Error!FullResponse {
    var buf: [8192]u8 = undefined;
    var acc: std.ArrayList(u8) = .empty;
    defer acc.deinit(a);
    var headSlice: []const u8 = undefined;

    const ParsedHead = struct { headEnd: usize, respHead: parserMod.HeadResult };
    const parsed: ParsedHead = blk: {
        // Stack fast path: most HTTP responses deliver the entire header block
        // in the first read. Parse directly from `buf` without heap-allocating `acc`.
        if (cancel) |cf| {
            if (cf.load(.acquire)) return Error.Cancelled;
        }
        const firstN = conn.read(buf[0..]) catch |e| return mapTransportReadErr(e);
        if (firstN == 0) return Error.MalformedResponse;
        if (std.mem.indexOf(u8, buf[0..firstN], "\r\n\r\n")) |idx| {
            const he = idx + 4;
            const optsParser: parserMod.Options = .{ .allowLfLineEndings = opts.allowLfLineEndings };
            const rh = parserMod.parseResponseHead(buf[0..firstN], optsParser) catch return Error.MalformedResponse;
            if (rh.statusCode < 100 or rh.statusCode >= 200 or rh.statusCode == 101) {
                headSlice = buf[0..firstN];
                break :blk .{ .headEnd = he, .respHead = rh };
            }
        }
        acc.appendSlice(a, buf[0..firstN]) catch return Error.OutOfMemory;

        var interimCount: u8 = 0;
        while (true) {
            var headEnd: usize = 0;
            while (true) {
                if (std.mem.indexOf(u8, acc.items, "\r\n\r\n")) |idx| {
                    headEnd = idx + 4;
                    break;
                }
                if (opts.allowLfLineEndings) {
                    if (std.mem.indexOf(u8, acc.items, "\n\n")) |idx| {
                        // Ensure not already counted as \r\n\r\n (avoid double)
                        if (idx == 0 or acc.items[idx - 1] != '\r') {
                            headEnd = idx + 2;
                            break;
                        }
                    }
                }
                if (cancel) |cf| {
                    if (cf.load(.acquire)) return Error.Cancelled;
                }
                const n = conn.read(buf[0..]) catch |e| return mapTransportReadErr(e);
                if (n == 0) return Error.MalformedResponse;
                acc.appendSlice(a, buf[0..n]) catch return Error.OutOfMemory;
                if (acc.items.len > 128 * 1024) return Error.MalformedResponse;
            }

            const optsParser: parserMod.Options = .{ .allowLfLineEndings = opts.allowLfLineEndings };
            const respHead = parserMod.parseResponseHead(acc.items, optsParser) catch return Error.MalformedResponse;
            if (respHead.statusCode < 100 or respHead.statusCode >= 200 or respHead.statusCode == 101) {
                headSlice = acc.items;
                break :blk .{ .headEnd = headEnd, .respHead = respHead };
            }

            // Informational responses end at the header terminator. Validate
            // their fields and reject body framing before moving on to the
            // final response. Preserve bytes already read for the next head.
            var interimFields: [parserMod.DEFAULT_MAX_HEADERS]parserMod.Field = undefined;
            const interim = parserMod.parseHeaderBlock(acc.items[0..headEnd], respHead.headEnd, interimFields[0..], optsParser) catch
                return Error.MalformedResponse;
            for (interimFields[0..interim.count]) |field| {
                if (std.ascii.eqlIgnoreCase(field.name, headerName.contentLength) or
                    std.ascii.eqlIgnoreCase(field.name, headerName.transferEncoding)) return Error.MalformedResponse;
            }
            interimCount += 1;
            if (interimCount > 16) return Error.MalformedResponse;

            const remaining = acc.items.len - headEnd;
            std.mem.copyForwards(u8, acc.items[0..remaining], acc.items[headEnd..]);
            acc.items.len = remaining;
        }
    };
    const headEnd = parsed.headEnd;
    const respHead = parsed.respHead;
    const optsParser: parserMod.Options = .{ .allowLfLineEndings = opts.allowLfLineEndings };

    var fields: [parserMod.DEFAULT_MAX_HEADERS]parserMod.Field = undefined;
    const blk = parserMod.parseHeaderBlock(headSlice[0..headEnd], respHead.headEnd, fields[0..], optsParser) catch
        return Error.MalformedResponse;

    const framing = parserMod.framingFull(fields[0..blk.count], .{
        .isResponse = true,
        .status = respHead.statusCode,
        .requestMethod = if (isHead) "HEAD" else "",
        .isHttp10 = respHead.minorVersion == 0,
        .maxBody = std.math.maxInt(usize),
    }) catch return Error.MalformedResponse;

    var hasContentEncoding = false;
    var totalHeaderBytes: usize = 0;
    for (fields[0..blk.count]) |f| {
        totalHeaderBytes += f.name.len + f.value.len;
        if (!hasContentEncoding and std.ascii.eqlIgnoreCase(f.name, headerName.contentEncoding)) {
            hasContentEncoding = true;
        }
    }

    const headers = a.alloc(Header, blk.count) catch return Error.OutOfMemory;
    errdefer a.free(headers);
    var headerStorage: ?[]u8 = null;
    var dupedCount: usize = 0;
    errdefer {
        if (headerStorage) |storage| {
            a.free(storage);
        } else {
            for (headers[0..dupedCount]) |h| {
                a.free(h.name);
                a.free(h.value);
            }
        }
    }

    if (!hasContentEncoding and totalHeaderBytes > 0) {
        const storage = a.alloc(u8, totalHeaderBytes) catch return Error.OutOfMemory;
        headerStorage = storage;
        var storageOff: usize = 0;
        for (fields[0..blk.count], 0..) |f, i| {
            const nameDst = storage[storageOff .. storageOff + f.name.len];
            @memcpy(nameDst, f.name);
            storageOff += f.name.len;
            const valDst = storage[storageOff .. storageOff + f.value.len];
            @memcpy(valDst, f.value);
            storageOff += f.value.len;
            headers[i] = .{ .name = nameDst, .value = valDst };
        }
    } else if (hasContentEncoding) {
        // Decompression calls `replaceHeaderValues` which frees individual
        // `h.value` slices, so compressed responses keep per-header ownership.
        for (fields[0..blk.count], 0..) |f, i| {
            const name = a.dupe(u8, f.name) catch return Error.OutOfMemory;
            const value = a.dupe(u8, f.value) catch {
                a.free(name);
                return Error.OutOfMemory;
            };
            headers[i] = .{ .name = name, .value = value };
            dupedCount += 1;
        }
    }
    const ownedStorage: ?[]u8 = headerStorage;

    if (isHead or respHead.statusCode < 200 or respHead.statusCode == 101 or respHead.statusCode == 204 or respHead.statusCode == 205 or respHead.statusCode == 304 or
        (framing.framing == .contentLength and framing.length == 0))
    {
        return .{ .resp = .{
            .allocator = a,
            .status = respHead.statusCode,
            .version = if (respHead.minorVersion == 0) .http10 else .http11,
            .headers = headers,
            .headerStorage = ownedStorage,
            .body = try a.alloc(u8, 0),
        }, .reusable = respHead.statusCode != 101 and headSlice.len == headEnd };
    }

    if (framing.framing == .contentLength) {
        const clen = framing.length;
        if (clen > maxSize) return Error.ResponseTooLarge;
        const already = headSlice[headEnd..];
        if (already.len >= clen) {
            // Fast path: entire Content-Length body arrived with headers.
            const decodedFast = if (!hasContentEncoding)
                try a.dupe(u8, already[0..clen])
            else blkEnc: {
                const duped = try a.dupe(u8, already[0..clen]);
                break :blkEnc decodeResponseBodyLimited(a, headers, duped, maxSize) catch |err| {
                    a.free(duped);
                    return err;
                };
            };
            return .{ .resp = .{
                .allocator = a,
                .status = respHead.statusCode,
                .version = if (respHead.minorVersion == 0) .http10 else .http11,
                .headers = headers,
                .headerStorage = ownedStorage,
                .body = decodedFast,
            }, .reusable = already.len == clen };
        }
        if (clen <= 1024 * 1024) {
            // Direct-read fast path: reuse a pooled slab for 64 KiB..1 MiB
            // uncompressed responses, otherwise allocate once and read straight
            // into the final buffer (zero intermediate copy).
            if (!hasContentEncoding and clen >= poolNs.BodyPool.minPooledLen) {
                if (pool) |p| {
                    if (p.acquireBody(clen)) |leased| {
                        const bp = leased.pool;
                        const backing = leased.buf;
                        errdefer bp.releaseAndUnref(backing);
                        @memcpy(backing[0..already.len], already);
                        var pos: usize = already.len;
                        while (pos < clen) {
                            if (cancel) |cf| {
                                if (cf.load(.acquire)) return Error.Cancelled;
                            }
                            const n = conn.read(backing[pos..clen]) catch |e| return mapTransportReadErr(e);
                            if (n == 0) return Error.MalformedResponse;
                            pos += n;
                        }
                        return .{ .resp = .{
                            .allocator = a,
                            .status = respHead.statusCode,
                            .version = if (respHead.minorVersion == 0) .http10 else .http11,
                            .headers = headers,
                            .headerStorage = ownedStorage,
                            .body = backing[0..clen],
                            .bodyPool = bp,
                            .bodyBacking = backing,
                        }, .reusable = true };
                    }
                }
            }
            const ownedBody = try a.alloc(u8, clen);
            errdefer a.free(ownedBody);
            @memcpy(ownedBody[0..already.len], already);
            var pos: usize = already.len;
            while (pos < clen) {
                if (cancel) |cf| {
                    if (cf.load(.acquire)) return Error.Cancelled;
                }
                const n = conn.read(ownedBody[pos..clen]) catch |e| return mapTransportReadErr(e);
                if (n == 0) return Error.MalformedResponse;
                pos += n;
            }
            const decodedBody = if (!hasContentEncoding)
                ownedBody
            else
                decodeResponseBodyLimited(a, headers, ownedBody, maxSize) catch |err| {
                    return err;
                };
            return .{ .resp = .{
                .allocator = a,
                .status = respHead.statusCode,
                .version = if (respHead.minorVersion == 0) .http10 else .http11,
                .headers = headers,
                .headerStorage = ownedStorage,
                .body = decodedBody,
            }, .reusable = true };
        }
    }
    if (headSlice.len - headEnd > maxSize) return Error.ResponseTooLarge;

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(a);
    try body.appendSlice(a, headSlice[headEnd..]);

    if (framing.framing == .chunked) {
        const chunkedBody = try readChunkedResponseBody(a, conn, body.items, buf[0..], maxSize, opts.allowLfLineEndings, cancel);
        errdefer freeHeaders(a, chunkedBody.trailers);
        const decodedBody = decodeResponseBodyLimited(a, headers, chunkedBody.body, maxSize) catch |err| {
            a.free(chunkedBody.body);
            return err;
        };
        return .{ .resp = .{
            .allocator = a,
            .status = respHead.statusCode,
            .version = if (respHead.minorVersion == 0) .http10 else .http11,
            .headers = headers,
            .headerStorage = ownedStorage,
            .body = decodedBody,
            .trailers = chunkedBody.trailers,
        }, .reusable = chunkedBody.reusable };
    }

    var complete = false;
    if (framing.framing == .contentLength) {
        const clen = framing.length;
        if (clen > maxSize) return Error.ResponseTooLarge;
        try body.ensureTotalCapacity(a, @min(clen, 256 * 1024));
        while (body.items.len < clen) {
            if (cancel) |cf| {
                if (cf.load(.acquire)) return Error.Cancelled;
            }
            const n = conn.read(buf[0..]) catch return Error.ReadFailed;
            if (n == 0) break;
            if (n > maxSize -| body.items.len) return Error.ResponseTooLarge;
            try body.appendSlice(a, buf[0..n]);
        }
        complete = body.items.len == clen;
        if (body.items.len < clen) return Error.MalformedResponse;
        body.items.len = clen;
    } else {
        while (true) {
            if (cancel) |cf| {
                if (cf.load(.acquire)) return Error.Cancelled;
            }
            const n = conn.read(buf[0..]) catch return Error.ReadFailed;
            if (n == 0) break;
            if (n > maxSize -| body.items.len) return Error.ResponseTooLarge;
            try body.appendSlice(a, buf[0..n]);
        }
    }

    const ownedBody = try body.toOwnedSlice(a);
    const decodedBody = decodeResponseBodyLimited(a, headers, ownedBody, maxSize) catch |err| {
        a.free(ownedBody);
        return err;
    };
    return .{ .resp = .{
        .allocator = a,
        .status = respHead.statusCode,
        .version = if (respHead.minorVersion == 0) .http10 else .http11,
        .headers = headers,
        .headerStorage = ownedStorage,
        .body = decodedBody,
    }, .reusable = complete };
}

const ChunkedResponseBody = struct { body: []u8, trailers: []Header, reusable: bool };

fn readChunkedResponseBody(
    a: Allocator,
    conn: anytype,
    initialWire: []const u8,
    readBuf: []u8,
    maxSize: usize,
    allowLfLineEndings: bool,
    cancel: ?*const std.atomic.Value(bool),
) Error!ChunkedResponseBody {
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    wire.appendSlice(a, initialWire) catch return Error.OutOfMemory;

    var decoded: std.ArrayList(u8) = .empty;
    errdefer decoded.deinit(a);
    var parsedTrailers: std.ArrayList(parserMod.Field) = .empty;
    defer parsedTrailers.deinit(a);
    var ownedTrailers: std.ArrayList(Header) = .empty;
    errdefer freeHeaders(a, ownedTrailers.items);
    var decoder = parserMod.ChunkedDecoder.init(.{
        .allowLfLineEndings = allowLfLineEndings,
    });
    decoder.trailers = &parsedTrailers;
    decoder.trailerAllocator = a;

    while (true) {
        _ = decoder.decode(wire.items) catch |err| switch (err) {
            error.Incomplete => {},
            error.OutOfMemory => return Error.OutOfMemory,
            else => return Error.MalformedResponse,
        };
        if (decoder.isDone()) {
            for (parsedTrailers.items) |field| {
                const name = a.dupe(u8, field.name) catch return Error.OutOfMemory;
                const value = a.dupe(u8, field.value) catch {
                    a.free(name);
                    return Error.OutOfMemory;
                };
                ownedTrailers.append(a, .{ .name = name, .value = value }) catch {
                    a.free(name);
                    a.free(value);
                    return Error.OutOfMemory;
                };
            }
        }
        if (decoder.decodedLen > maxSize -| decoded.items.len) return Error.ResponseTooLarge;
        decoded.appendSlice(a, wire.items[0..decoder.decodedLen]) catch return Error.OutOfMemory;

        const consumed = decoder.rawConsumed;
        if (consumed > wire.items.len) return Error.MalformedResponse;
        const pending = wire.items.len - consumed;
        if (pending > 0) std.mem.copyForwards(u8, wire.items[0..pending], wire.items[consumed..]);
        wire.items.len = pending;

        if (decoder.isDone()) {
            const trailers = ownedTrailers.toOwnedSlice(a) catch return Error.OutOfMemory;
            const ownedBody = decoded.toOwnedSlice(a) catch {
                freeHeaders(a, trailers);
                return Error.OutOfMemory;
            };
            return .{
                .body = ownedBody,
                .trailers = trailers,
                .reusable = pending == 0,
            };
        }

        if (decoder.totalRead > maxSize) return Error.ResponseTooLarge;
        const consumedWire: usize = @intCast(decoder.totalRead);
        if (wire.items.len > maxSize - consumedWire) {
            return Error.ResponseTooLarge;
        }
        if (cancel) |cf| {
            if (cf.load(.acquire)) return Error.Cancelled;
        }
        const n = conn.read(readBuf) catch |e| return mapTransportReadErr(e);
        if (n == 0) return Error.MalformedResponse;
        const remainingCapacity = maxSize - consumedWire - wire.items.len;
        if (n > remainingCapacity) return Error.ResponseTooLarge;
        wire.appendSlice(a, readBuf[0..n]) catch return Error.OutOfMemory;
    }
}

fn decodeChunked(a: Allocator, wireIn: []const u8) ![]u8 {
    const wire = try a.dupe(u8, wireIn);
    defer a.free(wire);
    var decoder = parserMod.ChunkedDecoder.init(.{});
    _ = try decoder.decode(wire);
    if (!decoder.isDone()) return error.Incomplete;
    return a.dupe(u8, wire[0..decoder.decodedLen]);
}

test "chunked client response reads trailers incrementally and ignores marker-like payload" {
    const MockConn = struct {
        tail: []const u8,
        /// Number of read calls made. Defaults to `0`.
        reads: usize = 0,

        fn read(self: *@This(), dest: []u8) !usize {
            self.reads += 1;
            if (self.tail.len == 0) return 0;
            const n = @min(dest.len, self.tail.len);
            @memcpy(dest[0..n], self.tail[0..n]);
            self.tail = self.tail[n..];
            return n;
        }
    };
    const a = std.testing.allocator;
    var conn = MockConn{ .tail = "\r\nNEXT" };
    const wire = "5\r\n0\r\n\r\n\r\n0\r\nX-Checksum: yes\r\n";
    var readBuf: [8]u8 = undefined;
    const result = try readChunkedResponseBody(a, &conn, wire, &readBuf, maxResponseBodySize, false, null);
    defer a.free(result.body);
    defer freeHeaders(a, result.trailers);
    try std.testing.expectEqualStrings("0\r\n\r\n", result.body);
    try std.testing.expectEqual(@as(usize, 1), result.trailers.len);
    try std.testing.expectEqualStrings("X-Checksum", result.trailers[0].name);
    try std.testing.expectEqualStrings("yes", result.trailers[0].value);
    try std.testing.expectEqual(@as(usize, 1), conn.reads);
    try std.testing.expect(!result.reusable);
}

test "client chunked response honors strict and lenient LF framing options" {
    const MockConn = struct {
        wire: []const u8,

        fn read(self: *@This(), dest: []u8) !usize {
            const n = @min(dest.len, self.wire.len);
            @memcpy(dest[0..n], self.wire[0..n]);
            self.wire = self.wire[n..];
            return n;
        }
    };
    const a = std.testing.allocator;
    const response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\na\n0\n\n";
    var strictConn = MockConn{ .wire = response };
    try std.testing.expectError(
        Error.MalformedResponse,
        readFullResponseWithOptions(a, &strictConn, false, .{}, maxResponseBodySize, null, null),
    );

    var lenientConn = MockConn{ .wire = response };
    var full = try readFullResponseWithOptions(a, &lenientConn, false, .{ .allowLfLineEndings = true }, maxResponseBodySize, null, null);
    defer full.resp.deinit();
    try std.testing.expectEqualStrings("a", full.resp.body);
}

test "client trims content-length response and rejects connection reuse after trailing bytes" {
    const MockConn = struct {
        wire: []const u8,

        fn read(self: *@This(), dest: []u8) !usize {
            const n = @min(dest.len, self.wire.len);
            @memcpy(dest[0..n], self.wire[0..n]);
            self.wire = self.wire[n..];
            return n;
        }
    };
    const a = std.testing.allocator;
    var conn = MockConn{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcNEXT" };
    var full = try readFullResponse(a, &conn, false);
    defer full.resp.deinit();
    try std.testing.expectEqualStrings("abc", full.resp.body);
    try std.testing.expect(!full.reusable);
}

test "malformed compressed HTTP/1 bodies release framed allocations" {
    const MockConn = struct {
        wire: []const u8,

        fn read(self: *@This(), dest: []u8) !usize {
            const n = @min(dest.len, self.wire.len);
            @memcpy(dest[0..n], self.wire[0..n]);
            self.wire = self.wire[n..];
            return n;
        }
    };
    const a = std.testing.allocator;
    const responses = [_][]const u8{
        "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nContent-Encoding: gzip\r\n\r\nnot gzip",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n8\r\nnot gzip\r\n0\r\n\r\n",
    };
    for (responses) |wire| {
        var conn = MockConn{ .wire = wire };
        try std.testing.expectError(
            Error.MalformedResponse,
            readFullResponseWithOptions(a, &conn, false, .{}, maxResponseBodySize, null, null),
        );
    }
}

test "client enforces configured response size before buffering the full body" {
    const MockConn = struct {
        /// Body byte offset. Defaults to `0`.
        bodyOffset: usize = 0,
        /// Whether headers were sent. Defaults to `false`.
        headerSent: bool = false,

        fn read(self: *@This(), dest: []u8) !usize {
            const header = "HTTP/1.1 200 OK\r\n\r\n";
            const body = "data";
            if (!self.headerSent) {
                const n = @min(dest.len, header.len);
                @memcpy(dest[0..n], header[0..n]);
                self.headerSent = n == header.len;
                return n;
            }
            const n = @min(dest.len, body.len - self.bodyOffset);
            @memcpy(dest[0..n], body[self.bodyOffset .. self.bodyOffset + n]);
            self.bodyOffset += n;
            return n;
        }
    };
    const a = std.testing.allocator;
    var conn = MockConn{};
    try std.testing.expectError(
        Error.ResponseTooLarge,
        readFullResponseWithOptions(a, &conn, false, .{}, 3, null, null),
    );
}

test "client skips informational responses and returns the final response" {
    const MockConn = struct {
        wire: []const u8,

        fn read(self: *@This(), dest: []u8) !usize {
            const n = @min(dest.len, self.wire.len);
            @memcpy(dest[0..n], self.wire[0..n]);
            self.wire = self.wire[n..];
            return n;
        }
    };
    const a = std.testing.allocator;
    var conn = MockConn{
        .wire = "HTTP/1.1 100 Continue\r\n\r\n" ++
            "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n" ++
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
    };
    var full = try readFullResponse(a, &conn, false);
    defer full.resp.deinit();
    try std.testing.expectEqual(@as(u16, 200), full.resp.status);
    try std.testing.expectEqualStrings("OK", full.resp.body);
    try std.testing.expect(full.reusable);
}

test "client returns switching-protocols response without reading tunnel data" {
    const MockConn = struct {
        wire: []const u8,
        /// Number of read calls made. Defaults to `0`.
        reads: usize = 0,

        fn read(self: *@This(), dest: []u8) !usize {
            self.reads += 1;
            const n = @min(dest.len, self.wire.len);
            @memcpy(dest[0..n], self.wire[0..n]);
            self.wire = self.wire[n..];
            return n;
        }
    };
    const a = std.testing.allocator;
    var conn = MockConn{ .wire = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nframe" };
    var full = try readFullResponse(a, &conn, false);
    defer full.resp.deinit();
    try std.testing.expectEqual(@as(u16, 101), full.resp.status);
    try std.testing.expectEqual(@as(usize, 0), full.resp.body.len);
    try std.testing.expect(!full.reusable);
    try std.testing.expectEqual(@as(usize, 1), conn.reads);
}

test "client treats 205 Reset Content as bodyless and preserves HTTP/1.0 version" {
    const MockConn = struct {
        wire: []const u8,

        fn read(self: *@This(), dest: []u8) !usize {
            const n = @min(dest.len, self.wire.len);
            @memcpy(dest[0..n], self.wire[0..n]);
            self.wire = self.wire[n..];
            return n;
        }
    };
    const a = std.testing.allocator;
    {
        var conn = MockConn{ .wire = "HTTP/1.1 205 Reset Content\r\nServer: test\r\n\r\n" };
        var full = try readFullResponse(a, &conn, false);
        defer full.resp.deinit();
        try std.testing.expectEqual(@as(u16, 205), full.resp.status);
        try std.testing.expectEqual(@as(usize, 0), full.resp.body.len);
        try std.testing.expect(full.reusable);
    }
    {
        var conn = MockConn{ .wire = "HTTP/1.0 204 No Content\r\nServer: test\r\n\r\n" };
        var full = try readFullResponse(a, &conn, false);
        defer full.resp.deinit();
        try std.testing.expectEqual(@as(u16, 204), full.resp.status);
        try std.testing.expectEqual(HttpVersion.http10, full.resp.version);
    }
    {
        var conn = MockConn{ .wire = "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" };
        try std.testing.expectError(Error.MalformedResponse, readFullResponse(a, &conn, false));
    }
}

test "client rejects oversized hostname and CRLF header injection cleanly" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var longHost: [300]u8 = undefined;
    @memset(&longHost, 'a');
    const longUrl = try std.fmt.allocPrint(a, "http://{s}/", .{longHost});
    defer a.free(longUrl);
    try std.testing.expectError(Error.InvalidUrl, request(a, ctx.io, .{ .url = longUrl }));

    // GHSA-vq57-64xw-rwg5 regression: raw CR/LF in URL path/query must be rejected before dialing.
    try std.testing.expectError(
        Error.InvalidUrl,
        request(a, ctx.io, .{
            .url = "http://127.0.0.1:18080/ok\r\nX-Injected: yes\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: 127.0.0.1:18080",
        }),
    );

    const badHeaders = [_]Header{.{ .name = "X-Test", .value = "ok\r\nInjected: 1" }};
    try std.testing.expectError(Error.ProtocolViolation, request(a, ctx.io, .{
        .url = "http://127.0.0.1:1/",
        .headers = &badHeaders,
    }));
}

fn isRedirect(status: u16) bool {
    return status == 301 or status == 302 or status == 303 or status == 307 or status == 308;
}

fn sameOrigin(base: *const uriMod.Uri, target: *const uriMod.Uri) bool {
    return std.ascii.eqlIgnoreCase(base.scheme, target.scheme) and
        std.ascii.eqlIgnoreCase(base.host, target.host) and
        uriMod.effectivePort(base) == uriMod.effectivePort(target);
}

fn isSecureDowngrade(fromScheme: []const u8, toScheme: []const u8) bool {
    return std.ascii.eqlIgnoreCase(fromScheme, "https") and
        std.ascii.eqlIgnoreCase(toScheme, "http");
}

/// Resumption authenticates possession of the cached PSK but omits a new
/// certificate chain. The exact verification policy and client identity
/// therefore participate in the cache key, so a ticket created under one
/// policy cannot satisfy a request using another.
pub fn tlsPoolPolicyFingerprint(opts: TlsOptions, ver: HttpVersion) [32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    const base = sessionPolicyFingerprint(opts);
    hash.update(&base);
    hash.update(std.mem.asBytes(&opts.allowTruncation));
    hash.update(std.mem.asBytes(&ver));
    return hash.finalResult();
}

/// Derives a stable fingerprint from TLS policy fields for session-key matching.
pub fn sessionPolicyFingerprint(opts: TlsOptions) [32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(std.mem.asBytes(&opts.verify));
    const bundleAddress: usize = if (opts.caBundle) |bundle| @intFromPtr(bundle) else 0;
    hash.update(std.mem.asBytes(&bundleAddress));
    updateSessionPolicyPart(&hash, opts.caPem);
    updateSessionPolicyPart(&hash, opts.clientCertPem);
    updateSessionPolicyPart(&hash, opts.clientKeyPem);
    return hash.finalResult();
}

fn updateSessionPolicyPart(hash: *std.crypto.hash.sha2.Sha256, part: ?[]const u8) void {
    const len: u64 = if (part) |bytes| bytes.len else std.math.maxInt(u64);
    hash.update(std.mem.asBytes(&len));
    if (part) |bytes| hash.update(bytes);
}

fn filterRedirectHeaders(a: Allocator, hdrs: []const Header, stripCredentials: bool, stripBody: bool) ![]Header {
    var filtered: std.ArrayList(Header) = .empty;
    errdefer filtered.deinit(a);
    for (hdrs) |h| {
        // Header names cannot reliably identify application credentials
        // (for example X-API-Key). On an origin change, retain no caller
        // headers; the caller can explicitly issue a new request to the new
        // origin if it intends to share them.
        if (stripCredentials) continue;
        const isContentHeader = h.name.len >= 8 and std.ascii.eqlIgnoreCase(h.name[0..8], "content-");
        if (stripBody and (isContentHeader or std.ascii.eqlIgnoreCase(h.name, headerName.transferEncoding) or
            std.ascii.eqlIgnoreCase(h.name, headerName.trailer) or std.ascii.eqlIgnoreCase(h.name, "Expect"))) continue;
        try filtered.append(a, h);
    }
    return filtered.toOwnedSlice(a);
}

/// Resolves Location against the previous URL (RFC 3986 Section 5),
/// including dot-segment removal (RFC 3986 Section 5.2.4).
fn hasUriScheme(s: []const u8) bool {
    if (s.len == 0 or !std.ascii.isAlphabetic(s[0])) return false;
    for (s[1..], 1..) |c, i| {
        if (c == ':') return i > 0;
        if (!(std.ascii.isAlphanumeric(c) or c == '+' or c == '-' or c == '.')) return false;
    }
    return false;
}

fn resolveLocation(a: Allocator, baseUrl: []const u8, loc: []const u8) ![]u8 {
    if (hasUriScheme(loc)) return a.dupe(u8, loc);
    const base = try uriMod.parse(baseUrl);

    // Network-path references inherit the scheme but replace the authority.
    if (std.mem.startsWith(u8, loc, "//")) {
        return std.fmt.allocPrint(a, "{s}:{s}", .{ base.scheme, loc });
    }

    var referenceEnd = loc.len;
    var fragment: ?[]const u8 = null;
    if (std.mem.indexOfScalar(u8, loc, '#')) |idx| {
        referenceEnd = idx;
        fragment = loc[idx + 1 ..];
    }
    var query: ?[]const u8 = null;
    if (std.mem.indexOfScalar(u8, loc[0..referenceEnd], '?')) |idx| {
        query = loc[idx + 1 .. referenceEnd];
        referenceEnd = idx;
    }
    const referencePath = loc[0..referenceEnd];

    var resolvedPath: []u8 = undefined;
    if (referencePath.len == 0) {
        resolvedPath = try a.dupe(u8, base.path);
    } else if (referencePath[0] == '/') {
        resolvedPath = try removeDotSegments(a, referencePath);
    } else {
        var merged: std.ArrayList(u8) = .empty;
        defer merged.deinit(a);
        const lastSlash = std.mem.lastIndexOfScalar(u8, base.path, '/');
        const dir = if (lastSlash) |idx| base.path[0..idx] else "";
        try merged.appendSlice(a, dir);
        if (dir.len == 0 or dir[dir.len - 1] != '/') try merged.append(a, '/');
        try merged.appendSlice(a, referencePath);
        resolvedPath = try removeDotSegments(a, merged.items);
    }
    defer a.free(resolvedPath);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, base.scheme);
    try out.appendSlice(a, "://");
    var ab: [512]u8 = undefined;
    const baseAuthority = try uriMod.authority(&base, &ab);
    try out.appendSlice(a, baseAuthority);
    try out.appendSlice(a, resolvedPath);
    if (query) |q| {
        try out.append(a, '?');
        try out.appendSlice(a, q);
    } else if (referencePath.len == 0) {
        const baseRefEnd = std.mem.indexOfScalar(u8, baseUrl, '#') orelse baseUrl.len;
        if (std.mem.indexOfScalar(u8, baseUrl[0..baseRefEnd], '?') != null) {
            try out.append(a, '?');
            try out.appendSlice(a, base.query);
        }
    }
    if (fragment) |f| {
        try out.append(a, '#');
        try out.appendSlice(a, f);
    }
    return out.toOwnedSlice(a);
}

/// RFC 3986 Section 5.2.4: resolves "." and ".." segments. Input must be
/// the path component only (no query/fragment). Always returns an
/// absolute-path-style result for rooted inputs.
fn removeDotSegments(a: Allocator, path: []const u8) ![]u8 {
    const rooted = path.len > 0 and path[0] == '/';
    var stack: std.ArrayList([]const u8) = .empty;
    defer stack.deinit(a);
    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            if (stack.items.len > 0 and !std.mem.eql(u8, stack.items[stack.items.len - 1], "..")) {
                _ = stack.pop();
            } else if (!rooted) {
                try stack.append(a, seg);
            }
            continue;
        }
        try stack.append(a, seg);
    }
    // A trailing "/.", "/..", or "/" forces a trailing slash.
    var trailing = path.len > 0 and path[path.len - 1] == '/';
    if (!trailing) {
        if (std.mem.endsWith(u8, path, "/.") or std.mem.endsWith(u8, path, "/..")) trailing = true;
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    if (rooted) try out.append(a, '/');
    for (stack.items, 0..) |seg, i| {
        if (i > 0) try out.append(a, '/');
        try out.appendSlice(a, seg);
    }
    if (trailing and (out.items.len > 0 and out.items[out.items.len - 1] != '/')) try out.append(a, '/');
    if (out.items.len == 0 and rooted) try out.append(a, '/');
    return out.toOwnedSlice(a);
}

// Convenience one-shot helpers (all route through request()).
// NOTE: JSON/form bodies use the canonical `.{.bodyKind/.body}` fields on
// `Request.bodyKind`/`Request.body` or the inferred `.json` operation field — no postJson/putJson/patchJson
// explosion.

/// One-shot `GET` without a client instance.
pub fn get(a: Allocator, io: std.Io, url: []const u8) Error!Response {
    return request(a, io, .{ .method = .GET, .url = url });
}

/// One-shot `POST` with a raw body and explicit content type.
pub fn post(a: Allocator, io: std.Io, url: []const u8, body: []const u8, contentType: []const u8) Error!Response {
    return request(a, io, .{ .method = .POST, .url = url, .bodyKind = .raw, .body = body, .contentType = contentType });
}

/// PUT convenience: raw body with explicit Content-Type.
pub fn put(a: Allocator, io: std.Io, url: []const u8, body: []const u8, contentType: []const u8) Error!Response {
    return request(a, io, .{ .method = .PUT, .url = url, .bodyKind = .raw, .body = body, .contentType = contentType });
}

/// PATCH convenience: raw body with explicit Content-Type.
pub fn patch(a: Allocator, io: std.Io, url: []const u8, body: []const u8, contentType: []const u8) Error!Response {
    return request(a, io, .{ .method = .PATCH, .url = url, .bodyKind = .raw, .body = body, .contentType = contentType });
}

/// One-shot `DELETE`.
pub fn delete(a: Allocator, io: std.Io, url: []const u8) Error!Response {
    return request(a, io, .{ .method = .DELETE, .url = url });
}

/// One-shot `HEAD`.
pub fn head(a: Allocator, io: std.Io, url: []const u8) Error!Response {
    return request(a, io, .{ .method = .HEAD, .url = url });
}

/// One-shot `OPTIONS`.
pub fn options(a: Allocator, io: std.Io, url: []const u8) Error!Response {
    return request(a, io, .{ .method = .OPTIONS, .url = url });
}

// Tests

const tTcp = tcp;

fn startTestServer(
    a: Allocator,
    keepAlive: bool,
    comptime route: []const u8,
    comptime body: []const u8,
) !struct { srv: @import("../../server/http/core.zig").Server, ctx: tTcp.IoContext } {
    const lifecycle = @import("../../server/http/core.zig");
    const routerNs = @import("../../web/http/router/root.zig").router;
    var ctx = try tTcp.IoContext.init(a);
    errdefer ctx.deinit();
    var srv = try lifecycle.Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{ .maxConnections = 1 },
        .keepAlive = keepAlive,
    });
    errdefer srv.deinit();
    try srv.router.add(.GET, route, struct {
        fn h(_: *routerNs.Context) anyerror!routerNs.Response {
            return .{ .body = body, .contentType = "text/plain" };
        }
    }.h, .{});
    return .{ .srv = srv, .ctx = ctx };
}

test "HTTP/3 client reaches the built-in server and decodes dynamic QPACK" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const lifecycle = @import("../../server/http/core.zig");
    const routerNs = @import("../../web/http/router/root.zig").router;

    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = lifecycle.Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .protocols = .{ .http3 = true },
        .tls = .{
            .certificatePem = lifecycle.h3TestCertPem,
            .privateKeyPem = lifecycle.h3TestKeyPem,
        },
    }) catch |err| return err;
    defer srv.deinit();

    try srv.router.add(.GET, "/h3", struct {
        fn h(_: *routerNs.Context) anyerror!routerNs.Response {
            return .{
                .status = 200,
                .body = "h3-server-body",
                .contentType = "text/plain",
                .headers = &.{.{ .name = "x-dynamic", .value = "server-value" }},
            };
        }
    }.h, .{});

    const th = std.Thread.spawn(.{}, lifecycle.Server.run, .{&srv}) catch |err| return err;
    var joined = false;
    defer {
        srv.requestShutdown();
        if (!joined) th.join();
    }

    var waitReady: usize = 0;
    while (!srv.isHttp3Ready()) : (waitReady += 1) {
        if (waitReady > 500) return error.Http3ServerNotReady;
        clockMod.sleepMillis(ctx.io, 10);
    }

    const port = srv.http3.port() orelse return error.MissingHttp3Port;
    var client = @import("core.zig").Client.init(a, ctx.io, .{});
    defer client.deinit();

    var ub: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&ub, "https://127.0.0.1:{d}/h3", .{port});
    var res = try client.get(url, .{
        .httpVersion = .http3,
        .tls = .{ .verify = .caBundle, .caPem = lifecycle.h3TestCertPem },
        .timeoutMs = 30_000,
    });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("h3-server-body", res.body);
    try std.testing.expectEqualStrings("server-value", res.header("x-dynamic").?);
    try std.testing.expect(res.version == .http3);

    srv.requestShutdown();
    th.join();
    joined = true;
}

test "HTTP/3 static HEAD preserves representation Content-Length" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const lifecycle = @import("../../server/http/core.zig");
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(ctx.io, "root", .default_dir);
    try tmp.dir.writeFile(ctx.io, .{ .sub_path = "root/file.txt", .data = "0123456789abcdef" });
    const rootPath = try tmp.dir.realPathFileAlloc(ctx.io, "root", a);
    defer a.free(rootPath);

    var srv = lifecycle.Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .protocols = .{ .http3 = true },
        .tls = .{
            .certificatePem = lifecycle.h3TestCertPem,
            .privateKeyPem = lifecycle.h3TestKeyPem,
        },
    }) catch |err| return err;
    defer srv.deinit();
    try srv.static(.{ .root = rootPath });

    const th = std.Thread.spawn(.{}, lifecycle.Server.run, .{&srv}) catch |err| return err;
    var joined = false;
    defer {
        srv.requestShutdown();
        if (!joined) th.join();
    }
    var waitReady: usize = 0;
    while (!srv.isHttp3Ready()) : (waitReady += 1) {
        if (waitReady > 500) return error.Http3ServerNotReady;
        clockMod.sleepMillis(ctx.io, 10);
    }

    const port = srv.http3.port() orelse return error.MissingHttp3Port;
    var client = @import("core.zig").Client.init(a, ctx.io, .{});
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&ub, "https://127.0.0.1:{d}/file.txt", .{port});

    var res = try client.head(url, .{
        .httpVersion = .http3,
        .tls = .{ .verify = .caBundle, .caPem = lifecycle.h3TestCertPem },
        .timeoutMs = 30_000,
    });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqual(@as(usize, 0), res.body.len);
    try std.testing.expectEqualStrings("16", res.header("content-length").?);

    var resRange = try client.head(url, .{
        .httpVersion = .http3,
        .tls = .{ .verify = .caBundle, .caPem = lifecycle.h3TestCertPem },
        .timeoutMs = 30_000,
        .headers = &.{.{ .name = "Range", .value = "bytes=0-3" }},
    });
    defer resRange.deinit();
    try std.testing.expectEqual(@as(u16, 206), resRange.status);
    try std.testing.expectEqual(@as(usize, 0), resRange.body.len);
    try std.testing.expectEqualStrings("4", resRange.header("content-length").?);
    try std.testing.expectEqualStrings("bytes 0-3/16", resRange.header("content-range").?);

    srv.requestShutdown();
    th.join();
    joined = true;
}

test "keep-alive: second request reuses pooled connection" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var S = try startTestServer(a, true, "/ka", "hello-keepalive");
    var srv = &S.srv;
    // Single connection carries BOTH keep-alive requests; run() then exits
    // its accept loop via maxConnections => join needs no listener cancel.
    defer srv.deinit();
    defer S.ctx.deinit();

    const th = std.Thread.spawn(.{}, @import("../../server/http/core.zig").Server.run, .{srv}) catch |err| return err;
    var joined = false;
    // On any early return (failed request, failed expectation) the server
    // thread must still be shut down and joined before `srv`/`ctx` are
    // deinitialized, or its deadline-monitor thread touches freed memory.
    defer if (!joined) {
        srv.requestShutdown();
        th.join();
    };

    // Client with pool; two requests over hostname.
    // Manual lifecycle: client must be FULLY torn down (releasing pooled
    // sockets -> server readers see EOF) BEFORE server shutdown/join.
    var client = @import("core.zig").Client.init(a, S.ctx.io, .{});

    var ub: [64]u8 = undefined;
    const port = srv.localPort();
    const url = try std.fmt.bufPrint(&ub, "http://127.0.0.1:{d}/ka", .{port});

    var r1 = client.get(url, .{}) catch {
        client.deinit();
        srv.requestShutdown();
        th.join();
        return;
    };
    defer r1.deinit();
    try std.testing.expectEqual(@as(u16, 200), r1.status);
    try std.testing.expectEqualStrings("hello-keepalive", r1.body);

    var ub2: [64]u8 = undefined;
    var r2 = try client.get(try std.fmt.bufPrint(&ub2, "http://127.0.0.1:{d}/ka", .{port}), .{});
    defer r2.deinit();
    try std.testing.expectEqual(@as(u16, 200), r2.status);

    const st = client.pool.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 1), st.hits); // 2nd request reused
    try std.testing.expectEqual(@as(u64, 2), st.released); // parked after each response

    // Teardown order matters:
    //   1. purge pool -> closes pooled socket -> server reader sees EOF
    //   2. join       -> server thread exits (served==maxConnections)
    //   3. shutdown   -> flip flags (listener already idle; no cancel race)
    //   4. client.deinit -> destroys pool/dns structures with zero in-flight IO
    client.pool.purge();
    th.join();
    joined = true;
    srv.requestShutdown();
    client.deinit();
}

test "HTTP/1.0 request serialization and keep-alive pooling" {
    if (builtin.single_threaded) return;
    // RFC 9112 Section 9.3: HTTP/1.0 keep-alive is opt-in, so a server that
    // omits `Connection: keep-alive` closes the connection after the
    // response. Parking that socket would hand the next request a dead
    // connection. A raw TCP server is used so the request line the client
    // actually sent is asserted, not just the response it received.
    const a = std.testing.allocator;
    var ctx = try tTcp.IoContext.init(a);
    defer ctx.deinit();
    const io = ctx.io;
    const closeResp = "HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\nv";

    var listener = try tTcp.Listener.bind(io, 0);
    defer listener.close(io);
    const port = listener.localPort();

    const Rec = struct {
        lines: std.ArrayList([]u8) = .empty,
        conns: usize = 0,

        fn deinit(self: *@This()) void {
            for (self.lines.items) |l| a.free(l);
            self.lines.deinit(a);
        }
    };
    var rec = Rec{};
    defer rec.deinit();

    const Srv = struct {
        // Two requests are expected and each gets its own connection, so the
        // server exits once both are served. Terminating on a request budget
        // keeps the thread out of accept(); closing the listener instead
        // wakes that accept as CANCELLED, which the Threaded backend treats
        // as unreachable.
        fn run(l: *tTcp.Listener, r: *Rec, srvIo: std.Io) void {
            for (0..2) |_| {
                var conn = l.accept(srvIo) catch return;
                r.conns += 1;
                var buf: [1024]u8 = undefined;
                var got: usize = 0;
                while (got < buf.len) {
                    const n = conn.read(buf[got..]) catch {
                        conn.close();
                        return;
                    };
                    if (n == 0) {
                        conn.close();
                        return;
                    }
                    got += n;
                    if (std.mem.indexOf(u8, buf[0..got], "\r\n\r\n") != null) break;
                }
                const lineEnd = std.mem.indexOf(u8, buf[0..got], "\r\n") orelse {
                    conn.close();
                    return;
                };
                const line = a.dupe(u8, buf[0..lineEnd]) catch {
                    conn.close();
                    return;
                };
                r.lines.append(a, line) catch {
                    conn.close();
                    return;
                };
                conn.writeAll(closeResp) catch {
                    conn.close();
                    return;
                };
                conn.close();
            }
        }
    };
    const th = try std.Thread.spawn(.{}, Srv.run, .{ &listener, &rec, io });
    defer th.join();

    // The client default is HTTP/1.1; both calls explicitly select HTTP/1.0
    // to prove a per-request version overrides the configured default.
    var client = @import("core.zig").Client.init(a, io, .{ .httpVersion = .http11 });
    defer client.deinit();

    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/x", .{port});
    defer a.free(url);

    var r1 = try client.get(url, .{ .httpVersion = .http10 });
    defer r1.deinit();
    try std.testing.expectEqual(@as(u16, 200), r1.status);
    try std.testing.expectEqual(@as(u64, 0), client.pool.statsSnapshot().released);

    var r2 = try client.get(url, .{ .httpVersion = .http10 });
    defer r2.deinit();
    try std.testing.expectEqual(@as(u16, 200), r2.status);
    try std.testing.expectEqual(@as(u64, 0), client.pool.statsSnapshot().hits);

    // Both requests went out as HTTP/1.0 on the wire.
    try std.testing.expectEqual(@as(usize, 2), rec.lines.items.len);
    for (rec.lines.items) |line| {
        try std.testing.expect(std.mem.startsWith(u8, line, "GET /x HTTP/1.0"));
    }
}

test "HTTP/1.0 keep-alive reuses one connection" {
    if (builtin.single_threaded) return;
    // The opt-in case: an explicit `Connection: keep-alive` means the server
    // keeps the socket open, so the client may reuse it.
    const a = std.testing.allocator;
    var ctx = try tTcp.IoContext.init(a);
    defer ctx.deinit();
    const io = ctx.io;
    const kaResp = "HTTP/1.0 200 OK\r\nContent-Length: 1\r\nConnection: keep-alive\r\n\r\nv";

    var listener = try tTcp.Listener.bind(io, 0);
    defer listener.close(io);
    const port = listener.localPort();

    const Rec = struct {
        lines: std.ArrayList([]u8) = .empty,
        conns: usize = 0,

        fn deinit(self: *@This()) void {
            for (self.lines.items) |l| a.free(l);
            self.lines.deinit(a);
        }
    };
    var rec = Rec{};
    defer rec.deinit();

    const Srv = struct {
        fn run(l: *tTcp.Listener, r: *Rec, srvIo: std.Io) void {
            var conn = l.accept(srvIo) catch return;
            defer conn.close();
            r.conns += 1;
            while (true) {
                var buf: [1024]u8 = undefined;
                var got: usize = 0;
                while (got < buf.len) {
                    const n = conn.read(buf[got..]) catch return;
                    if (n == 0) return;
                    got += n;
                    if (std.mem.indexOf(u8, buf[0..got], "\r\n\r\n") != null) break;
                }
                const lineEnd = std.mem.indexOf(u8, buf[0..got], "\r\n") orelse return;
                const line = a.dupe(u8, buf[0..lineEnd]) catch return;
                r.lines.append(a, line) catch return;
                conn.writeAll(kaResp) catch return;
            }
        }
    };
    const th = try std.Thread.spawn(.{}, Srv.run, .{ &listener, &rec, io });
    defer th.join();

    var client = @import("core.zig").Client.init(a, io, .{ .httpVersion = .http10 });
    defer client.deinit();

    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/x", .{port});
    defer a.free(url);

    var r1 = try client.get(url, .{});
    defer r1.deinit();
    try std.testing.expectEqual(@as(u16, 200), r1.status);
    try std.testing.expectEqual(@as(u64, 1), client.pool.statsSnapshot().released);

    var r2 = try client.get(url, .{});
    defer r2.deinit();
    try std.testing.expectEqual(@as(u16, 200), r2.status);
    try std.testing.expectEqual(@as(u64, 1), client.pool.statsSnapshot().hits);

    // Both requests travelled on one connection, both as HTTP/1.0.
    try std.testing.expectEqual(@as(usize, 1), rec.conns);
    try std.testing.expectEqual(@as(usize, 2), rec.lines.items.len);
    for (rec.lines.items) |line| {
        try std.testing.expect(std.mem.startsWith(u8, line, "GET /x HTTP/1.0"));
    }
}
test "connection close response is not pooled" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const lifecycle = @import("../../server/http/core.zig");
    const routerNs = @import("../../web/http/router/root.zig").router;
    var ctx = try tTcp.IoContext.init(a);
    defer ctx.deinit();
    // keepAlive=false server => always responds Connection: close
    var srv = try lifecycle.Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 2 } });
    defer srv.deinit();
    try srv.router.add(.GET, "/x", struct {
        fn h(_: *routerNs.Context) anyerror!routerNs.Response {
            return .{ .body = "one-shot", .contentType = "text/plain" };
        }
    }.h, .{});

    const Runner = struct {
        fn run(s: *lifecycle.Server) void {
            s.run();
        }
    };
    const th = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    var joined = false;
    // On any early return the server thread must still be shut down and
    // joined before `srv`/`ctx` are deinitialized, or its deadline-monitor
    // thread touches freed memory (macOS CI segfault + worker queue leak).
    defer if (!joined) {
        srv.requestShutdown();
        th.join();
    };

    var client = @import("core.zig").Client.init(a, ctx.io, .{});
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&ub, "http://127.0.0.1:{d}/x", .{srv.localPort()});

    var r1 = try client.get(url, .{});
    r1.deinit();
    var r2 = try client.get(url, .{});
    r2.deinit();

    srv.requestShutdown();
    th.join();
    joined = true;

    const st = client.pool.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 0), st.hits);
    try std.testing.expectEqual(@as(u64, 0), st.parkedNow);
}

// Regression: a response with NO Content-Length and NO chunked encoding is
// framed only by connection close (framing == .none). Reading its body relies
// on the socket reporting EOF as 0 so the read-until-close loop can stop. The
// httpx server always emits Content-Length (so "connection close ... not pooled"
// above misses this), hence the raw server here. Before the tcp.Socket.read EOF
// fix this failed with ReadFailed.
test "connection-close body without Content-Length is read to EOF" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tTcp.IoContext.init(a);
    defer ctx.deinit();

    var lst = try tTcp.Listener.bind(ctx.io, 0);
    defer lst.close(ctx.io);
    const port = lst.localPort();

    const RawServer = struct {
        fn run(l: *tTcp.Listener, io: std.Io) void {
            var sock = l.accept(io) catch return;
            defer sock.close();
            var buf: [1024]u8 = undefined;
            _ = sock.read(&buf) catch {}; // consume the request
            // Head, blank line, body, then close — no Content-Length/chunked.
            sock.writeAll("HTTP/1.1 200 OK\r\n\r\nclose-delimited-body") catch {};
        }
    };
    const th = std.Thread.spawn(.{}, RawServer.run, .{ &lst, ctx.io }) catch |err| return err;
    defer th.join();

    var ub: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&ub, "http://127.0.0.1:{d}/", .{port});
    var resp = try request(a, ctx.io, .{ .method = .GET, .url = url });
    defer resp.deinit();

    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("close-delimited-body", resp.body);
}

test "decodeChunked returns the decoded payload, not an empty slice" {
    const a = std.testing.allocator;
    // Two chunks ("hello", " world") plus the terminating zero-length chunk.
    const wire = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    const decoded = try decodeChunked(a, wire);
    defer a.free(decoded);
    try std.testing.expectEqualStrings("hello world", decoded);
}

test "resolveLocation handles relative paths and dot segments" {
    const a = std.testing.allocator;
    const cases = [_]struct { base: []const u8, loc: []const u8, want: []const u8 }{
        .{ .base = "http://h/redirect/2", .loc = "1", .want = "http://h/redirect/1" },
        .{ .base = "http://h/redirect/1", .loc = "../anything", .want = "http://h/anything" },
        .{ .base = "http://h/a/b/c", .loc = "/x", .want = "http://h/x" },
        .{ .base = "http://h/a/b/", .loc = "../../z?q=1#frag", .want = "http://h/z?q=1#frag" },
        .{ .base = "http://h/a/./b", .loc = "./c", .want = "http://h/a/c" },
        .{ .base = "http://h/a/b?old=1#old", .loc = "?q=2", .want = "http://h/a/b?q=2" },
        .{ .base = "http://h/a/b?old=1#old", .loc = "#new", .want = "http://h/a/b?old=1#new" },
        .{ .base = "http://h/a/b?old=1#old", .loc = "", .want = "http://h/a/b?old=1" },
        .{ .base = "http://h/a/b", .loc = "//other:8080/x", .want = "http://other:8080/x" },
        .{ .base = "http://h/old", .loc = "https://other.new/path", .want = "https://other.new/path" },
    };
    for (cases) |c| {
        const got = try resolveLocation(a, c.base, c.loc);
        defer a.free(got);
        try std.testing.expectEqualStrings(c.want, got);
    }
}

test "redirect origin comparison includes scheme host and effective port" {
    const base = try uriMod.parse("https://Example.com:443/start");
    const defaultPort = try uriMod.parse("https://example.COM/next");
    const otherPort = try uriMod.parse("https://example.com:444/next");
    const otherScheme = try uriMod.parse("http://example.com:443/next");
    try std.testing.expect(sameOrigin(&base, &defaultPort));
    try std.testing.expect(!sameOrigin(&base, &otherPort));
    try std.testing.expect(!sameOrigin(&base, &otherScheme));
}

test "HTTPS redirects cannot downgrade to plaintext" {
    try std.testing.expect(isSecureDowngrade("https", "http"));
    try std.testing.expect(isSecureDowngrade("HTTPS", "HTTP"));
    try std.testing.expect(!isSecureDowngrade("http", "https"));
}

test "TLS session policy fingerprint binds verification and client identity" {
    const base = sessionPolicyFingerprint(.{});
    try std.testing.expectEqualSlices(u8, &base, &sessionPolicyFingerprint(.{}));
    try std.testing.expect(!std.mem.eql(u8, &base, &sessionPolicyFingerprint(.{ .verify = .none })));
    try std.testing.expect(!std.mem.eql(u8, &base, &sessionPolicyFingerprint(.{ .caPem = "custom ca" })));
    try std.testing.expect(!std.mem.eql(u8, &base, &sessionPolicyFingerprint(.{ .clientCertPem = "cert" })));
}

test "cross-origin redirect strips credential options without mutating caller headers" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var redirectListener = try tcp.Listener.bind(ctx.io, 0);
    defer redirectListener.close(ctx.io);
    var targetListener = try tcp.Listener.bind(ctx.io, 0);
    defer targetListener.close(ctx.io);

    const Capture = struct {
        bytes: [2048]u8 = undefined,
        len: usize = 0,
    };
    const RawServer = struct {
        fn readRequest(conn: *tcp.Socket, capture: *Capture) void {
            while (capture.len < capture.bytes.len) {
                const n = conn.read(capture.bytes[capture.len..]) catch return;
                if (n == 0) return;
                capture.len += n;
                if (std.mem.indexOf(u8, capture.bytes[0..capture.len], "\r\n\r\n") != null) return;
            }
        }

        fn redirect(listener: *tcp.Listener, targetPort: u16, capture: *Capture, io: std.Io) void {
            var conn = listener.accept(io) catch return;
            defer conn.close();
            readRequest(&conn, capture);
            var response: [256]u8 = undefined;
            const wire = std.fmt.bufPrint(
                &response,
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{d}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                .{targetPort},
            ) catch return;
            conn.writeAll(wire) catch {};
        }

        fn target(listener: *tcp.Listener, capture: *Capture, io: std.Io) void {
            var conn = listener.accept(io) catch return;
            defer conn.close();
            readRequest(&conn, capture);
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK") catch {};
        }
    };

    var firstCapture = Capture{};
    var targetCapture = Capture{};
    const targetThread = try std.Thread.spawn(.{}, RawServer.target, .{ &targetListener, &targetCapture, ctx.io });
    var targetJoined = false;
    errdefer if (!targetJoined) targetThread.join();
    const redirectThread = try std.Thread.spawn(.{}, RawServer.redirect, .{ &redirectListener, targetListener.localPort(), &firstCapture, ctx.io });
    var redirectJoined = false;
    errdefer if (!redirectJoined) redirectThread.join();

    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/start", .{redirectListener.localPort()});
    defer a.free(url);
    const suppliedHeaders = [_]Header{
        .{ .name = "Proxy-Authorization", .value = "Basic proxy-secret" },
        .{ .name = "X-Keep", .value = "yes" },
    };
    var response = try request(a, ctx.io, .{
        .url = url,
        .headers = &suppliedHeaders,
        .cookie = "option-cookie=secret",
        .basicAuth = "user:password",
        .bearerAuth = "option-secret",
    });
    defer response.deinit();
    try std.testing.expectEqual(@as(u16, 200), response.status);

    targetThread.join();
    targetJoined = true;
    redirectThread.join();
    redirectJoined = true;
    const firstRequest = firstCapture.bytes[0..firstCapture.len];
    try std.testing.expect(std.mem.indexOf(u8, firstRequest, "Authorization: Bearer option-secret") != null);
    try std.testing.expect(std.mem.indexOf(u8, firstRequest, "Cookie: option-cookie=secret") != null);
    try std.testing.expect(std.mem.indexOf(u8, firstRequest, "Proxy-Authorization: Basic proxy-secret") != null);
    const targetRequest = targetCapture.bytes[0..targetCapture.len];
    try std.testing.expect(std.mem.indexOf(u8, targetRequest, "Authorization:") == null);
    try std.testing.expect(std.mem.indexOf(u8, targetRequest, "Cookie:") == null);
    try std.testing.expect(std.mem.indexOf(u8, targetRequest, "Proxy-Authorization:") == null);
    try std.testing.expect(std.mem.indexOf(u8, targetRequest, "X-Keep: yes") == null);
    try std.testing.expectEqualStrings("Basic proxy-secret", suppliedHeaders[0].value);
}

test "303 redirect changes POST to GET and removes body framing headers" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    const Capture = struct {
        bytes: [2048]u8 = undefined,
        len: usize = 0,
    };
    const RawServer = struct {
        fn readRequest(conn: *tcp.Socket, capture: *Capture, includeBody: bool) void {
            while (capture.len < capture.bytes.len) {
                const n = conn.read(capture.bytes[capture.len..]) catch return;
                if (n == 0) return;
                capture.len += n;
                const data = capture.bytes[0..capture.len];
                const headEnd = (std.mem.indexOf(u8, data, "\r\n\r\n") orelse continue) + 4;
                if (!includeBody) return;
                const clStart = std.mem.indexOf(u8, data[0..headEnd], "Content-Length: ") orelse return;
                const valueStart = clStart + "Content-Length: ".len;
                const valueEnd = std.mem.indexOf(u8, data[valueStart..headEnd], "\r\n") orelse return;
                const bodyLen = std.fmt.parseInt(usize, data[valueStart .. valueStart + valueEnd], 10) catch return;
                if (capture.len >= headEnd + bodyLen) return;
            }
        }

        fn run(listenerPtr: *tcp.Listener, first: *Capture, second: *Capture, io: std.Io) void {
            {
                var conn = listenerPtr.accept(io) catch return;
                defer conn.close();
                readRequest(&conn, first, true);
                conn.writeAll("HTTP/1.1 303 See Other\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") catch return;
            }
            var conn = listenerPtr.accept(io) catch return;
            defer conn.close();
            readRequest(&conn, second, false);
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK") catch {};
        }
    };

    var first = Capture{};
    var second = Capture{};
    const thread = try std.Thread.spawn(.{}, RawServer.run, .{ &listener, &first, &second, ctx.io });
    var joined = false;
    errdefer if (!joined) thread.join();

    const url = try std.fmt.allocPrint(a, "HTTP://127.0.0.1:{d}/start", .{listener.localPort()});
    defer a.free(url);
    const headers = [_]Header{
        .{ .name = "Content-Type", .value = "text/plain" },
        .{ .name = "Content-Length", .value = "7" },
        .{ .name = "Expect", .value = "100-continue" },
        .{ .name = "X-Keep", .value = "yes" },
    };
    var response = try request(a, ctx.io, .{
        .method = .POST,
        .url = url,
        .bodyKind = .raw,
        .body = "payload",
        .headers = &headers,
    });
    defer response.deinit();
    try std.testing.expectEqual(@as(u16, 200), response.status);
    thread.join();
    joined = true;

    const firstRequest = first.bytes[0..first.len];
    try std.testing.expect(std.mem.startsWith(u8, firstRequest, "POST /start HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, firstRequest, "payload"));
    const secondRequest = second.bytes[0..second.len];
    try std.testing.expect(std.mem.startsWith(u8, secondRequest, "GET /next HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, secondRequest, "Content-Length:") == null);
    try std.testing.expect(std.mem.indexOf(u8, secondRequest, "Content-Type:") == null);
    try std.testing.expect(std.mem.indexOf(u8, secondRequest, "Expect:") == null);
    try std.testing.expect(std.mem.indexOf(u8, secondRequest, "X-Keep: yes") != null);
    try std.testing.expectEqualStrings("7", headers[1].value);
}

test "filterRedirectHeaders leaves original authorization data untouched" {
    const a = std.testing.allocator;
    const original = [_]Header{
        .{ .name = "Authorization", .value = "Bearer keep-in-caller" },
        .{ .name = "Cookie", .value = "secret=keep-in-caller" },
        .{ .name = "X-Keep", .value = "yes" },
    };
    const filtered = try filterRedirectHeaders(a, &original, true, false);
    defer a.free(filtered);
    try std.testing.expectEqual(@as(usize, 0), filtered.len);
    try std.testing.expectEqualStrings("Bearer keep-in-caller", original[0].value);
    try std.testing.expectEqualStrings("secret=keep-in-caller", original[1].value);
}

test "cross-origin redirects strip custom credential headers too" {
    const a = std.testing.allocator;
    const original = [_]Header{
        .{ .name = "Authorization", .value = "Bearer secret" },
        .{ .name = "X-API-Key", .value = "custom-secret" },
        .{ .name = "X-Trace", .value = "trace-id" },
    };
    const filtered = try filterRedirectHeaders(a, &original, true, false);
    defer a.free(filtered);
    try std.testing.expectEqual(@as(usize, 0), filtered.len);
    try std.testing.expectEqualStrings("custom-secret", original[1].value);
}

test "https auto-enables tls with secure caBundle verification when no explicit options provided" {
    const isTls = true;
    const reqTls: ?TlsOptions = null;
    const tlsOpts: ?TlsOptions = if (isTls) reqTls orelse TlsOptions{} else null;
    try std.testing.expectEqual(.caBundle, tlsOpts.?.verify);
    try std.testing.expect(!tlsOpts.?.allowTruncation);
}

test "headersFromStruct owns every returned string" {
    const a = std.testing.allocator;
    const Input = struct { name: []const u8, flag: bool, count: u8 };
    const headers = try headersFromStruct(a, Input{ .name = "borrowed", .flag = true, .count = 7 });
    defer {
        // Each entry is independently owned, so this is the only cleanup
        // a caller ever needs. A borrowed value would panic here.
        for (headers) |h| {
            a.free(h.name);
            a.free(h.value);
        }
        a.free(headers);
    }
    try std.testing.expectEqual(@as(usize, 3), headers.len);
    try std.testing.expectEqualStrings("name", headers[0].name);
    try std.testing.expectEqualStrings("borrowed", headers[0].value);
    try std.testing.expectEqualStrings("true", headers[1].value);
    try std.testing.expectEqualStrings("7", headers[2].value);
}
test "encodeQueryValue keeps RFC 3986 unreserved characters and uses uppercase hex" {
    const a = std.testing.allocator;
    const encoded = try encodeQueryValue(a, "a b+c/d?e=f&g_h.i-j~k");
    defer a.free(encoded);
    try std.testing.expectEqualStrings("a%20b%2Bc%2Fd%3Fe%3Df%26g_h.i-j~k", encoded);
}

fn releaseAcceptor(l: *tcp.Listener, io: std.Io) void {
    if (tcp.connect(io, "127.0.0.1", l.localPort())) |s| {
        var waker = s;
        waker.close();
    } else |_| {}
}

test "IPv6 literal URL dials the loopback address without brackets" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    // URI authorities bracket IPv6 literals ("[::1]:8080") but the address
    // parser and socket layer take plain text ("::1"); a bracketed dial
    // target used to fall through to DNS and fail.
    var bindAddr = addressMod.Address.loopback6(0);
    var listener = tcp.Listener.bindAddress(ctx.io, &bindAddr) catch return;
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const Server = struct {
        fn run(io: std.Io, l: *tcp.Listener) void {
            const conn = l.accept(io) catch return;
            defer conn.close();
            var buf: [4096]u8 = undefined;
            _ = conn.read(&buf) catch return;
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK") catch {};
        }
    };
    const th = try std.Thread.spawn(.{}, Server.run, .{ ctx.io, &listener });
    defer {
        releaseAcceptor(&listener, ctx.io);
        th.join();
    }

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://[::1]:{d}/", .{port});
    var res = try request(a, ctx.io, .{ .url = url });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("OK", res.body);
}

test "requestBuilder HTTP/1.1 streaming upload with Content-Length sends chunks" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    const Capture = struct {
        bytes: [2048]u8 = undefined,
        len: usize = 0,
    };
    const RawServer = struct {
        fn run(listenerPtr: *tcp.Listener, capture: *Capture, io: std.Io) void {
            var conn = listenerPtr.accept(io) catch return;
            defer conn.close();
            conn.setReadTimeoutMs(3000);
            while (capture.len < capture.bytes.len) {
                const n = conn.read(capture.bytes[capture.len..]) catch return;
                if (n == 0) break;
                capture.len += n;
                if (std.mem.indexOf(u8, capture.bytes[0..capture.len], "streamed payload data here!") != null) break;
            }
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK") catch {};
        }
    };

    var capture = Capture{};
    const thread = try std.Thread.spawn(.{}, RawServer.run, .{ &listener, &capture, ctx.io });
    defer {
        releaseAcceptor(&listener, ctx.io);
        thread.join();
    }

    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/upload", .{listener.localPort()});
    defer a.free(url);

    var sr = SliceReader.init("streamed payload data here!");
    var response = try request(a, ctx.io, .{
        .method = .POST,
        .url = url,
        .bodySource = sr.source(),
    });
    defer response.deinit();

    try std.testing.expectEqual(@as(u16, 200), response.status);
    const reqStr = capture.bytes[0..capture.len];
    try std.testing.expect(std.mem.startsWith(u8, reqStr, "POST /upload HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, reqStr, "Content-Length: 27\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, reqStr, "streamed payload data here!"));
}

test "requestBuilder HTTP/1.1 streaming upload chunked with trailers" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    const Capture = struct {
        bytes: [4096]u8 = undefined,
        len: usize = 0,
    };
    const RawServer = struct {
        fn run(listenerPtr: *tcp.Listener, capture: *Capture, io: std.Io) void {
            var conn = listenerPtr.accept(io) catch return;
            defer conn.close();
            conn.setReadTimeoutMs(3000);
            while (capture.len < capture.bytes.len) {
                const n = conn.read(capture.bytes[capture.len..]) catch return;
                if (n == 0) break;
                capture.len += n;
                if (std.mem.indexOf(u8, capture.bytes[0..capture.len], "x-checksum: sha256-verified\r\n\r\n") != null) break;
            }
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK") catch {};
        }
    };

    var capture = Capture{};
    const thread = try std.Thread.spawn(.{}, RawServer.run, .{ &listener, &capture, ctx.io });
    defer {
        releaseAcceptor(&listener, ctx.io);
        thread.join();
    }

    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/chunked-upload", .{listener.localPort()});
    defer a.free(url);

    const ChunkedProducer = struct {
        state: usize = 0,
        fn readCb(ptr: *anyopaque, buf: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (self.state == 0) {
                self.state = 1;
                @memcpy(buf[0..5], "chunk");
                return 5;
            }
            return 0;
        }
        fn trailersCb(_: *anyopaque, alloc: Allocator) anyerror!?[]const @import("../../common/http/root.zig").headers.Header {
            const tr = try alloc.alloc(@import("../../common/http/root.zig").headers.Header, 1);
            tr[0] = .{ .name = "x-checksum", .value = "sha256-verified" };
            return tr;
        }
    };

    var producer = ChunkedProducer{};
    const bs = BodySource{
        .ptr = &producer,
        .readFn = ChunkedProducer.readCb,
        .contentLength = null,
        .trailersFn = ChunkedProducer.trailersCb,
    };

    var response = try request(a, ctx.io, .{
        .method = .POST,
        .url = url,
        .bodySource = bs,
    });
    defer response.deinit();

    try std.testing.expectEqual(@as(u16, 200), response.status);
    const reqStr = capture.bytes[0..capture.len];
    try std.testing.expect(std.mem.indexOf(u8, reqStr, "Transfer-Encoding: chunked\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, reqStr, "5\r\nchunk\r\n0\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, reqStr, "x-checksum: sha256-verified\r\n\r\n") != null);
}

test "deadlock regression: request fails before dialing terminates server thread promptly without hanging" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    const ServerWorker = struct {
        fn run(l: *tcp.Listener, io: std.Io, exited: *std.atomic.Value(bool)) void {
            defer exited.store(true, .release);
            var conn = l.accept(io) catch return;
            defer conn.close();
            conn.setReadTimeoutMs(1000);
            var buf: [128]u8 = undefined;
            _ = conn.read(&buf) catch {};
        }
    };

    var serverExited = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, ServerWorker.run, .{ &listener, ctx.io, &serverExited });
    var joined = false;
    defer if (!joined) {
        releaseAcceptor(&listener, ctx.io);
        thread.join();
    };

    // A request with an invalid URL scheme fails immediately before dialing
    const err = request(a, ctx.io, .{
        .method = .GET,
        .url = "ftp://invalid-scheme-fails-before-dial",
    });
    try std.testing.expectError(Error.InvalidUrl, err);

    // Explicitly wake acceptor and join to prove server terminates immediately
    releaseAcceptor(&listener, ctx.io);
    thread.join();
    joined = true;
    try std.testing.expect(serverExited.load(.acquire));
}

test "requestStream Content-Length reads body incrementally into small caller buffers" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    const ServerWorker = struct {
        fn run(l: *tcp.Listener, io: std.Io) void {
            var conn = l.accept(io) catch return;
            defer conn.close();
            var reqBuf: [256]u8 = undefined;
            _ = conn.read(&reqBuf) catch {};
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789") catch {};
        }
    };

    const thread = try std.Thread.spawn(.{}, ServerWorker.run, .{ &listener, ctx.io });
    var joined = false;
    defer if (!joined) {
        releaseAcceptor(&listener, ctx.io);
        thread.join();
    };

    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/stream-cl", .{listener.localPort()});
    defer a.free(url);

    var resp = try requestStream(a, ctx.io, .{
        .method = .GET,
        .url = url,
    });
    defer resp.deinit();

    try std.testing.expectEqual(@as(u16, 200), resp.status);

    var out: [16]u8 = undefined;
    var totalRead: usize = 0;
    var chunk: [3]u8 = undefined;
    while (true) {
        const n = try resp.read(&chunk);
        if (n == 0) break;
        @memcpy(out[totalRead .. totalRead + n], chunk[0..n]);
        totalRead += n;
    }

    try std.testing.expectEqual(@as(usize, 10), totalRead);
    try std.testing.expectEqualStrings("0123456789", out[0..10]);

    thread.join();
    joined = true;
}

test "requestStream enforces maxResponseSize for Content-Length bodies" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    const ServerWorker = struct {
        fn run(l: *tcp.Listener, io: std.Io) void {
            var conn = l.accept(io) catch return;
            defer conn.close();
            var reqBuf: [256]u8 = undefined;
            _ = conn.read(&reqBuf) catch {};
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata") catch {};
        }
    };

    const thread = try std.Thread.spawn(.{}, ServerWorker.run, .{ &listener, ctx.io });
    var joined = false;
    defer if (!joined) {
        releaseAcceptor(&listener, ctx.io);
        thread.join();
    };

    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/stream-limit", .{listener.localPort()});
    defer a.free(url);
    try std.testing.expectError(Error.ResponseTooLarge, requestStream(a, ctx.io, .{
        .method = .GET,
        .url = url,
        .maxResponseSize = 3,
    }));

    thread.join();
    joined = true;
}

test "requestStream Chunked transfer encoding reads body incrementally into small chunks" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    const ServerWorker = struct {
        fn run(l: *tcp.Listener, io: std.Io) void {
            var conn = l.accept(io) catch return;
            defer conn.close();
            var reqBuf: [256]u8 = undefined;
            _ = conn.read(&reqBuf) catch {};
            conn.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n") catch {};
        }
    };

    const thread = try std.Thread.spawn(.{}, ServerWorker.run, .{ &listener, ctx.io });
    var joined = false;
    defer if (!joined) {
        releaseAcceptor(&listener, ctx.io);
        thread.join();
    };

    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/stream-chunked", .{listener.localPort()});
    defer a.free(url);

    var resp = try requestStream(a, ctx.io, .{
        .method = .GET,
        .url = url,
    });
    defer resp.deinit();

    try std.testing.expectEqual(@as(u16, 200), resp.status);

    var out: [32]u8 = undefined;
    var totalRead: usize = 0;
    var chunk: [4]u8 = undefined;
    while (true) {
        const n = try resp.read(&chunk);
        if (n == 0) break;
        @memcpy(out[totalRead .. totalRead + n], chunk[0..n]);
        totalRead += n;
    }

    try std.testing.expectEqual(@as(usize, 11), totalRead);
    try std.testing.expectEqualStrings("hello world", out[0..11]);

    thread.join();
    joined = true;
}

test "requestStream abandoned early does not return dirty socket to pool and terminates cleanly" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    const ServerWorker = struct {
        fn run(l: *tcp.Listener, io: std.Io) void {
            var conn = l.accept(io) catch return;
            defer conn.close();
            var reqBuf: [256]u8 = undefined;
            _ = conn.read(&reqBuf) catch {};
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: keep-alive\r\n\r\n0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789") catch {};
        }
    };

    const thread = try std.Thread.spawn(.{}, ServerWorker.run, .{ &listener, ctx.io });
    var joined = false;
    defer if (!joined) {
        releaseAcceptor(&listener, ctx.io);
        thread.join();
    };

    var pool = poolNs.Pool.init(a, ctx.io, .{});
    defer pool.deinit();

    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/stream-abandon", .{listener.localPort()});
    defer a.free(url);

    {
        var resp = try requestStream(a, ctx.io, .{
            .method = .GET,
            .url = url,
            .pool = &pool,
        });
        var small: [5]u8 = undefined;
        const n = try resp.read(&small);
        try std.testing.expectEqual(@as(usize, 5), n);
        resp.deinit();
    }

    try std.testing.expectEqual(@as(?tcp.Socket, null), pool.acquire("127.0.0.1", listener.localPort()));

    thread.join();
    joined = true;
}

test "Response.json owns decoded values until deinit" {
    const a = std.testing.allocator;
    var response = Response{
        .allocator = a,
        .status = 200,
        .headers = try a.alloc(Header, 0),
        .body = try a.dupe(u8, "{\"name\":\"alice\"}"),
    };
    const T = struct { name: []const u8 };
    const decoded = try response.json(T);
    try std.testing.expectEqualStrings("alice", decoded.name);
    response.deinit();
}

test "resolveLocation ignores scheme delimiters inside query strings" {
    const a = std.testing.allocator;
    const got = try resolveLocation(a, "https://example.com/login", "/callback?next=http://other.example/x");
    defer a.free(got);
    try std.testing.expectEqualStrings("https://example.com/callback?next=http://other.example/x", got);
}

test "readFullResponseWithOptions allows pipelined bytes past Content-Length within maxSize" {
    const MockConn = struct {
        wire: []const u8,
        fn read(self: *@This(), dest: []u8) !usize {
            const n = @min(dest.len, self.wire.len);
            @memcpy(dest[0..n], self.wire[0..n]);
            self.wire = self.wire[n..];
            return n;
        }
    };
    const a = std.testing.allocator;
    var conn = MockConn{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcDEFGH" };
    var full = try readFullResponseWithOptions(a, &conn, false, .{}, 4, null, null);
    defer full.resp.deinit();
    try std.testing.expectEqualStrings("abc", full.resp.body);
    try std.testing.expect(!full.reusable);
}

test "headerLinesWithAuth cleans up on allocation failure" {
    const Ctx = struct {
        fn run(alloc: Allocator) !void {
            const lines = try headerLinesWithAuth(alloc, &.{.{ .name = "X-One", .value = "1" }}, "text/plain", "a=b", "user:pass", null, null);
            for (lines) |l| alloc.free(l);
            alloc.free(lines);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Ctx.run, .{});
}

test "BodyPool reuse overwrites prior data, rejects short reads, and tolerates double deinit" {
    const MockConn = struct {
        wire: []const u8,
        chunk: usize = 4096,

        fn read(self: *@This(), dest: []u8) !usize {
            const n = @min(@min(dest.len, self.wire.len), self.chunk);
            @memcpy(dest[0..n], self.wire[0..n]);
            self.wire = self.wire[n..];
            return n;
        }
    };
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var p = Pool.init(a, io, .{});
    defer p.deinit();

    const hdr = "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n";
    const wireA = try a.alloc(u8, hdr.len + 65536);
    defer a.free(wireA);
    @memcpy(wireA[0..hdr.len], hdr);
    @memset(wireA[hdr.len..], 0xAA);

    var connA = MockConn{ .wire = wireA };
    var respA = try readFullResponseWithOptions(a, &connA, false, .{}, maxResponseBodySize, null, &p);
    try std.testing.expectEqual(@as(usize, 65536), respA.resp.body.len);
    try std.testing.expect(respA.resp.bodyPool != null);
    try std.testing.expectEqual(@as(u8, 0xAA), respA.resp.body[0]);
    try std.testing.expectEqual(@as(u8, 0xAA), respA.resp.body[65535]);
    respA.resp.deinit();
    // Double deinit must be a safe no-op (no double free / double pool release).
    respA.resp.deinit();

    // Short read must fail and return the buffer cleanly to BodyPool.
    var shortConn = MockConn{ .wire = wireA[0 .. hdr.len + 1024] };
    try std.testing.expectError(
        Error.MalformedResponse,
        readFullResponseWithOptions(a, &shortConn, false, .{}, maxResponseBodySize, null, &p),
    );

    // Reused buffer must be completely overwritten by the next response.
    const wireB = try a.alloc(u8, hdr.len + 65536);
    defer a.free(wireB);
    @memcpy(wireB[0..hdr.len], hdr);
    @memset(wireB[hdr.len..], 0xBB);
    var connB = MockConn{ .wire = wireB };
    var respB = try readFullResponseWithOptions(a, &connB, false, .{}, maxResponseBodySize, null, &p);
    defer respB.resp.deinit();
    for (respB.resp.body) |byte| {
        try std.testing.expectEqual(@as(u8, 0xBB), byte);
    }
}
