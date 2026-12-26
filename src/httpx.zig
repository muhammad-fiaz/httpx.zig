//! Public facade for the httpx.zig networking library.
//!
//! Re-exports HTTP primitives, sockets, networking services, protocols,
//! compression, observability, parsing, the web framework, servers, and
//! pooled HTTP/FTP clients. Protocol modules are also reachable through
//! `http1`, `http2`, `http3`, `quic`, and `tls`.
//!
//! Owners such as `Client`, `Server`, sockets, pools, watchers, and caches
//! require explicit `init`/`deinit` lifecycle management.

const std = @import("std");
const builtin = @import("builtin");

// Common primitives
/// Library identity metadata (title, version, and description).
pub const versionInfo = @import("common/root.zig").version;
/// Default version string from `versionInfo`.
pub const version = versionInfo.defaultInfo.version;
/// Shared library error taxonomy and `Error` set.
pub const errors = @import("common/root.zig").errors;
/// HTTP status codes and their classification helpers.
pub const status = @import("common/http/root.zig").status;
/// HTTP header names, values, and collection utilities.
pub const headers = @import("common/http/root.zig").headers;
/// URI parsing, normalization, and formatting helpers.
pub const uri = @import("common/http/root.zig").uri;
/// HTTP method definitions and parsing.
pub const method = @import("common/http/root.zig").method;
/// Primitive token, number, date, and address parsers.
pub const parse = @import("common/root.zig").parse;
/// HTTP protocol version representation and wire parsing.
pub const httpVersion = @import("common/http/root.zig").version;
/// HTTP protocol version (`HTTP/1.0`, `HTTP/1.1`, `HTTP/2`, or `HTTP/3`).
pub const HttpVersion = httpVersion.HttpVersion;
/// Optional utilities: environment access, JSON, MIME, and regex.
pub const utils = @import("utils/root.zig");

/// Foundational primitives shared by higher layers.
pub const common = @import("common/root.zig");

/// Environment and `.env` helpers.
pub const env = @import("utils/root.zig").env;

/// Media type (MIME) registry and helpers.
pub const mediaType = @import("utils/root.zig").mime;
/// Type-erased body source used for streaming request payloads.
pub const BodySource = common.http.bodySource.BodySource;
/// Body source backed by a contiguous byte slice.
pub const SliceReader = common.http.bodySource.SliceReader;
/// Body source backed by a callback that produces chunks on demand.
pub const CallbackReader = common.http.bodySource.CallbackReader;
/// Monotonic and wall-clock time helpers.
pub const clock = common.clock;
/// Synchronization primitives shared across subsystems.
pub const sync = common.sync;
/// Concurrency primitives exposed under the `httpx.concurrency` namespace.
pub const concurrency = struct {
    /// Bounded MPMC queue module and generic factory.
    pub const queue = @import("concurrency/root.zig").queue;
    /// Bounded FIFO queue type.
    pub const Queue = @import("concurrency/root.zig").queue.BoundedQueue;
    /// Fixed-thread worker pool with bounded task queue and graceful drain.
    pub const workerPool = @import("concurrency/root.zig").workerPool;
    /// Fixed-thread worker pool with lifecycle control and cancellation.
    pub const Pool = @import("concurrency/root.zig").workerPool.Pool;
    /// Spawns a structured async task returning a `std.Io.Future`.
    pub const spawnFuture = @import("concurrency/root.zig").workerPool.spawnFuture;
};
/// Structured logging types, sinks, and event records.
pub const logging = @import("observability/root.zig").logging;

// Sockets: flat `httpx.tcp` / `httpx.udp` namespaces over one shared
// implementation. `tcp.Connection` and `tcp.Listener` are the explicit types;
// `tcp.connect` and `tcp.listen` are the entry points.
/// TCP socket API exposed as `httpx.tcp`.
pub const tcp = struct {
    const inner = @import("sockets/root.zig").tcp;
    /// Connected TCP socket handle.
    pub const Connection = inner.Socket;
    /// TCP listening socket.
    pub const Listener = inner.Listener;
    /// Opens a TCP connection to host and port.
    pub const connect = inner.connect;
    /// Opens a TCP connection to a pre-parsed address.
    pub const connectAddress = inner.connectAddress;
    /// Opens a TCP connection using an existing stream context.
    pub const connectAddressStream = inner.connectAddressStream;
    /// Creates a TCP listener on the requested address and port.
    pub const listen = inner.listen;
    /// Enables or disables Nagle's algorithm on a TCP connection.
    pub const setNoDelay = inner.setNoDelay;
    /// Enables or disables TCP keepalive probes.
    pub const setKeepAlive = inner.setKeepAlive;
    /// Wakes a listener blocked in accept by connecting to it internally.
    pub const wakeListenerPort = inner.wakeListenerPort;
};
/// UDP socket API exposed as `httpx.udp`.
pub const udp = struct {
    const inner = @import("sockets/root.zig").udp;
    /// UDP socket handle.
    pub const Socket = inner.Socket;
    /// Initializes a UDP socket.
    pub const init = inner.Socket.init;
};
/// Unix domain socket (AF_UNIX) client and listener.
pub const uds = @import("sockets/root.zig").uds;
/// Type-erased stream transport used by connection-takeover handlers.
pub const Stream = @import("common/root.zig").stream.Stream;
/// Raw socket syscall and error-mapping layer.
pub const sys = @import("sockets/root.zig").sys;

// Network layer
/// Networking services exposed under the `httpx.net` namespace.
pub const net = struct {
    /// IP address parsing and representation.
    pub const address = @import("net/address.zig");
    /// DNS resolver.
    pub const dns = @import("net/dns/root.zig").resolver;
    /// TTL-aware DNS response cache.
    pub const dnsCache = @import("net/dns/root.zig").cache;
    /// System name resolver with IPv4/IPv6 preference handling.
    pub const resolve = @import("net/root.zig").resolve;
    /// Network connectivity probes.
    pub const connectivity = @import("net/root.zig").connectivity;
    /// SOCKS5 proxy client and handshake.
    pub const socks5 = @import("net/socks/root.zig").socks5;
    /// SOCKS4/4a proxy client and handshake.
    pub const socks4 = @import("net/socks/root.zig").socks4;
    /// HTTP CONNECT and SOCKS proxy configuration.
    pub const proxy = @import("net/root.zig").proxy;
};

// Protocol implementations.
/// Protocol implementations exposed under the `httpx.protocols` namespace.
pub const protocols = struct {
    /// Framing primitives shared by HTTP/2 and HTTP/3 (HPACK/QPACK).
    pub const common = struct {
        /// Integer prefix coding used by HPACK and QPACK.
        pub const integer = @import("protocols/common/root.zig").integer;
        /// Static Huffman encoding and decoding for HPACK and QPACK.
        pub const huffman = @import("protocols/common/root.zig").huffman;
        /// HPACK/QPACK Huffman code tables.
        pub const huffmanTable = @import("protocols/common/root.zig").huffmanTable;
    };
    /// HTTP/1.x protocol modules.
    pub const http1 = struct {
        /// Version-neutral HTTP/1 head parser.
        pub const parser = @import("protocols/http1/common/root.zig").parser;
        /// Version-neutral HTTP/1 request and response writer.
        pub const writer = @import("protocols/http1/common/root.zig").writer;
        /// HTTP/1 semantics and limits.
        pub const semantics = @import("protocols/http1/common/root.zig").semantics;
    };
    /// HTTP/2 protocol module (RFC 9113).
    pub const http2 = struct {
        /// HTTP/2 frame codec.
        pub const frame = @import("protocols/http2/root.zig").frame;
        /// HPACK header compression (RFC 7541).
        pub const hpack = @import("protocols/http2/root.zig").hpack;
        /// HTTP/2 stream state machine.
        pub const stream = @import("protocols/http2/root.zig").stream;
        /// HTTP/2 connection state machine.
        pub const connection = @import("protocols/http2/root.zig").connection;
        /// HTTP/2 session type.
        pub const Session = connection.Session;
        /// HTTP/2 stream type.
        pub const Stream = stream.Stream;
        /// HTTP/2 error code.
        pub const ErrorCode = stream.ErrorCode;
        /// Decoded HTTP/2 frame.
        pub const Frame = frame.Frame;
        /// HTTP/2 frame header.
        pub const FrameHeader = frame.FrameHeader;
        /// HTTP/2 client transport.
        pub const transport = @import("protocols/http2/root.zig").transport;
        /// HTTP/2 client transport type.
        pub const Client = transport.Client;
    };
    /// HTTP/3 protocol module (RFC 9114).
    pub const http3 = struct {
        /// HTTP/3 frame codec.
        pub const frame = @import("protocols/http3/root.zig").frame;
        /// HTTP/3 frame header.
        pub const FrameHeader = frame.FrameHeader;
        /// Decoded HTTP/3 frame.
        pub const ParsedFrame = frame.ParsedFrame;
        /// QPACK header compression (RFC 9204).
        pub const qpack = @import("protocols/http3/root.zig").qpack;
        /// HTTP/3 connection state machine.
        pub const connection = @import("protocols/http3/root.zig").connection;
        /// HTTP/3 connection type.
        pub const Connection = connection.Connection;
        /// HTTP/3 request stream state.
        pub const RequestStream = connection.RequestStream;
        /// HTTP/3 connection settings.
        pub const Settings = connection.Settings;
        /// HTTP/3 stream state.
        pub const stream = @import("protocols/http3/root.zig").stream;
        /// HTTP/3 stream type.
        pub const Stream = stream.Stream;
        /// HTTP/3 client transport over QUIC.
        pub const transport = @import("protocols/http3/root.zig").transport;
        /// HTTP/3 client transport type.
        pub const Client = transport.Client;
    };
    /// QUIC transport module (RFC 9000/9001/9002).
    pub const quic = struct {
        /// QUIC variable-length integer codec.
        pub const varint = @import("protocols/quic/root.zig").varint;
        /// QUIC packet and header codec.
        pub const packet = @import("protocols/quic/root.zig").packet;
        /// QUIC key derivation and packet protection helpers.
        pub const crypto = @import("protocols/quic/root.zig").crypto;
        /// QUIC header protection.
        pub const packetProtection = @import("protocols/quic/root.zig").packetProtection;
        /// QUIC frame definitions and codec.
        pub const frames = @import("protocols/quic/root.zig").frames;
        /// ACK tracking across packet-number spaces.
        pub const ackTracker = @import("protocols/quic/root.zig").ackTracker;
        /// Loss detection and recovery.
        pub const lossRecovery = @import("protocols/quic/root.zig").lossRecovery;
        /// Congestion control.
        pub const congestion = @import("protocols/quic/root.zig").congestion;
        /// QUIC transport parameter codec.
        pub const transportParameters = @import("protocols/quic/root.zig").transportParameters;
        /// QUIC stream state.
        pub const stream = @import("protocols/quic/root.zig").stream;
        /// QUIC stream type.
        pub const Stream = stream.Stream;
        /// QUIC connection state machine.
        pub const connection = @import("protocols/quic/root.zig").connection;
        /// QUIC connection type.
        pub const Connection = connection.Connection;
        /// QUIC connection ID handling.
        pub const connectionId = @import("protocols/quic/root.zig").connectionId;
        /// QUIC network path state.
        pub const path = @import("protocols/quic/root.zig").path;
        /// QUIC endpoint transport.
        pub const transport = @import("protocols/quic/root.zig").transport;
        /// QUIC endpoint type.
        pub const Endpoint = transport.Endpoint;
        /// QUIC event pump type.
        pub const Pump = transport.Pump;
        /// TLS handshake driver for QUIC.
        pub const handshake = @import("protocols/quic/root.zig").handshake;
        /// QUIC TLS handshake type.
        pub const Handshake = handshake.Handshake;

        /// Encodes a QUIC frame with the supplied allocator and returns the owned byte buffer.
        pub fn encodeFrame(allocator: std.mem.Allocator, f: frames.Frame) !std.ArrayList(u8) {
            var out = std.ArrayList(u8).empty;
            try frames.encode(&out, allocator, f);
            return out;
        }
    };
    /// TLS 1.3 client, server, and record implementation.
    pub const tls = @import("protocols/tls/root.zig");
    /// RFC 6455 WebSocket handshake, framing, compression, and sessions.
    pub const websocket = @import("protocols/websocket/root.zig");
};

// Canonical protocol namespaces directly under root
/// HTTP/1.x protocol module.
pub const http1 = protocols.http1;
/// HTTP/2 protocol module.
pub const http2 = protocols.http2;
/// HTTP/3 protocol module.
pub const http3 = protocols.http3;
/// QUIC transport module.
pub const quic = protocols.quic;
/// TLS protocol module.
pub const tls = protocols.tls;
/// Compression codecs and the high-level compression dispatcher.
pub const compression = @import("compression/root.zig");
/// Multipart encoding, decoding, and server-side form parsing.
pub const multipart = struct {
    const encoderMod = @import("web/http/multipart/root.zig").encoder;
    const parserMod = @import("web/http/multipart/root.zig").parser;
    const serverMod = @import("web/http/multipart/root.zig").server;
    const commonMod = @import("web/http/multipart/root.zig").common;

    /// Multipart encoding facade.
    pub const encoder = encoderMod;
    /// Multipart decoding facade.
    pub const decoder = struct {
        /// Multipart parser type.
        pub const Parser = parserMod.Decoder;
        /// Parsed multipart field.
        pub const Field = parserMod.Field;
        /// Multipart parse error set.
        pub const ParseError = parserMod.ParseError;
        /// Creates a multipart decoder bound to `allocator` and `io`.
        pub const init = Parser.init;
        /// Resolves the effective filename for a parsed part.
        pub const effectiveFilename = parserMod.effectiveFilename;
    };

    // Shared types
    /// Parsed multipart field type.
    pub const Field = parserMod.Field;
    /// Outgoing multipart part.
    pub const Part = encoderMod.Part;
    /// Outgoing multipart file part.
    pub const File = encoderMod.File;
    /// Outgoing multipart field value.
    pub const FieldValue = encoderMod.FieldValue;

    // Boundary utilities under a single clean namespace
    /// Multipart boundary helpers.
    pub const Boundary = struct {
        /// Extract the boundary parameter from a Content-Type header value.
        /// e.g. `"multipart/form-data; boundary=abc"` returns `"abc"`.
        pub const extract = parserMod.extractBoundary;
        /// Detect the multipart subtype from a Content-Type header value.
        /// e.g. `"multipart/form-data; ..."` returns `"form-data"`.
        pub const subtype = parserMod.detectSubtype;
        /// Validate that a boundary string conforms to RFC 2046.
        pub const validate = commonMod.validateBoundary;
        /// Generate a random RFC 2046-compliant boundary string.
        pub const generate = encoderMod.generateBoundary;
    };

    // Server-side parsing namespace
    /// Server-side multipart form parsing and file saving.
    pub const server = serverMod;
};
/// Basic, bearer, and digest HTTP authentication helpers.
pub const auth = struct {
    /// HTTP basic authentication helpers.
    pub const basic = @import("web/http/auth/root.zig").basicAuth;
    /// HTTP bearer token authentication helpers.
    pub const bearer = @import("web/http/auth/root.zig").bearerAuth;
    /// HTTP digest authentication helpers (RFC 7616 / RFC 2617).
    pub const digest = @import("web/http/auth/root.zig").digestAuth;
    /// HMAC-SHA256 webhook signature helpers.
    pub const webhook = @import("web/http/auth/root.zig").webhookAuth;
    /// JSON Web Token (RFC 7519) signing and verification helpers.
    pub const jwt = @import("web/http/auth/root.zig").jwtAuth;
    /// OAuth 2.0 (RFC 6749), token refresh, and OpenID Connect discovery helpers.
    pub const oauth2 = @import("web/http/auth/root.zig").oauth2Auth;
    /// Custom authentication providers and cookie-based session authentication.
    pub const provider = @import("web/http/auth/root.zig").providerAuth;
    /// Role-Based Access Control (RBAC) policy and authorization middleware helpers.
    pub const rbac = @import("web/http/auth/root.zig").rbacAuth;
};

test "client feature facade exports shared codecs auth and multipart paths" {
    if (builtin.cpu.arch == .wasm32) return;
    try std.testing.expect(@hasDecl(compression, "compress"));
    try std.testing.expect(@hasDecl(auth, "basic"));
    try std.testing.expect(@hasDecl(auth, "bearer"));
    try std.testing.expect(@hasDecl(auth, "digest"));
    try std.testing.expect(@hasDecl(multipart, "encoder"));
    try std.testing.expect(@hasDecl(multipart, "decoder"));
    try std.testing.expect(@hasDecl(multipart, "Field"));
    try std.testing.expect(@hasDecl(multipart, "File"));
    try std.testing.expect(@hasDecl(multipart, "Part"));
    try std.testing.expect(@hasDecl(multipart, "Boundary"));
    try std.testing.expect(@hasDecl(multipart, "server"));
    try std.testing.expect(!@hasDecl(multipart, "Encoder"));
    try std.testing.expect(!@hasDecl(multipart, "Decoder"));
    try std.testing.expect(!@hasDecl(multipart, "stream"));
    try std.testing.expect(!@hasDecl(multipart.encoder, "StreamEncoder"));
    try std.testing.expect(!@hasDecl(multipart.decoder, "StreamParser"));
    try std.testing.expect(!@hasDecl(client, "multipart"));
}

test "multipart hierarchical encoder and decoder APIs share implementations" {
    if (builtin.cpu.arch == .wasm32) return;
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const fields = [_]multipart.encoder.FieldValue{
        .{ .name = "key", .value = "value" },
    };
    var encoder = try multipart.encoder.init(allocator, io, .{
        .subtype = .formData,
        .fields = &fields,
    });
    defer encoder.deinit();
    const wire = try encoder.encodeAlloc();
    defer allocator.free(wire);

    var decoder = try multipart.decoder.init(allocator, io, .{});
    defer decoder.deinit();
    var content_type_buf: [160]u8 = undefined;
    const content_type = encoder.contentType(&content_type_buf);
    const decoded = try decoder.parse(wire, content_type);
    defer decoder.free(decoded);
    try std.testing.expectEqual(@as(usize, 1), decoded.len);
    try std.testing.expectEqualStrings("key", decoded[0].name);
    try std.testing.expectEqualStrings("value", decoded[0].data);

    var streamed: std.Io.Writer.Allocating = .init(allocator);
    defer streamed.deinit();
    var stream = try multipart.encoder.stream(&streamed.writer, .{
        .boundary = "api-test-boundary",
    });
    try stream.beginPart("key", .{ .contentType = "text/plain" });
    try stream.write("value");
    try stream.endPart();
    try stream.finish();
    try std.testing.expect(streamed.written().len > 0);
}

// Canonical router exports
/// HTTP router with route patterns, middleware, and method dispatch.
pub const router = @import("web/http/router/root.zig").router;
/// Application router type.
pub const Router = router.Router;
/// Request context passed to every route handler. Identical to
/// `httpx.router.Context`; the short `httpx.Context` spelling is kept.
pub const Context = router.Context;

// Canonical root types
/// Pooled HTTP client with connection reuse, cache, cookies, and redirects.
pub const Client = @import("client/http/root.zig").Client;
/// HTTP server listening on TCP with HTTP/1.x, TLS, HTTP/2, and HTTP/3 support.
pub const Server = server.http.Server;
/// Client-side HTTP response (what `httpx.Client.get` and friends return).
/// Server handlers return `httpx.router.Response` instead.
pub const Response = @import("client/http/root.zig").Response;
/// HTTP header collection type.
pub const Headers = headers.Headers;
/// HTTP method enum.
pub const Method = method.Method;
/// HTTP status code enum.
pub const Status = status.Status;
/// Parsed URI type.
pub const Uri = uri.Uri;

// Web framework
/// Server-Sent Events parser and writer.
pub const sse = struct {
    /// Parsed SSE event.
    pub const Event = @import("web/http/sse/root.zig").parser.Event;
    /// SSE parse error set.
    pub const ParseError = @import("web/http/sse/root.zig").parser.ParseError;
    /// Parses all SSE events from a buffer; returned events are owned by the caller.
    pub const parseAll = @import("web/http/sse/root.zig").parser.parseAll;
    /// Frees events allocated by `parseAll`.
    pub const freeEvents = @import("web/http/sse/root.zig").parser.freeEvents;
    /// SSE event writer.
    pub const Writer = @import("web/http/sse/root.zig").writer.EventWriter;
    /// Reconnecting SSE client propagating `Last-Event-ID` and `retry:` backoff.
    pub const ReconnectingEventSource = @import("web/http/sse/root.zig").ReconnectingEventSource;
    /// Bounded HTTP long-polling client loop.
    pub const LongPoller = @import("web/http/sse/root.zig").LongPoller;
    /// Incremental SSE event parser.
    pub const Parser = @import("web/http/sse/root.zig").parser.EventParser;
};
/// WebSocket client and server helpers.
pub const websocket = struct {
    const serverMod = @import("protocols/websocket/root.zig").server;
    const clientMod = @import("protocols/websocket/root.zig").client;
    const reconnectMod = @import("protocols/websocket/root.zig").reconnect;
    const sessionMod = @import("protocols/websocket/root.zig").session;

    /// Automatically reconnecting WebSocket client with exponential backoff.
    pub const ReconnectingClient = reconnectMod.ReconnectingClient;
    /// RFC 6455 session over an existing transport.
    pub const Session = sessionMod.Session;
    /// WebSocket message (text or binary payload).
    pub const Message = sessionMod.Message;
    /// Close status and reason.
    pub const CloseInfo = sessionMod.CloseInfo;
    /// WebSocket frame opcode.
    pub const Opcode = sessionMod.Opcode;
    /// Reusable client configured inline via `Client.init(allocator, io, .{})`.
    /// Option types remain private to the client module.
    pub const Client = clientMod.Client;

    /// Opens a WebSocket session to a `ws://` or `wss://` URL.
    pub const connect = clientMod.connect;
    /// Upgrades the current route connection to a WebSocket session.
    pub const accept = serverMod.accept;

    /// Low-level RFC 6455 codecs (handshake, frame, permessage-deflate).
    pub const protocol = struct {
        /// WebSocket handshake codec.
        pub const Handshake = @import("protocols/websocket/root.zig").handshake;
        /// WebSocket frame codec.
        pub const Frame = @import("protocols/websocket/root.zig").frame;
        /// WebSocket permessage-deflate codec.
        pub const deflate = @import("protocols/websocket/root.zig").deflate;
    };
    /// Computes the `Sec-WebSocket-Accept` response value for a client key.
    pub const computeAccept = protocol.Handshake.computeAccept;
};

// Native Template Engine
/// Template engine, parser, renderer, and loader.
pub const templates = @import("web/site/templates/root.zig");
/// HTML template engine.
pub const TemplateEngine = templates.Engine;
/// Embedded asset store and vendored documentation-UI assets (GraphiQL,
/// ReDoc, Scalar, Swagger UI).
pub const assets = @import("web/site/assets.zig");
/// HTTP application, API, and site web framework layers.
pub const web = @import("web/root.zig");
/// Static file serving, SPA fallback, and filesystem watcher APIs.
pub const static = struct {
    /// Static file handler with range, ETag, and content negotiation support.
    pub const files = @import("web/site/static.zig");
    /// Joins a URL path onto a root directory while rejecting traversal.
    pub const safeJoin = files.safeJoin;
    /// Reports whether a missing path should fall back to the SPA entry document.
    pub const shouldSpaFallback = files.shouldSpaFallback;
    /// Single-page application server.
    pub const spa = @import("web/site/spa.zig");
    /// Cross-platform file watcher.
    pub const watcher = watcherModule.backend;
    /// File watcher type.
    pub const Watcher = watcherModule.Watcher;
    /// File watcher reload strategy.
    pub const ReloadStrategy = watcherModule.ReloadStrategy;
    /// Filesystem change event.
    pub const WatchEvent = watcherModule.WatchEvent;
    /// Kind of filesystem change.
    pub const WatchEventKind = watcherModule.WatchEventKind;
    /// Watcher backend selection mode.
    pub const BackendMode = watcherModule.BackendMode;
    /// Watcher backend kind.
    pub const BackendKind = watcherModule.BackendKind;
    /// Capabilities of the active watcher backend.
    pub const BackendCapabilities = watcherModule.BackendCapabilities;
    /// Watcher lifecycle state.
    pub const WatcherStatus = watcherModule.WatcherStatus;
    /// Watcher event types.
    pub const events = @import("watcher/root.zig").events;
    /// File dependency tracking for live reload.
    pub const dependency = @import("watcher/root.zig").dependency;
    /// Browser-side live reload: the script served into HTML pages plus the
    /// idempotent injection helper.
    pub const reload = @import("watcher/root.zig").reload;
};
/// File watcher type.
pub const Watcher = static.Watcher;
/// File watcher reload strategy.
pub const ReloadStrategy = static.ReloadStrategy;
/// Filesystem change event.
pub const WatchEvent = static.WatchEvent;
/// Kind of filesystem change.
pub const WatchEventKind = static.WatchEventKind;
/// Watcher backend selection mode.
pub const BackendMode = static.BackendMode;
/// Watcher backend kind.
pub const BackendKind = static.BackendKind;
/// Capabilities of the active watcher backend.
pub const BackendCapabilities = static.BackendCapabilities;
/// Watcher lifecycle state.
pub const WatcherStatus = static.WatcherStatus;
/// Metrics registry, counters, gauges, and histograms.
pub const metrics = @import("observability/metrics/root.zig").registry;
/// Observability modules shared across clients, servers, and protocols.
pub const observability = @import("observability/root.zig");
const watcherModule = @import("watcher/root.zig");
/// Cross-platform filesystem watcher and live-reload helpers.
pub const watcher = watcherModule;
/// Media type (MIME) database and helpers.
pub const mime = @import("utils/root.zig").mime;
/// Cross-platform filesystem helpers.
pub const fs = @import("common/root.zig").fs;
/// JSON value parsing and serialization helpers.
pub const json = @import("utils/root.zig").json;
/// Typed REST routing and JSON APIs.
pub const rest = @import("web/api/rest.zig");
/// Native RPC utilities (JSON-RPC 2.0 dispatch and gRPC/ConnectRPC framing).
pub const rpc = @import("web/api/rpc.zig");
/// JSON schema type used by REST handlers.
pub const JsonSchema = rest.JsonSchema;
/// OpenAPI 3.1 document generation.
pub const openapi = @import("web/api/openapi.zig");
/// Built-in offline API documentation UIs.
pub const docs = @import("web/site/docs.zig");
/// HTTP server and client testing utilities.
pub const testing = @import("testing/root.zig");
/// GraphQL parser, schema, and HTTP execution server.
pub const graphql = @import("web/api/graphql/root.zig");
// Middleware
/// Middlewares exposed under the `httpx.middleware` namespace.
pub const middleware = struct {
    const sec = @import("web/http/middleware/root.zig").securityHeaders;
    /// CORS response headers and preflight handling (deny-all default).
    pub const cors = sec.corsMiddleware;
    /// CORS middleware that enforces an explicit origin/method/header policy.
    pub const corsConfig = sec.corsMiddlewareConfig;
    /// CORS policy configuration.
    pub const CorsConfig = sec.CorsConfig;
    /// Returns true when a CORS policy cannot leak credentialed responses.
    pub const corsIsSafe = sec.corsIsSafe;
    /// Case-insensitive CORS origin allowlist check.
    pub const isOriginAllowed = sec.isOriginAllowed;
    /// CORS origin check with static wildcard and regex support.
    pub const isOriginAllowedAlloc = sec.isOriginAllowedAlloc;
    /// Case-insensitive CORS method allowlist check.
    pub const isMethodAllowed = sec.isMethodAllowed;
    /// Security headers (Helmet-style) middleware.
    pub const helmet = sec.securityHeadersMiddleware;
    /// Security headers middleware under its descriptive name.
    pub const securityHeadersMiddleware = sec.securityHeadersMiddleware;
    /// Panic and error recovery middleware.
    pub const recovery = sec.recoveryMiddleware;
    /// Request/response logging middleware.
    pub const logging = sec.loggingMiddleware;
    /// CSRF token validation middleware.
    pub const csrf = sec.csrfMiddleware;
    /// CSRF middleware with explicit cookie/header configuration.
    pub const csrfConfig = sec.csrfMiddlewareConfig;
    /// CSRF cookie, header, and failure-response configuration.
    pub const CsrfConfig = sec.CsrfConfig;
    /// Generates a CSRF token from OS randomness.
    pub const generateCsrfTokenSecure = sec.generateCsrfTokenSecure;
    /// Rate limiter state used by the rate-limit middleware.
    pub const RateLimiter = sec.RateLimiter;
    /// Rate limiting middleware.
    pub const rateLimit = @import("web/http/middleware/root.zig").rateLimiter;
    /// Result of a rate limit check.
    pub const RateLimitResult = rateLimit.RateLimitResult;
    /// Rate limit key dimension.
    pub const RateLimitDimension = rateLimit.RateLimitDimension;
    /// Generates a random CSRF token.
    pub const generateCsrfToken = sec.generateCsrfToken;
    /// Verifies a submitted CSRF token in constant time.
    pub const verifyCsrfToken = sec.verifyCsrfToken;
    /// Length in bytes of a generated CSRF token.
    pub const CSRF_TOKEN_LEN = sec.CSRF_TOKEN_LEN;
    /// Reverse proxy module (`ReverseProxy`, `buildUpstreamUrl`, `isHopByHopHeader`).
    pub const reverseProxy = @import("web/http/middleware/root.zig").reverseProxy;
    /// Stateful HTTP reverse proxy handler backed by a pooled `httpx.Client`.
    pub const ReverseProxy = reverseProxy.ReverseProxy;
};

// Client API: direct feature namespaces under `httpx.client`.
/// Client-side APIs exposed under the `httpx.client` namespace.
pub const client = @import("client/root.zig");

test "client facade keeps configuration and request option types private" {
    if (builtin.cpu.arch == .wasm32) return;
    try std.testing.expect(!@hasDecl(client, "Config"));
    try std.testing.expect(!@hasDecl(client, "RequestOptions"));
    try std.testing.expect(!@hasDecl(client, "MultipartOptions"));
    try std.testing.expect(!@hasDecl(client, "Protocols"));
    try std.testing.expect(!@hasDecl(client, "Http3Options"));
    try std.testing.expect(!@hasDecl(client, "BatchOptions"));
    try std.testing.expect(!@hasDecl(client, "OnlineOptions"));
    try std.testing.expect(!@hasDecl(client, "DownloadOptions"));
    try std.testing.expect(!@hasDecl(client, "requestBuilder"));
    try std.testing.expect(!@hasDecl(client, "requestPayload"));
    try std.testing.expect(!@hasDecl(client, "connectionPool"));
    try std.testing.expect(!@hasDecl(client, "cookieJar"));
    try std.testing.expect(!@hasDecl(client, "responseStream"));
    try std.testing.expect(!@hasDecl(client, "workerPool"));
    try std.testing.expect(!@hasDecl(client, "bodySource"));
    try std.testing.expect(!@hasDecl(client, "connection"));
}

// Parsing & inspection subsystem
/// HTML, XML, feed, robots, and sitemap parsing.
pub const parsing = struct {
    const document = @import("parsing/document.zig");
    const extract = @import("parsing/extract.zig");
    /// RSS, Atom, and JSON feed parser.
    pub const feed = @import("parsing/feed.zig");
    /// Incremental SAX-style streaming HTML/XML tokenizer.
    pub const sax = @import("parsing/sax.zig");
    /// Streaming HTML/XML parser.
    pub const StreamParser = sax.StreamParser;
    /// Event emitted by `StreamParser`.
    pub const StreamEvent = sax.StreamEvent;
    const robots = @import("parsing/robots.zig");
    const sitemap = @import("parsing/sitemap.zig");
    const selector = @import("parsing/selector.zig");
    /// Parsed document type.
    pub const Document = document.Document;
    /// Handle to a node within a parsed document.
    pub const Handle = document.Handle;
    /// Collection of matched nodes.
    pub const Nodes = document.Nodes;
    /// Detected document content kind.
    pub const Kind = document.Kind;
    /// Extracted document metadata.
    pub const Metadata = extract.Metadata;
    /// Extracted hyperlink.
    pub const Link = extract.Link;
    /// Extracted form.
    pub const Form = extract.Form;
    /// Field in an extracted form.
    pub const FormField = extract.FormField;
    /// Extracted image reference.
    pub const Image = extract.Image;
    /// Extracted script reference.
    pub const ScriptRef = extract.ScriptRef;
    /// Extracted stylesheet reference.
    pub const StyleRef = extract.StyleRef;
    /// Parsed feed document.
    pub const Feed = feed.Feed;
    /// Kind of parsed feed.
    pub const FeedKind = feed.FeedKind;
    /// Entry in a parsed feed.
    pub const FeedEntry = feed.FeedEntry;
    /// Parsed robots.txt rules.
    pub const Robots = robots.Robots;
    /// Parsed XML sitemap.
    pub const Sitemap = sitemap.Sitemap;
    /// URL entry in a sitemap.
    pub const SitemapUrl = sitemap.SitemapUrl;
    /// Sitemap change frequency.
    pub const ChangeFreq = sitemap.ChangeFreq;
    /// Compiled CSS selector.
    pub const Selector = selector.Selector;
    /// Creates a document parser bound to `allocator` and `cfg`.
    /// Returned documents own an arena backed by `allocator`.
    pub fn init(allocator: std.mem.Allocator, cfg: document.ParserConfig) document.Parser {
        return document.Parser.init(allocator, cfg);
    }
    /// Detects document kind from source bytes and optional Content-Type.
    pub const detectKind = document.detectKind;
};

// Server API: direct feature namespaces under `httpx.server`.
/// Server APIs exposed under the `httpx.server` namespace.
pub const server = @import("server/root.zig");

/// Cross-platform process signal management and graceful shutdown helpers.
pub const signals = @import("signals/root.zig").manager;

// Concurrency & Utilities
const rateLimitMod = @import("web/http/middleware/root.zig").rateLimiter;
/// Rate limiter state used by the rate-limit middleware.
pub const RateLimiter = rateLimitMod.RateLimiter;
/// Result of a rate limit check.
pub const RateLimitResult = rateLimitMod.RateLimitResult;
/// Rate limit key dimension.
pub const RateLimitDimension = rateLimitMod.RateLimitDimension;
/// Metrics registry type.
pub const Metrics = metrics.Registry;
/// Monotonic counter metric.
pub const Counter = metrics.Counter;
/// Gauge metric.
pub const Gauge = metrics.Gauge;
/// Histogram metric.
pub const Histogram = metrics.Histogram;
/// Point-in-time metrics snapshot.
pub const MetricsSnapshot = metrics.MetricsSnapshot;
/// Server metrics snapshot.
pub const ServerSnapshot = metrics.ServerSnapshot;
/// Client metrics snapshot.
pub const ClientSnapshot = metrics.ClientSnapshot;
/// Structured logger.
pub const Logger = logging.Logger;
/// Log severity level.
pub const LogLevel = logging.Level;
/// Log output sink interface.
pub const LogSink = logging.Sink;
/// Log record passed to sinks.
pub const LogRecord = logging.Record;
/// Structured log field.
pub const LogField = logging.Field;
/// Log sink that writes to a `std.Io.Writer`.
pub const WriterSink = logging.WriterSink;
/// Server lifecycle log event.
pub const ServerEvent = logging.ServerEvent;
/// Kind of server log event.
pub const ServerEventKind = logging.ServerEventKind;

// Networking & Protocol Types
/// IPv4/IPv6 address type.
pub const Address = net.address.Address;
/// IPv4/IPv6 CIDR network prefix type.
pub const Cidr = net.address.Cidr;
// HTTP and TLS implementation types remain in `protocols`.

// Tests
test {
    // On WASM (single-threaded), skip test module discovery because
    // many tests depend on native threading and std.Io.Threaded.
    if (builtin.cpu.arch == .wasm32) return;
    // Module references make `zig build test` discover nested tests.
    _ = common.clock;
    _ = common.sync;
    _ = json;
    _ = errors;
    _ = status;
    _ = headers;
    _ = uri;
    _ = method;
    _ = versionInfo;
    _ = httpVersion;
    _ = logging;
    _ = concurrency.queue;
    _ = concurrency.workerPool;
    _ = tcp;
    _ = udp;
    _ = sys;
    _ = net.address;
    _ = net.dns;
    _ = net.dnsCache;
    _ = net.resolve;
    _ = net.socks5;
    _ = net.socks4;
    _ = net.proxy;
    _ = net.connectivity;
    _ = protocols.common.integer;
    _ = protocols.common.huffman;
    _ = protocols.common.huffmanTable;
    _ = protocols.http1.parser;
    _ = protocols.http1.writer;
    _ = protocols.http1.semantics;
    _ = protocols.http2.frame;
    _ = protocols.http2.hpack;
    _ = protocols.http2.stream;
    _ = protocols.http2.connection;
    _ = protocols.http2.transport;
    _ = protocols.http3.frame;
    _ = protocols.http3.qpack;
    _ = protocols.http3.connection;
    _ = protocols.http3.stream;
    _ = protocols.http3.transport;
    _ = protocols.quic.varint;
    _ = protocols.quic.packet;
    _ = protocols.quic.crypto;
    _ = protocols.quic.packetProtection;
    _ = protocols.quic.frames;
    _ = protocols.quic.ackTracker;
    _ = protocols.quic.lossRecovery;
    _ = protocols.quic.congestion;
    _ = protocols.quic.transportParameters;
    _ = protocols.quic.stream;
    _ = protocols.quic.connection;
    _ = protocols.quic.connectionId;
    _ = protocols.quic.path;
    _ = protocols.quic.transport;
    _ = protocols.quic.handshake;
    _ = protocols.tls.alpn;
    _ = protocols.tls.certificate;
    _ = protocols.tls.ClientAuthMode;
    _ = protocols.tls.engine;
    _ = protocols.tls.errors;
    _ = protocols.tls.handshake;
    _ = protocols.tls.key;
    _ = protocols.tls.quicTls;
    _ = protocols.tls.record;
    _ = protocols.tls.session;
    _ = protocols.tls.transport;
    _ = protocols.tls.trustStore;
    _ = protocols.tls.verify;
    _ = protocols.tls.Client;
    _ = protocols.tls.Server;
    _ = @import("utils/root.zig").env;
    _ = router;
    _ = router.pattern;
    _ = router.metadata;
    _ = @import("web/http/sse/root.zig").writer;
    _ = @import("web/http/sse/root.zig").parser;
    _ = websocket.Session;
    _ = websocket.protocol.Handshake;
    _ = websocket.protocol.Frame;
    _ = testing.websocket;
    _ = testing.mock;
    _ = middleware.rateLimit;
    _ = middleware.cors;
    _ = middleware.helmet;
    _ = middleware.recovery;
    _ = signals;
    _ = static.files;
    _ = static.spa;
    _ = static.watcher;
    _ = static.events;
    _ = static.dependency;
    _ = static.reload;
    _ = watcher;
    _ = observability;
    _ = web;
    _ = protocols.websocket;
    _ = assets;
    _ = metrics;
    _ = rest;
    _ = rpc;
    _ = openapi;
    _ = docs;
    _ = graphql;
    _ = templates.engine;
    _ = templates.context;
    _ = templates.parser;
    _ = templates.renderer;
    _ = templates.loader;
    _ = templates.cache;
    _ = templates.errors;
    _ = @import("parsing/dom.zig");
    _ = @import("parsing/html.zig");
    _ = @import("parsing/xml.zig");
    _ = @import("parsing/selector.zig");
    _ = @import("parsing/extract.zig");
    _ = @import("parsing/feed.zig");
    _ = @import("parsing/robots.zig");
    _ = @import("parsing/sitemap.zig");
    _ = @import("parsing/document.zig");
    _ = @import("client/ftp.zig");
    _ = @import("server/ftp.zig");
    _ = @import("server/http/root.zig");
    _ = @import("client/cookies.zig");
    _ = @import("client/pool.zig");
    _ = @import("client/cache.zig");
    _ = @import("client/http/root.zig");
    _ = @import("client/downloads.zig");
}

test "installed packages stay internal and are not part of the public facade" {
    if (builtin.cpu.arch == .wasm32) return;
    const std_testing = std.testing;
    try std_testing.expect(!@hasDecl(@This(), "brotli"));
    try std_testing.expect(!@hasDecl(@This(), "zstd"));
    try std_testing.expect(!@hasDecl(@This(), "regex"));
    try std_testing.expect(!@hasDecl(@This(), "tint"));
    try std_testing.expect(!@hasDecl(@This(), "loaders"));
    try std_testing.expect(!@hasDecl(@This(), "zigantic"));
}

test "http version and TLS ALPN wire identifiers stay in sync" {
    if (builtin.cpu.arch == .wasm32) return;
    const pairs = [_]struct { v: HttpVersion, p: tls.alpn.Protocol }{
        .{ .v = .http10, .p = .@"http/1.0" },
        .{ .v = .http11, .p = .@"http/1.1" },
        .{ .v = .http2, .p = .h2 },
        .{ .v = .http3, .p = .h3 },
    };
    for (pairs) |pair| {
        try std.testing.expectEqualStrings(pair.v.wireName().?, pair.p.wireName());
        try std.testing.expectEqual(pair.v, HttpVersion.fromWire(pair.p.wireName()).?);
        try std.testing.expectEqual(pair.p, tls.alpn.Protocol.fromWire(pair.v.wireName().?).?);
    }
    try std.testing.expect(HttpVersion.auto.wireName() == null);
    try std.testing.expect(!@hasDecl(tls.alpn.Protocol, "fromHttpVersion"));
    try std.testing.expect(!@hasDecl(tls.alpn.Protocol, "toHttpVersion"));
}

test "Full template engine integration: variables, loops, conditionals, and raw HTML" {
    if (builtin.cpu.arch == .wasm32) return;
    const std_testing = std.testing;
    const alloc = std_testing.allocator;

    var engine = try templates.Engine.init(alloc, undefined, .{
        .enableCache = true,
    });
    defer engine.deinit();

    const templateSrc =
        \\<h1>{{ title }}</h1>
        \\{% if showAdmin %}
        \\  <p>Welcome, {{ user.name }} ({{ user.role }})</p>
        \\{% else %}
        \\  <p>Guest</p>
        \\{% endif %}
        \\<ul>
        \\{% for item in items %}
        \\  <li>#{{ loop.index }}: {{ item }}</li>
        \\{% endfor %}
        \\</ul>
        \\<div>{{ safeFooter }}</div>
    ;

    var list = std.ArrayList(u8).empty;
    defer list.deinit(alloc);

    var lw = templates.renderer.ListWriter{ .list = &list, .allocator = alloc };
    try engine.renderString(templateSrc, .{
        .title = "HTTPX Web Framework",
        .showAdmin = true,
        .user = .{
            .name = "Muhammad",
            .role = "Architect",
        },
        .items = [_][]const u8{ "Engine", "Watcher", "LiveReload" },
        .safeFooter = templates.raw("<small>&copy; 2026 HTTPX</small>"),
    }, &lw);

    const out = list.items;
    try std_testing.expect(std.mem.indexOf(u8, out, "<h1>HTTPX Web Framework</h1>") != null);
    try std_testing.expect(std.mem.indexOf(u8, out, "Welcome, Muhammad (Architect)") != null);
    try std_testing.expect(std.mem.indexOf(u8, out, "<li>#1: Engine</li>") != null);
    try std_testing.expect(std.mem.indexOf(u8, out, "<li>#2: Watcher</li>") != null);
    try std_testing.expect(std.mem.indexOf(u8, out, "<li>#3: LiveReload</li>") != null);
    try std_testing.expect(std.mem.indexOf(u8, out, "<small>&copy; 2026 HTTPX</small>") != null);
}

test "public facade exposes non-redundant canonical namespaces and types" {
    if (builtin.cpu.arch == .wasm32) return;
    const std_testing = std.testing;
    const a = std_testing.allocator;

    // Root types
    try std_testing.expect(@sizeOf(Client) > 0);
    try std_testing.expect(@sizeOf(Server) > 0);
    try std_testing.expect(@sizeOf(Response) > 0);
    try std_testing.expect(@sizeOf(Headers) > 0);
    try std_testing.expect(@sizeOf(Method) > 0);
    try std_testing.expect(@sizeOf(Status) > 0);
    try std_testing.expect(@sizeOf(Uri) > 0);

    // Shallow, direct client namespaces.
    try std_testing.expect(@sizeOf(client.http.Builder) > 0);
    try std_testing.expect(@sizeOf(client.pool.Pool) > 0);
    try std_testing.expect(@sizeOf(client.cache.Cache) > 0);
    try std_testing.expect(@sizeOf(client.cookies.Jar) > 0);
    try std_testing.expect(@sizeOf(client.cookies.Cookie) > 0);
    try std_testing.expect(@sizeOf(client.downloads.DownloadResult) > 0);
    try std_testing.expect(@sizeOf(client.downloads.DownloadTask) > 0);
    try std_testing.expect(@sizeOf(client.downloads.ProgressInfo) > 0);
    try std_testing.expect(@sizeOf(client.http.ResponseStream) > 0);
    try std_testing.expect(@hasDecl(client.downloads, "parseChecksumFile"));
    try std_testing.expect(@hasDecl(client.ftp, "init"));
    try std_testing.expect(@hasDecl(client.ftp, "connect"));
    try std_testing.expect(@hasDecl(client.ftp, "Connection"));
    try std_testing.expect(@hasDecl(client.ftp, "Downloader"));
    try std_testing.expect(!@hasDecl(client.ftp, "Client"));
    try std_testing.expect(!@hasDecl(client, "download"));
    try std_testing.expect(!@hasDecl(client, "Downloader"));
    try std_testing.expect(!@hasDecl(protocols, "ftp"));
    try std_testing.expect(@hasDecl(server, "http"));
    try std_testing.expect(@hasDecl(server, "ftp"));
    try std_testing.expect(@hasDecl(server.ftp, "Service"));
    try std_testing.expect(@hasDecl(server.ftp, "init"));

    // Root namespaces
    try std_testing.expect(@sizeOf(http1.parser.Options) > 0);
    try std_testing.expect(@sizeOf(http2.connection.Session) > 0);
    try std_testing.expect(@sizeOf(http3.connection.Connection) > 0);
    try std_testing.expect(@sizeOf(quic.connection.Connection) > 0);
    try std_testing.expect(@sizeOf(tls.Client) > 0);
    try std_testing.expect(@sizeOf(Router) > 0);
    try std_testing.expect(@sizeOf(net.address.Address) > 0);

    // Owners are reachable both from the root and through their flat
    // namespaces, but no option/config type is publicly exported.
    try std_testing.expect(@hasDecl(@This(), "Client"));
    try std_testing.expect(@hasDecl(@This(), "Server"));
    try std_testing.expect(@hasDecl(Client, "ws"));
    try std_testing.expect(@hasDecl(Client, "sse"));
    try std_testing.expect(@hasDecl(client.http, "init"));
    try std_testing.expect(@hasDecl(server.http, "init"));
    try std_testing.expect(!@hasDecl(client, "Config"));
    try std_testing.expect(!@hasDecl(server, "Config"));
    try std_testing.expect(!@hasDecl(server.http, "TestingConfig"));
    try std_testing.expect(!@hasDecl(server.http, "Signals"));
    try std_testing.expect(!@hasDecl(server.http, "Http3Options"));
    try std_testing.expect(!@hasDecl(server.http, "LiveReload"));
    try std_testing.expect(!@hasDecl(testing, "Config"));
    try std_testing.expect(!@hasDecl(tcp, "Config"));
    try std_testing.expect(!@hasDecl(udp, "Config"));
    try std_testing.expect(!@hasDecl(websocket, "Config"));
    try std_testing.expect(!@hasDecl(websocket, "ClientConfig"));
    try std_testing.expect(!@hasDecl(websocket, "ServerConfig"));
    try std_testing.expect(!@hasDecl(websocket, "SessionConfig"));

    // Test defaultable options with .{}
    var hdrs = Headers.init(a);
    defer hdrs.deinit();
    try std_testing.expectEqual(@as(usize, 0), hdrs.entries.items.len);

    // Cookie jar operations via canonical client.jar
    const io = std.Io.Threaded.global_single_threaded.io();
    var jar = client.cookies.Jar.init(a, io, .{});
    defer jar.deinit();
    jar.setFromHeader("session=token123; Path=/; HttpOnly", "example.com");
    var cbuf: [128]u8 = undefined;
    const cookieHdr = jar.cookieHeader("example.com", "/dashboard", false, &cbuf);
    try std_testing.expect(cookieHdr != null);
    try std_testing.expectEqualStrings("session=token123", cookieHdr.?);
}

// Security-focused deterministic adversarial tests for parsers and security-sensitive inputs.
test {
    if (builtin.cpu.arch == .wasm32) return;
    _ = @import("testing/adversarial.zig");
}
