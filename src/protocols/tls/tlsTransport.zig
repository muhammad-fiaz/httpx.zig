//! Native TLS 1.3 client transport over an existing socket handle.
//!
//! Wraps `std.crypto.tls.Client` using the buffer layout from std.http
//! (stream-writer ciphertext, stream-reader ciphertext, combined plaintext
//! read staging), exposing Socket-like `read`/`writeAll` so the HTTP request
//! engine treats plain and TLS connections uniformly.
//!
//! Thread-safety: thread-confined — one connection, one user.
//!
//! References:
//!   - RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");

/// Schema for a value zigantic cannot inspect structurally (function
/// pointers, opaque pointers, fixed byte arrays). Type-checked only.
fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

pub const tls = std.crypto.tls;
const maxCipher = tls.max_ciphertext_record_len;

/// How server certificates are verified.
pub const VerifyMode = enum {
    /// Verify against a caller-supplied CA bundle.
    caBundle,
    /// Accept any valid self-signed certificate (no trust anchor).
    selfSigned,
    /// Skip verification entirely. INSECURE — tests/debug only.
    none,
};

const ConnectionOptionsSchema = z.objectOf(.{
    // Allow peer FIN without TLS closeNotify to end the stream. INSECURE
    // unless the application layer verifies completeness itself (HTTP
    // Content-Length / chunked framing does). Default: false.
    .allowTruncation = z.withDefault(z.boolean(.{}), false),
}, .{});
pub const ConnectionOptions = ConnectionOptionsSchema.Value;

pub const InitError = error{
    IoRequired,
    TlsInitializationFailed,
    TlsCaUnavailable,
    OutOfMemory,
    CertificateExpired,
    CertificateHostMismatch,
    CertificateIssuerMismatch,
    CertificateNotYetValid,
    CertificateSignatureInvalid,
    TlsCertificateNotVerified,
    TlsAlert,
    TlsDecodeError,
};

pub const Connection = struct {
    client: tls.Client,
    allowTruncation: bool,

    // Heap-owned buffers (freed in destroy).
    bufStreamWriter: []u8,
    bufStreamReader: []u8,
    bufTlsRead: []u8,
    bufPlainWrite: []u8,

    streamWriter: std.Io.net.Stream.Writer,
    streamReader: std.Io.net.Stream.Reader,
    io: std.Io,
    socketHandle: std.Io.net.Socket.Handle,

    pub const ReadError = error{ ReadFailed, OutOfMemory };
    pub const WriteError = error{WriteFailed};

    pub const ConfigSchema = z.objectOf(.{
        .socketHandle = typedSchema(std.Io.net.Socket.Handle),
        .host = z.withDefault(z.string(.{}), ""),
        .verify = z.withDefault(z.enumType(VerifyMode, .{}), .caBundle),
        .caBundle = z.optional(typedSchema(*std.crypto.Certificate.Bundle)),
        .caBundleLock = z.optional(typedSchema(*std.Io.RwLock)),
        .allowTruncation = z.withDefault(z.boolean(.{}), false),
        .io = typedSchema(std.Io),
    }, .{});
    pub const Config = ConfigSchema.Value;

    /// Handshakes synchronously. Returns a HEAP pointer because tls.Client
    /// captures addresses of our reader/writer interfaces — this struct must
    /// never move after init. Free with `destroy()`.
    pub fn init(allocator: Allocator, config: anytype) InitError!*Connection {
        const conf: Config = if (@TypeOf(config) == Config) config else blk: {
            var c = Config{
                .socketHandle = if (@hasField(@TypeOf(config), "socketHandle")) config.socketHandle else if (@hasField(@TypeOf(config), "socket")) config.socket.netSocketHandle() else undefined,
                .io = undefined,
            };
            if (@hasField(@TypeOf(config), "host")) c.host = config.host;
            if (@hasField(@TypeOf(config), "verify")) c.verify = config.verify;
            if (@hasField(@TypeOf(config), "caBundle")) c.caBundle = config.caBundle;
            if (@hasField(@TypeOf(config), "caBundleLock")) c.caBundleLock = config.caBundleLock;
            if (@hasField(@TypeOf(config), "allowTruncation")) c.allowTruncation = config.allowTruncation;
            if (@hasField(@TypeOf(config), "io")) {
                c.io = config.io;
            } else {
                return error.IoRequired;
            }
            break :blk c;
        };

        const io = conf.io;
        var localBundle: std.crypto.Certificate.Bundle = .empty;
        defer localBundle.deinit(allocator);
        var activeBundle = conf.caBundle;
        if (conf.verify == .caBundle and activeBundle == null) {
            const now = std.Io.Timestamp.now(io, .awake);
            localBundle.rescan(allocator, io, now) catch return error.TlsCaUnavailable;
            activeBundle = &localBundle;
        }
        var localCaLock: std.Io.RwLock = .init;
        const caLock = conf.caBundleLock orelse &localCaLock;

        const self = allocator.create(Connection) catch return error.OutOfMemory;
        errdefer allocator.destroy(self);

        const bufsRw = allocator.alloc(u8, maxCipher) catch return error.OutOfMemory;
        errdefer allocator.free(bufsRw);
        const bufsRr = allocator.alloc(u8, maxCipher) catch return error.OutOfMemory;
        errdefer allocator.free(bufsRr);
        // Combined plaintext-in staging (cipher window + plaintext window).
        const bufsTr = allocator.alloc(u8, maxCipher + 16384) catch return error.OutOfMemory;
        errdefer allocator.free(bufsTr);
        const bufsPw = allocator.alloc(u8, 16384) catch return error.OutOfMemory;
        errdefer allocator.free(bufsPw);
        // Initialize EVERYTHING in place on the heap object. tls.Client
        // stores pointers into our reader/writer interfaces; any move of
        // this struct after init would dangle them.
        self.* = .{
            .client = undefined,
            .allowTruncation = conf.allowTruncation,
            .bufStreamWriter = bufsRw,
            .bufStreamReader = bufsRr,
            .bufTlsRead = bufsTr,
            .bufPlainWrite = bufsPw,
            .streamWriter = undefined,
            .streamReader = undefined,
            .io = io,
            .socketHandle = conf.socketHandle,
        };

        self.streamWriter = .init(
            .{ .socket = .{ .handle = conf.socketHandle, .address = undefined } },
            io,
            self.bufStreamWriter,
        );
        self.streamReader = .init(
            .{ .socket = .{ .handle = conf.socketHandle, .address = undefined } },
            io,
            self.bufStreamReader,
        );

        var entropy: [tls.Client.Options.entropy_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &entropy);
        io.random(&entropy);

        // SNI handling: virtual-hosted HTTPS servers abort the handshake
        // (TlsAlert) when no serverName is sent. std's `no_verification`
        // sends no SNI, so `verify=none` debug mode would always fail against
        // such hosts. When the peer is a DNS name (not a literal IP), always
        // offer it as SNI via `explicit` — chain verification is still
        // skipped for `none` (ca=no_verification), so clock/CA issues stay
        // bypassed; only the SAN hostname check remains (no time involved).
        // Literal IPs never send SNI per RFC 6066.
        const sendSni = conf.host.len > 0 and !isIpLiteral(conf.host);
        const hostOpt: @TypeOf(@as(tls.Client.Options, undefined).host) =
            if (sendSni) .{ .explicit = conf.host } else .no_verification;
        const caOpt: @TypeOf(@as(tls.Client.Options, undefined).ca) = switch (conf.verify) {
            .none => .no_verification,
            .selfSigned => .self_signed,
            .caBundle => .{ .bundle = .{
                .gpa = allocator,
                .io = io,
                .lock = caLock,
                .bundle = activeBundle.?,
            } },
        };

        self.client = tls.Client.init(
            &self.streamReader.interface,
            &self.streamWriter.interface,
            .{
                .host = hostOpt,
                .ca = caOpt,
                .read_buffer = self.bufTlsRead,
                .write_buffer = self.bufPlainWrite,
                .entropy = &entropy,
                .realtime_now = std.Io.Clock.now(.real, io),
                .allow_truncation_attacks = conf.allowTruncation,
            },
        ) catch |err| switch (err) {
            error.CertificateExpired => return error.CertificateExpired,
            error.CertificateHostMismatch => return error.CertificateHostMismatch,
            error.CertificateIssuerMismatch => return error.CertificateIssuerMismatch,
            error.CertificateNotYetValid => return error.CertificateNotYetValid,
            error.CertificateSignatureInvalid => return error.CertificateSignatureInvalid,
            error.TlsCertificateNotVerified => return error.TlsCertificateNotVerified,
            error.TlsAlert => return error.TlsAlert,
            error.TlsDecodeError => return error.TlsDecodeError,
            else => return error.TlsInitializationFailed,
        };
        return self;
    }

    pub fn destroy(self: *Connection, allocator: Allocator) void {
        // In truncation-tolerant mode there is no closeNotify contract;
        // attempting the write against a vanished peer only risks RST noise.
        if (!self.allowTruncation) {
            self.client.end() catch {};
            // end() only stages the close_notify ciphertext in the stream
            // writer's buffer; flush it to the socket or the peer never
            // sees it and may block waiting for the shutdown alert.
            self.streamWriter.interface.flush() catch {};
        }
        allocator.free(self.bufStreamWriter);
        allocator.free(self.bufStreamReader);
        allocator.free(self.bufTlsRead);
        allocator.free(self.bufPlainWrite);
        allocator.destroy(self);
    }

    /// Plaintext write; encrypts, then pushes ciphertext to the socket.
    pub fn writeAll(self: *Connection, bytes: []const u8) WriteError!void {
        self.client.writer.writeAll(bytes) catch return error.WriteFailed;
        self.client.writer.flush() catch return error.WriteFailed;
        // The TLS writer drains into the stream writer's own ciphertext
        // buffer; that one needs its own flush to reach the wire.
        self.streamWriter.interface.flush() catch return error.WriteFailed;
    }

    /// Plaintext read; returns 0 on clean TLS EOF (closeNotify) or, when
    /// truncation-tolerant, on raw FIN.
    ///
    /// This is a SHORT read: it returns once one TLS record has been
    /// decrypted (or straight from already-decrypted buffered plaintext)
    /// instead of trying to fill `buffer`. `Reader.readSliceShort` must
    /// not be used here: it loops until the destination is full or the
    /// stream ends, which blocks indefinitely on keep-alive / SSE
    /// connections where the peer sends a short response and holds the
    /// socket open. The `tls.Client` reader vtable ignores the output
    /// slices, decrypts into `Reader.buffer`, and reports 0 bytes
    /// written, so drain any buffered plaintext first and otherwise pull
    /// a single record via `readVec`. A `readVec` that returns 0 with
    /// nothing buffered means a non-data record (handshake flight,
    /// partial record) was consumed; loop for the next one.
    pub fn read(self: *Connection, buffer: []u8) ReadError!usize {
        if (buffer.len == 0) return 0;
        if (self.client.eof()) return 0;
        const r = &self.client.reader;
        while (r.bufferedLen() == 0) {
            var data: [1][]u8 = .{buffer};
            const n = r.readVec(&data) catch |err| switch (err) {
                error.EndOfStream => return 0,
                error.ReadFailed => return error.ReadFailed,
            };
            if (n > 0) return n;
            if (self.client.eof()) return 0;
        }
        const buffered = r.buffered();
        const copy_len = @min(buffer.len, buffered.len);
        @memcpy(buffer[0..copy_len], buffered[0..copy_len]);
        r.toss(copy_len);
        return copy_len;
    }
};

/// True for IPv4/IPv6 literals (no SNI per RFC 6066 Section 3).
pub fn isIpLiteral(host: []const u8) bool {
    // Strip brackets for "[::1]" style literals.
    var h = host;
    if (h.len >= 2 and h[0] == '[' and h[h.len - 1] == ']') h = h[1 .. h.len - 1];
    // Strip zone id ("fe80::1%eth0").
    if (std.mem.indexOfScalar(u8, h, '%')) |zi| h = h[0..zi];
    if (std.Io.net.IpAddress.parseLiteral(h)) |_| {
        return true;
    } else |_| {
        return false;
    }
}
