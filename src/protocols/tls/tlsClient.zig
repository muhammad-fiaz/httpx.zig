//! TLS 1.3 client over TCP with ALPN + chain verification (RFC 8446).
//!
//! Public entry point: `Client` (see below). It owns allocator, IO,
//! configuration, parsed trust and client identity for its lifetime and
//! hands out `Connection` values borrowing the peer socket.
//! The handshake engine, records and crypto stay internal to this file
//! (plus the shared `engine`, `handshake` and `record` modules).
//!
//! Thread-safety: a `Client` is safe for concurrent `connect` calls.
//! Trust and identity state is immutable after `init`; every handshake
//! uses strictly per-connection state. One connection = one `Connection`,
//! not shared.

const std = @import("std");
const Allocator = std.mem.Allocator;

const engineMod = @import("tlsEngine.zig");
const handshakeMod = @import("tlsHandshake.zig");
const recordMod = @import("tlsRecord.zig");
const alpnMod = @import("alpn.zig");
const certMod = @import("certificate.zig");
const keyMod = @import("tlsKey.zig");
const verifyMod = @import("certificateVerification.zig");
const trustStoreMod = @import("trustStore.zig");
const clockMod = @import("../../common/clock.zig");
const addressMod = @import("../../net/address.zig");
const tcp = @import("../../sockets/tcp.zig");
const serverMod = @import("tlsServer.zig");
const transportMod = @import("tlsTransport.zig");
const sessionMod = @import("tlsSession.zig");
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

// Errors

pub const Error = error{
    TlsHandshakeFailed,
    TlsRecordError,
    CertificateUntrusted,
    CertificateHostMismatch,
    CertificateExpired,
    AlpnNegotiationFailed,
    IoError,
    OutOfMemory,
    BufferTooSmall,
    MissingCertificate,
    /// The server requested a client certificate but none is configured.
    ClientCertificateRequired,
    SequenceOverflow,
    RecordTooLarge,
    InvalidKeyLength,
    InvalidIvLength,
};

// TLS client connection (post-handshake)

/// Completed native TLS client connection (application data phase).
/// Implementation detail behind `Client.Connection`: borrow the socket,
/// own the buffers/keys/session state. Never shared between connections.
const NativeConnection = struct {
    socket: *tcp.Socket,
    allocator: Allocator,
    io: std.Io,

    /// Negotiated ALPN protocol, if the server selected one we offered.
    alpn: ?alpnMod.Protocol = null,

    /// Application traffic keys for encrypt/decrypt.
    appKeys: engineMod.DerivedKeys,

    /// Cipher suite negotiated for this connection (binds NST tickets).
    suite: std.crypto.tls.CipherSuite = .AES_128_GCM_SHA256,

    /// True when this connection resumed via PSK (abbreviated flight).
    resumed: bool = false,

    /// Resumption master secret for deriving NST-based PSKs. Present
    /// exactly when the handshake completed; consumed by ticket capture.
    resumptionMaster: ?[32]u8 = null,

    /// Capture post-handshake NewSessionTicket messages into
    /// `pendingSession` (see `takeCapturedSession`).
    captureSession: bool = false,
    /// Owned host binding for captured sessions (null unless capturing).
    sessionHost: ?[]u8 = null,
    /// Latest captured session, replaced by each subsequent ticket.
    /// Owned; transfer with `takeCapturedSession`.
    pendingSession: ?sessionMod.ClientSession = null,

    /// Bounded reassembly of post-handshake messages fragmented across records.
    postHandshake: handshakeMod.MessageReassembler,

    /// Sequence numbers for application records.
    txSeq: u64 = 0,
    rxSeq: u64 = 0,

    /// Write buffer for outgoing encrypted records.
    writeBuf: []u8,

    /// Read buffer for incoming encrypted records.
    readBuf: []u8,

    /// Leftover plaintext from a previous read (partial record).
    leftoverBuf: [recordMod.maxRecordPlaintext + 1]u8 = undefined,
    leftoverLen: usize = 0,
    leftover: []const u8 = &.{},

    pub fn deinit(self: *NativeConnection) void {
        if (self.pendingSession) |*s| {
            s.deinit(self.allocator);
            self.pendingSession = null;
        }
        if (self.sessionHost) |h| {
            self.allocator.free(h);
            self.sessionHost = null;
        }
        if (self.resumptionMaster) |*m| std.crypto.secureZero(u8, m);
        self.appKeys.zero();
        self.postHandshake.deinit();
        self.allocator.free(self.writeBuf);
        self.allocator.free(self.readBuf);
    }

    /// Takes ownership of the latest captured resumption session, if any.
    /// Returns null when capture is disabled or no ticket arrived yet.
    /// Caller owns the result and must `deinit` it with an allocator.
    pub fn takeCapturedSession(self: *NativeConnection) ?sessionMod.ClientSession {
        const s = self.pendingSession orelse return null;
        self.pendingSession = null;
        return s;
    }

    /// Encrypt and send application data.
    pub fn writeAll(self: *NativeConnection, plaintext: []const u8) Error!void {
        var offset: usize = 0;
        while (offset < plaintext.len) {
            const chunkLen = @min(plaintext.len - offset, recordMod.maxRecordPlaintext);
            const encoded = try recordMod.encodeRecord(
                .application_data,
                plaintext[offset..][0..chunkLen],
                self.txSeq,
                self.appKeys.clientKeySlice(),
                &self.appKeys.clientIv,
                self.appKeys.cipher,
            );
            self.socket.writeAll(encoded.bytes[0..encoded.len]) catch return error.IoError;
            if (self.txSeq == std.math.maxInt(u64)) return error.SequenceOverflow;
            self.txSeq += 1;
            offset += chunkLen;
        }
    }

    /// Read and decrypt one record worth of application data.
    ///
    /// Post-handshake NewSessionTicket and KeyUpdate records are consumed
    /// transparently; tickets are stored when capture is enabled (RFC 8446
    /// Section 4.6.1). Encrypted alerts are handled here too: close_notify
    /// reads as EOF, fatal alerts fail. Unsupported post-handshake handshake
    /// messages fail loudly instead of leaking handshake plaintext as
    /// application data.
    pub fn read(self: *NativeConnection, buf: []u8) Error!usize {
        if (self.leftoverLen > 0) {
            const n = @min(self.leftoverLen, buf.len);
            @memcpy(buf[0..n], self.leftoverBuf[0..n]);
            const remain = self.leftoverLen - n;
            if (remain > 0) std.mem.copyForwards(u8, self.leftoverBuf[0..remain], self.leftoverBuf[n..][0..remain]);
            self.leftoverLen = remain;
            self.leftover = self.leftoverBuf[0..self.leftoverLen];
            return n;
        }

        while (true) {
            var hdrBuf: [5]u8 = undefined;
            var totalRead: usize = 0;
            while (totalRead < 5) {
                const n = self.socket.read(hdrBuf[totalRead..]) catch return error.IoError;
                if (n == 0) {
                    // A clean FIN at a record boundary is EOF. A FIN in the
                    // middle of a record is a truncation attack.
                    if (totalRead == 0) {
                        if (self.postHandshake.buffer.items.len != 0) return error.TlsRecordError;
                        return 0;
                    }
                    return error.TlsRecordError;
                }
                totalRead += n;
            }
            if (hdrBuf[1] != 0x03 or hdrBuf[2] != 0x03) return error.TlsRecordError;

            const recordLen: usize = (@as(usize, hdrBuf[3]) << 8) | hdrBuf[4];
            const tagLen = self.appKeys.cipher.tagLen();
            if (recordLen == 0 or
                recordLen > recordMod.maxRecordPlaintext + 1 + tagLen)
            {
                return error.TlsRecordError;
            }

            var wireBuf: [recordMod.maxRecordWire]u8 = undefined;
            @memcpy(wireBuf[0..5], &hdrBuf);
            totalRead = 0;
            while (totalRead < recordLen) {
                const n = self.socket.read(wireBuf[5 + totalRead ..][0 .. recordLen - totalRead]) catch return error.IoError;
                if (n == 0) return error.TlsRecordError;
                totalRead += n;
            }

            const contentTypeByte = wireBuf[0];
            if (contentTypeByte == @backingInt(recordMod.ContentType.change_cipher_spec)) {
                // Middlebox-compatibility CCS (RFC 8446 Section 5.4).
                if (recordLen != 1 or wireBuf[5] != 0x01) return error.TlsRecordError;
                continue;
            }
            if (contentTypeByte != @backingInt(recordMod.ContentType.application_data) or
                recordLen < tagLen)
            {
                return error.TlsRecordError;
            }

            var decryptBuf: [recordMod.maxRecordPlaintext + 1]u8 = undefined;
            const result = recordMod.decodeRecord(
                wireBuf[0..][0 .. 5 + recordLen],
                &decryptBuf,
                self.rxSeq,
                self.appKeys.serverKeySlice(),
                &self.appKeys.serverIv,
                self.appKeys.cipher,
            ) catch return error.TlsRecordError;
            if (self.rxSeq == std.math.maxInt(u64)) return error.SequenceOverflow;
            self.rxSeq += 1;

            switch (result.contentType) {
                .application_data => {},
                .handshake => {
                    try self.processPostHandshakeRecord(result.plaintext, result.plaintext.len);
                    continue;
                },
                .alert => {
                    if (result.plaintext.len != 2) return error.TlsRecordError;
                    const alert = handshakeMod.Alert.decode(.{ result.plaintext[0], result.plaintext[1] });
                    if (alert.description == .closeNotify) return 0;
                    return error.TlsRecordError;
                },
                .change_cipher_spec => continue,
                else => return error.TlsRecordError,
            }

            const n = @min(result.plaintext.len, buf.len);
            @memcpy(buf[0..n], result.plaintext[0..n]);
            if (n < result.plaintext.len) {
                const rest = result.plaintext[n..];
                @memcpy(self.leftoverBuf[0..rest.len], rest);
                self.leftoverLen = rest.len;
                self.leftover = self.leftoverBuf[0..self.leftoverLen];
            } else {
                self.leftoverLen = 0;
                self.leftover = &.{};
            }
            return n;
        }
    }

    fn processPostHandshakeRecord(self: *NativeConnection, plaintext: []const u8, recordPlaintextLen: usize) Error!void {
        const bufferedBeforeRecord = self.postHandshake.buffer.items.len;
        self.postHandshake.append(plaintext) catch return error.TlsRecordError;
        var consumedMessages: usize = 0;
        while (true) {
            const maybe_msg = self.postHandshake.next() catch return error.TlsRecordError;
            const msg = maybe_msg orelse return;
            defer self.allocator.free(msg.body);
            consumedMessages += 4 + msg.body.len;
            const currentRecordBytesConsumed = consumedMessages -| bufferedBeforeRecord;
            const hasTrailingBytesInRecord = currentRecordBytesConsumed < recordPlaintextLen;
            switch (msg.msgType) {
                .new_session_ticket => if (self.captureSession) try self.captureTicket(msg.body) else {
                    _ = handshakeMod.NewSessionTicket.decode(msg.body) catch return error.TlsRecordError;
                },
                .key_update => {
                    const update = handshakeMod.KeyUpdate.decode(msg.body) catch return error.TlsRecordError;
                    // RFC 8446 Section 4.6.3: KeyUpdate must be the last
                    // message in its record.
                    if (hasTrailingBytesInRecord) return error.TlsRecordError;
                    self.appKeys.advanceServerReceiveKeys();
                    self.rxSeq = 0;
                    if (update.requestUpdate) try self.sendKeyUpdate();
                },
                else => return error.TlsRecordError,
            }
        }
    }

    fn captureTicket(self: *NativeConnection, body: []const u8) Error!void {
        const master = self.resumptionMaster orelse return error.TlsRecordError;
        const host = self.sessionHost orelse return error.TlsRecordError;
        const nst = handshakeMod.NewSessionTicket.decode(body) catch return error.TlsRecordError;
        const nowMs: u64 = @intCast(clockMod.millisNow(self.io));
        var fresh = sessionMod.clientSessionFromTicketWithAlpn(
            self.allocator,
            nst,
            master,
            self.suite,
            host,
            if (self.alpn) |p| p.wireName() else null,
            nowMs,
        ) catch return error.TlsRecordError;
        errdefer fresh.deinit(self.allocator);
        if (self.pendingSession) |*old| old.deinit(self.allocator);
        self.pendingSession = fresh;
    }

    fn sendKeyUpdate(self: *NativeConnection) Error!void {
        if (self.appKeys.clientEpoch >= engineMod.DerivedKeys.MAX_SEND_EPOCH) return error.SequenceOverflow;
        var message: [5]u8 = undefined;
        (handshakeMod.KeyUpdate{}).encode(&message);
        const encoded = recordMod.encodeRecord(
            .handshake,
            &message,
            self.txSeq,
            self.appKeys.clientKeySlice(),
            &self.appKeys.clientIv,
            self.appKeys.cipher,
        ) catch return error.TlsRecordError;
        self.socket.writeAll(encoded.bytes[0..encoded.len]) catch return error.IoError;
        if (!self.appKeys.updateClientTrafficKeys()) return error.SequenceOverflow;
        self.txSeq = 0;
    }
};

/// TLS client owner: allocator, IO, configuration, parsed trust and
/// client identity, retained for the client's lifetime.
///
/// Trust (system CAs and/or `caPem`) and the mTLS identity are parsed
/// once here — never per handshake. Safe for concurrent `connect`:
/// shared state is immutable after `init`; every handshake allocates
/// strictly per-connection state.
pub const Client = struct {
    /// Which TLS-over-TCP transport a `Client` handshake uses.
    pub const Transport = enum {
        /// Standard-library TLS (no client certificates, no resumption).
        std,
        /// Native engine: ALPN, mTLS, resumption, HelloRetryRequest.
        native,
        /// Native when the handshake needs it (client identity, resumption
        /// offer, or h2 in the ALPN offer), standard otherwise. Preserves the
        /// historical routing exactly.
        auto,
    };

    /// Client-side TLS configuration. `. {}` is a safe default: system
    /// trust, `h2`+`http/1.1` ALPN, no client identity. All slices are
    /// borrowed and must outlive the client.
    pub const ConfigSchema = z.objectOf(.{
        .verify = z.withDefault(z.enumType(transportMod.VerifyMode, .{}), .caBundle),
        .caPem = z.optional(z.string(.{ .min = 1 })),
        .clientCertPem = z.optional(z.string(.{ .min = 1 })),
        .clientKeyPem = z.optional(z.string(.{ .min = 1 })),
        .alpn = z.withDefault(z.array(z.enumType(alpnMod.Protocol, .{}), .{}), &.{ .h2, .@"http/1.1" }),
        .transport = z.withDefault(z.enumType(Transport, .{}), .auto),
    }, .{});
    pub const Config = ConfigSchema.Value;

    /// Per-connection overrides. Every field is optional: null inherits the
    /// corresponding `Config` value (explicit values win per field only).
    pub const ConnectOptionsSchema = z.objectOf(.{
        .verify = z.optional(z.enumType(transportMod.VerifyMode, .{})),
        .caPem = z.optional(z.string(.{ .min = 1 })),
        .caBundle = z.optional(typedSchema(*std.crypto.Certificate.Bundle)),
        .caBundleLock = z.optional(typedSchema(*std.Io.RwLock)),
        .clientCertPem = z.optional(z.string(.{ .min = 1 })),
        .clientKeyPem = z.optional(z.string(.{ .min = 1 })),
        .alpn = z.optional(z.array(z.enumType(alpnMod.Protocol, .{}), .{})),
        .transport = z.optional(z.enumType(Transport, .{})),
        .session = z.optional(typedSchema(*const sessionMod.ClientSession)),
        .captureSession = z.withDefault(z.boolean(.{}), false),
        .allowTruncation = z.withDefault(z.boolean(.{}), false),
    }, .{});
    pub const ConnectOptions = ConnectOptionsSchema.Value;
    allocator: Allocator,
    io: std.Io,
    config: Config,
    /// Parsed trust (null when verify == .none). Borrowed by handshakes;
    /// never mutated after init.
    trust: ?trustStoreMod.TrustStore = null,
    /// Parsed mTLS identity, present exactly when both identity PEMs
    /// were configured.
    identityChain: ?certMod.CertificateChain = null,
    identityKeyDer: ?[]u8 = null,

    pub fn init(allocator: Allocator, io: std.Io, config: Config) !Client {
        var self = Client{
            .allocator = allocator,
            .io = io,
            .config = config,
        };
        errdefer self.deinit();
        if (config.verify != .none) {
            var store = trustStoreMod.TrustStore.init(allocator, io);
            errdefer store.deinit();
            if (config.verify == .selfSigned) store.mode = .selfSigned;
            if (config.caPem) |pem| {
                try store.addCertPem(pem);
            } else if (config.verify == .caBundle) {
                try store.loadSystemTrust();
            }
            self.trust = store;
        }
        if (config.clientCertPem != null and config.clientKeyPem != null) {
            var chain = try certMod.parseCertificateChainPem(allocator, config.clientCertPem.?);
            errdefer chain.deinit();
            // Fail fast on structurally invalid identity (mirrors the
            // server CA validation strictness).
            if (chain.count() == 0) return error.InvalidCertificate;
            for (chain.certs) |der| {
                if (!certMod.checkDerStructure(der)) return error.InvalidCertificate;
            }
            const parsedKey = try keyMod.parsePrivateKeyPem(allocator, config.clientKeyPem.?);
            self.identityChain = chain;
            self.identityKeyDer = parsedKey.der;
        }
        return self;
    }

    pub fn deinit(self: *Client) void {
        if (self.identityKeyDer) |k| {
            std.crypto.secureZero(u8, k);
            self.allocator.free(k);
            self.identityKeyDer = null;
        }
        if (self.identityChain) |*c| {
            c.deinit();
            self.identityChain = null;
        }
        if (self.trust) |*store| {
            store.deinit();
            self.trust = null;
        }
        self.* = undefined;
    }

    /// Established TLS connection over a borrowed socket. The socket stays
    /// owned (and closed) by the caller; `deinit` releases TLS state only.
    pub const Connection = struct {
        allocator: Allocator,
        socket: *tcp.Socket,
        backend: Backend,

        pub const Backend = union(enum) {
            std: *transportMod.Connection,
            native: NativeConnection,
        };

        pub fn read(self: *Connection, buf: []u8) !usize {
            return switch (self.backend) {
                .std => |t| t.read(buf) catch return error.ReadFailed,
                .native => |*t| try t.read(buf),
            };
        }

        pub fn writeAll(self: *Connection, bytes: []const u8) !void {
            return switch (self.backend) {
                .std => |t| t.writeAll(bytes) catch return error.WriteFailed,
                .native => |*t| try t.writeAll(bytes),
            };
        }

        /// Releases the connection, including its socket. After this
        /// returns, neither the connection nor the socket passed to
        /// `connect` may be used or closed again.
        pub fn deinit(self: *Connection) void {
            switch (self.backend) {
                // destroy frees state and closes the handle internally.
                .std => |t| t.destroy(self.allocator),
                .native => |*t| {
                    t.deinit();
                    self.socket.close();
                },
            }
        }

        /// Negotiated ALPN protocol, if any.
        pub fn alpn(self: *const Connection) ?alpnMod.Protocol {
            return switch (self.backend) {
                // The standard transport does not negotiate ALPN.
                .std => null,
                .native => |*t| t.alpn,
            };
        }

        /// True when this connection resumed via PSK (abbreviated flight).
        pub fn resumed(self: *const Connection) bool {
            return switch (self.backend) {
                .std => false,
                .native => |*t| t.resumed,
            };
        }

        /// Takes ownership of the latest captured resumption session, if
        /// session capture was enabled and a ticket arrived. Null on the
        /// standard transport. Caller must `deinit` the result.
        pub fn takeCapturedSession(self: *Connection) ?sessionMod.ClientSession {
            return switch (self.backend) {
                .std => null,
                .native => |*t| t.takeCapturedSession(),
            };
        }
    };

    /// Connects TLS to `host` over an already-connected TCP socket:
    /// SNI (DNS names only), ALPN offer, optional PSK resumption offer,
    /// HelloRetryRequest retry, chain + hostname verification (skipped on
    /// abbreviated resumption, where the binder authenticates), Finished
    /// exchange. Returns an owned `Connection` borrowing `socket`.
    pub fn connect(self: *Client, socket: *tcp.Socket, host: []const u8, opts: ConnectOptions) !Connection {
        const a = self.allocator;
        var temporaryStandardTrust: ?trustStoreMod.TrustStore = null;
        defer if (temporaryStandardTrust) |*store| store.deinit();
        const verify = opts.verify orelse self.config.verify;
        const caPem = opts.caPem orelse self.config.caPem;
        const alpnList = opts.alpn orelse self.config.alpn;
        const wantedTransport = opts.transport orelse self.config.transport;

        // Resolve the mTLS identity: the owner's parsed identity when the
        // effective pair matches it, otherwise a per-handshake parse.
        var tempChain: ?certMod.CertificateChain = null;
        defer if (tempChain) |*c| c.deinit();
        var tempKey: ?[]u8 = null;
        defer if (tempKey) |k| {
            std.crypto.secureZero(u8, k);
            a.free(k);
        };
        const effCertPem = opts.clientCertPem orelse self.config.clientCertPem;
        const effKeyPem = opts.clientKeyPem orelse self.config.clientKeyPem;
        var idChain: ?*const certMod.CertificateChain = null;
        var idKeyDer: ?[]const u8 = null;
        if (effCertPem != null and effKeyPem != null) {
            if (self.identityChain != null and pemEqual(effCertPem, self.config.clientCertPem) and pemEqual(effKeyPem, self.config.clientKeyPem)) {
                idChain = &self.identityChain.?;
                idKeyDer = self.identityKeyDer.?;
            } else {
                tempChain = try certMod.parseCertificateChainPem(a, effCertPem.?);
                const parsedKey = try keyMod.parsePrivateKeyPem(a, effKeyPem.?);
                tempKey = parsedKey.der;
                idChain = &tempChain.?;
                idKeyDer = tempKey.?;
            }
        }

        // Transport selection: `.native` handles mTLS, PSK resumption, ALPN h2,
        // and IP-literal SAN verification (std.crypto.tls.Client does not
        // verify IP SANs).
        const useNative = switch (wantedTransport) {
            .native => true,
            .std => verify != .none and transportMod.isIpLiteral(host),
            .auto => idChain != null or opts.session != null or alpnContainsH2(alpnList) or (verify != .none and transportMod.isIpLiteral(host)),
        };
        if (!useNative) {
            // The standard transport needs an AFD-backed stream socket;
            // winsock-variant sockets cannot provide a handle (fail loudly,
            // never crash in netSocketHandle).
            if (socket.inner != .stream) return error.TlsInitializationFailed;
            var bundle = opts.caBundle;
            var bundleLock = opts.caBundleLock;
            if (verify == .caBundle and bundle == null) {
                if (verify == self.config.verify and pemEqual(caPem, self.config.caPem)) {
                    if (self.trust) |*store| {
                        bundle = &store.bundle;
                        bundleLock = &store.lock;
                    }
                }
                if (bundle == null) {
                    temporaryStandardTrust = trustStoreMod.TrustStore.init(a, self.io);
                    if (caPem) |pem| {
                        try temporaryStandardTrust.?.addCertPem(pem);
                    } else {
                        try temporaryStandardTrust.?.loadSystemTrust();
                    }
                    bundle = &temporaryStandardTrust.?.bundle;
                    bundleLock = &temporaryStandardTrust.?.lock;
                }
            }
            const stdConn = try transportMod.Connection.init(a, .{
                .socketHandle = socket.netSocketHandle(),
                .host = host,
                .verify = verify,
                .caBundle = bundle,
                .caBundleLock = bundleLock,
                .allowTruncation = opts.allowTruncation,
                .io = self.io,
            });
            return .{ .allocator = a, .socket = socket, .backend = .{ .std = stdConn } };
        }
        var native = try self.connectNative(socket, host, verify, caPem, alpnList, opts.session, opts.captureSession, idChain, idKeyDer);
        errdefer native.deinit();
        return .{ .allocator = a, .socket = socket, .backend = .{ .native = native } };
    }

    fn pemEqual(a: ?[]const u8, b: ?[]const u8) bool {
        if (a == null or b == null) return a == null and b == null;
        return a.?.ptr == b.?.ptr and a.?.len == b.?.len;
    }

    fn alpnContainsH2(list: []const alpnMod.Protocol) bool {
        for (list) |p| {
            if (p == .h2) return true;
        }
        return false;
    }

    /// Builds CH1 (or CH2 after HelloRetryRequest): a resumption offer
    /// when a usable session is configured, else a plain full-handshake
    /// hello. Owned slice; caller frees.
    fn produceHello(
        engine: *engineMod.Engine,
        alpnWire: []const []const u8,
        sni: ?[]const u8,
        session: ?*const sessionMod.ClientSession,
        nowMs: u64,
    ) ![]u8 {
        if (session) |s| {
            return engine.produceClientHelloResumption(alpnWire, &.{}, sni, s, nowMs, null);
        }
        return engine.produceClientHello(alpnWire, &.{}, sni, null);
    }

    /// Performs the TLS 1.3 client handshake against `host` over an
    /// already-connected TCP socket: SNI (DNS names only), ALPN offer,
    /// optional PSK resumption offer, HelloRetryRequest retry, chain +
    /// hostname verification (skipped on abbreviated resumption, where
    /// the binder authenticates), Finished exchange.
    fn connectNative(
        self: *Client,
        socket: *tcp.Socket,
        host: []const u8,
        verify: transportMod.VerifyMode,
        caPem: ?[]const u8,
        alpnList: []const alpnMod.Protocol,
        session: ?*const sessionMod.ClientSession,
        captureSession: bool,
        idChain: ?*const certMod.CertificateChain,
        idKeyDer: ?[]const u8,
    ) !NativeConnection {
        const a = self.allocator;

        var engine = engineMod.Engine.init(a, self.io, .{ .role = .client });
        defer engine.deinit();

        // SNI only for DNS names; IP literals carry none.
        const sni: ?[]const u8 = if (addressMod.Address.parseIp(host)) |_| null else |_| host;
        const nowMs: u64 = @intCast(clockMod.millisNow(self.io));

        // ALPN protocols as wire strings (static storage, no allocation).
        var alpnWireBuf: [8][]const u8 = undefined;
        var alpnWireLen: usize = 0;
        for (alpnList) |p| {
            if (alpnWireLen >= alpnWireBuf.len) break;
            alpnWireBuf[alpnWireLen] = p.wireName();
            alpnWireLen += 1;
        }
        const alpnWire = alpnWireBuf[0..alpnWireLen];

        // A configured session is offered only when usable for this host
        // right now (host binding + freshness); otherwise a full
        // handshake proceeds exactly as before.
        const offerSession: ?*const sessionMod.ClientSession = blk: {
            const s = session orelse break :blk null;
            if (!s.isUsable(host, nowMs)) break :blk null;
            if (!sessionMod.suiteSupportsResumption(s.suite)) break :blk null;
            break :blk s;
        };

        const ch = try produceHello(&engine, alpnWire, sni, offerSession, nowMs);
        defer a.free(ch);
        try writePlaintextHandshakeRecord(socket, ch);

        // ServerHello arrives as one plaintext record. A HelloRetryRequest
        // (at most one — the engine aborts a second) restarts the hello
        // with a fresh share; the PSK offer, if any, is re-sent on CH2.
        const shMsg = try readPlaintextRecord(a, socket);
        defer a.free(shMsg);
        try engine.processServerHello(shMsg);
        if (engine.hrrPendingGroup != null) {
            engine.hrrPendingGroup = null;
            const ch2 = try produceHello(&engine, alpnWire, sni, offerSession, nowMs);
            defer a.free(ch2);
            try writePlaintextHandshakeRecord(socket, ch2);
            const sh2Msg = try readPlaintextRecord(a, socket);
            defer a.free(sh2Msg);
            try engine.processServerHello(sh2Msg);
            if (engine.hrrPendingGroup != null) return error.TlsHandshakeFailed;
        }

        // Remaining flight arrives encrypted; reassemble handshake messages.
        // The server Certificate DERs are retained for chain verification.
        // A CertificateRequest (if sent) only sets a flag here: the client
        // flight goes out after the server Finished, in one place below.
        var hsBuf = std.ArrayList(u8).empty;
        defer hsBuf.deinit(a);
        var certDers = std.ArrayList([]const u8).empty;
        defer {
            for (certDers.items) |d| a.free(d);
            certDers.deinit(a);
        }
        var hsRx: u64 = 0;
        var hsTx: u64 = 0;
        var sawFin = false;
        var sawCr = false;
        while (!sawFin) {
            try readHandshakeRecord(socket, engine.hsKeys orelse return error.TlsHandshakeFailed, &hsRx, &hsBuf, a);
            while (true) {
                if (hsBuf.items.len < 4) break;
                const t = hsBuf.items[0];
                const blen: usize = (@as(usize, hsBuf.items[1]) << 16) | (@as(usize, hsBuf.items[2]) << 8) | hsBuf.items[3];
                if (hsBuf.items.len < 4 + blen) break;
                const msg = hsBuf.items[0 .. 4 + blen];
                const ee = @backingInt(handshakeMod.HandshakeType.encrypted_extensions);
                const cr = @backingInt(handshakeMod.HandshakeType.certificate_request);
                const cert = @backingInt(handshakeMod.HandshakeType.certificate);
                const cv = @backingInt(handshakeMod.HandshakeType.certificate_verify);
                const fin = @backingInt(handshakeMod.HandshakeType.finished);
                if (t == ee) {
                    try engine.processEncryptedExtensions(msg);
                } else if (t == cr) {
                    try engine.processCertificateRequest(msg);
                    sawCr = true;
                } else if (t == cert) {
                    // Feeds the transcript AND returns the DERs (single
                    // parse); chain verification happens below.
                    var presented = try engine.processClientCertificate(msg);
                    defer presented.deinit();
                    for (presented.ders) |d| {
                        try certDers.append(a, try a.dupe(u8, d));
                    }
                } else if (t == cv) {
                    // Full verification (decode + leaf signature + feed):
                    // the decode-only path would leave the transcript
                    // unbound to the server key.
                    if (certDers.items.len == 0) return error.TlsHandshakeFailed;
                    try engine.processServerCertificateVerify(msg, certDers.items[0]);
                } else if (t == fin) {
                    try engine.processFinished(msg);
                    sawFin = true;
                } else return error.TlsHandshakeFailed;
                const rest = hsBuf.items.len - (4 + blen);
                std.mem.copyForwards(u8, hsBuf.items[0..rest], hsBuf.items[4 + blen ..]);
                hsBuf.items.len = rest;
            }
        }

        // Abbreviated (PSK-resumed) flights carry no Certificate: the
        // binder already authenticated the handshake, so chain
        // verification is skipped exactly when the server selected our
        // PSK. Anything else without a certificate fails loudly below.
        const resumed = engine.resumptionPsk != null;
        if (!resumed) {
            try self.verifyServerChain(verify, caPem, host, certDers.items);
        } else if (certDers.items.len != 0) {
            return error.TlsHandshakeFailed;
        }

        // Mutual TLS: answer a CertificateRequest before our Finished so
        // the transcript order is Cert/CV/Fin (RFC 8446 Section 4.3.1).
        if (sawCr) {
            const chain = (idChain orelse return error.ClientCertificateRequired).*;
            const keyDer = idKeyDer orelse return error.ClientCertificateRequired;
            var ours = std.ArrayList([]const u8).empty;
            defer ours.deinit(a);
            var ci: usize = 0;
            while (chain.get(ci)) |c| : (ci += 1) {
                try ours.append(a, c.rawDer());
            }
            if (ours.items.len == 0) return error.TlsHandshakeFailed;
            const certMsg = try engine.produceClientCertificate(ours.items);
            defer a.free(certMsg);
            try writeHandshakeRecord(socket, engine.hsKeys orelse return error.TlsHandshakeFailed, &hsTx, certMsg);
            const cvMsg = try engine.produceClientCertificateVerify(keyDer);
            defer a.free(cvMsg);
            try writeHandshakeRecord(socket, engine.hsKeys orelse return error.TlsHandshakeFailed, &hsTx, cvMsg);
        }

        // Client Finished completes the handshake.
        const fin = try engine.produceClientFinished();
        defer a.free(fin);
        try writeHandshakeRecord(socket, engine.hsKeys orelse return error.TlsHandshakeFailed, &hsTx, fin);

        const apKeys = engine.apKeys orelse return error.TlsHandshakeFailed;
        const writeBuf = try a.alloc(u8, recordMod.maxRecordWire);
        errdefer a.free(writeBuf);
        const readBufApp = try a.alloc(u8, recordMod.maxRecordWire);
        errdefer a.free(readBufApp);

        // Resumption master for future NST-derived sessions. The client
        // Finished was just fed to the transcript, so this binds the
        // complete handshake exactly per RFC 8446 Section 7.5.
        const resumptionMaster = engine.deriveResumptionMaster() catch null;
        // Host binding for captured sessions (owned copy — the caller's
        // `host` slice is not retained).
        const hostCopy: ?[]u8 = if (captureSession)
            a.dupe(u8, host) catch null
        else
            null;
        errdefer if (hostCopy) |h| a.free(h);

        const alpn = try resolveNegotiatedAlpn(alpnList, engine.negotiatedAlpn);
        return .{
            .socket = socket,
            .allocator = a,
            .io = self.io,
            .alpn = alpn,
            .appKeys = apKeys,
            .suite = engine.selectedSuite,
            .resumed = resumed,
            .resumptionMaster = resumptionMaster,
            .captureSession = captureSession,
            .sessionHost = hostCopy,
            .postHandshake = handshakeMod.MessageReassembler.init(a),
            .writeBuf = writeBuf,
            .readBuf = readBufApp,
        };
    }

    /// Verifies the server certificate chain against the effective trust:
    /// the owner's parsed store when the effective (verify, caPem) pair
    /// matches what was configured, otherwise a per-handshake store built
    /// with exactly the historical policy (shared with the QUIC native
    /// client — see verify.zig).
    fn verifyServerChain(self: *Client, verify: transportMod.VerifyMode, caPem: ?[]const u8, host: []const u8, ders: []const []const u8) !void {
        const a = self.allocator;
        if (verify == .none) return;
        if (ders.len == 0) return error.MissingCertificate;
        if (pemEqual(caPem, self.config.caPem) and verify == self.config.verify) {
            if (self.trust) |*store| {
                return self.verifyChainWith(store, host, ders);
            }
        }
        // Fallback path: identical behavior to the historical per-handshake
        // verification (same errors, same order of checks).
        try verifyMod.verifyServerChain(a, self.io, verify, caPem, host, ders);
    }

    fn verifyChainWith(self: *Client, store: *trustStoreMod.TrustStore, host: []const u8, ders: []const []const u8) !void {
        const a = self.allocator;
        if (ders.len == 0) return error.MissingCertificate;
        const chain = certMod.CertificateChain{ .certs = ders, .allocator = a };
        const nowSec: i64 = @divFloor(clockMod.millisNow(self.io), 1000);
        verifyMod.verifyCertificateChain(chain, store, host, nowSec) catch |e| switch (e) {
            error.CertificateExpired => return error.CertificateExpired,
            error.CertificateHostMismatch, error.HostnameMismatch => return error.CertificateHostMismatch,
            error.CertificateUntrusted => return error.CertificateUntrusted,
            else => return error.TlsHandshakeFailed,
        };
    }

    fn writePlaintextHandshakeRecord(socket: *tcp.Socket, message: []const u8) !void {
        if (message.len > std.math.maxInt(u16)) return error.TlsHandshakeFailed;
        var header: [5]u8 = .{ 0x16, 0x03, 0x03, 0, 0 };
        std.mem.writeInt(u16, header[3..5], @intCast(message.len), .big);
        socket.writeAll(&header) catch return error.IoError;
        socket.writeAll(message) catch return error.IoError;
    }

    fn readPlaintextRecord(a: Allocator, socket: *tcp.Socket) ![]u8 {
        var hdr: [5]u8 = undefined;
        var have: usize = 0;
        while (have < 5) {
            const n = socket.read(hdr[have..]) catch return error.IoError;
            if (n == 0) return error.TlsHandshakeFailed;
            have += n;
        }
        if (hdr[0] != @backingInt(recordMod.ContentType.handshake)) return error.TlsHandshakeFailed;
        const len: usize = (@as(usize, hdr[3]) << 8) | hdr[4];
        if (len > recordMod.maxRecordPlaintext + 16) return error.TlsHandshakeFailed;
        const body = try a.alloc(u8, len);
        errdefer a.free(body);
        var got: usize = 0;
        while (got < len) {
            const n = socket.read(body[got..]) catch {
                a.free(body);
                return error.IoError;
            };
            if (n == 0) {
                a.free(body);
                return error.TlsHandshakeFailed;
            }
            got += n;
        }
        return body;
    }

    fn writeHandshakeRecord(socket: *tcp.Socket, hsKeys: engineMod.DerivedKeys, seq: *u64, message: []const u8) !void {
        const enc = recordMod.encodeRecord(
            .handshake,
            message,
            seq.*,
            hsKeys.clientKeySlice(),
            &hsKeys.clientIv,
            hsKeys.cipher,
        ) catch return error.TlsHandshakeFailed;
        seq.* += 1;
        socket.writeAll(enc.bytes[0..enc.len]) catch return error.IoError;
    }

    fn readHandshakeRecord(
        socket: *tcp.Socket,
        hsKeys: engineMod.DerivedKeys,
        rxSeq: *u64,
        out: *std.ArrayList(u8),
        a: Allocator,
    ) !void {
        while (true) {
            var hdr: [5]u8 = undefined;
            var have: usize = 0;
            while (have < 5) {
                const n = socket.read(hdr[have..]) catch return error.IoError;
                if (n == 0) return error.TlsHandshakeFailed;
                have += n;
            }
            if (hdr[0] == @backingInt(recordMod.ContentType.change_cipher_spec)) {
                const skipLen: usize = (@as(usize, hdr[3]) << 8) | hdr[4];
                var skipped: usize = 0;
                var tmp: [64]u8 = undefined;
                while (skipped < skipLen) {
                    const want = @min(tmp.len, skipLen - skipped);
                    const n = socket.read(tmp[0..want]) catch return error.IoError;
                    if (n == 0) return error.TlsHandshakeFailed;
                    skipped += n;
                }
                continue;
            }
            if (hdr[0] != @backingInt(recordMod.ContentType.application_data)) {
                return error.TlsHandshakeFailed;
            }
            const recLen: usize = (@as(usize, hdr[3]) << 8) | hdr[4];
            if (recLen < hsKeys.cipher.tagLen() or
                recLen > recordMod.maxRecordPlaintext + 1 + hsKeys.cipher.tagLen())
            {
                return error.TlsHandshakeFailed;
            }
            var wire: [recordMod.maxRecordWire]u8 = undefined;
            @memcpy(wire[0..5], &hdr);
            var got: usize = 0;
            while (got < recLen) {
                const n = socket.read(wire[5 + got ..][0 .. recLen - got]) catch return error.IoError;
                if (n == 0) return error.TlsHandshakeFailed;
                got += n;
            }
            var plainBuf: [recordMod.maxRecordPlaintext + 1]u8 = undefined;
            const dec = recordMod.decodeRecord(
                wire[0..][0 .. 5 + recLen],
                &plainBuf,
                rxSeq.*,
                hsKeys.serverKeySlice(),
                &hsKeys.serverIv,
                hsKeys.cipher,
            ) catch return error.TlsHandshakeFailed;
            rxSeq.* += 1;
            if (dec.contentType != .handshake) return error.TlsHandshakeFailed;
            try out.appendSlice(a, dec.plaintext);
            return;
        }
    }
};

const testCertPem = @embedFile("testdata/localhostCert.pem");
const testKeyPem = @embedFile("testdata/localhostKey.pem");

fn testServer(a: Allocator, io: std.Io) !serverMod.Server {
    return serverMod.Server.init(a, io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
    });
}

/// Validates the server's ALPN selection against what we actually offered.
/// RFC 7301 Section 3.1 requires the client to abort the handshake when the
/// selected protocol was not in its list; accepting it would let a hostile
/// server steer the client onto an unintended application protocol.
fn resolveNegotiatedAlpn(offered: []const alpnMod.Protocol, selectedWire: ?[]const u8) !?alpnMod.Protocol {
    const wire = selectedWire orelse return null;
    return alpnMod.validateClientSelection(offered, wire) orelse error.TlsHandshakeFailed;
}

test "client ALPN selection must match the offered list" {
    const offered = [_]alpnMod.Protocol{ .h2, .@"http/1.1" };
    try std.testing.expectEqual(alpnMod.Protocol.h2, (try resolveNegotiatedAlpn(&offered, "h2")).?);
    try std.testing.expectEqual(alpnMod.Protocol.@"http/1.1", (try resolveNegotiatedAlpn(&offered, "http/1.1")).?);
    // Server offered nothing: legal, caller falls back to HTTP/1.x.
    try std.testing.expect((try resolveNegotiatedAlpn(&offered, null)) == null);
    // Selecting an unoffered protocol is a handshake failure.
    try std.testing.expectError(error.TlsHandshakeFailed, resolveNegotiatedAlpn(&offered, "h3"));
    try std.testing.expectError(error.TlsHandshakeFailed, resolveNegotiatedAlpn(&offered, "spdy/3"));
}

test "tls resumption over loopback abbreviates the second handshake" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
        .ticketKeys = .{ .current = (@as([32]u8, @splat(0x5E))) },
    });
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server, out: *?anyerror) void {
            // Two sequential connections: full, then resumed.
            var resumedFlags: [2]bool = .{ false, false };
            for (0..2) |i| {
                var sock = lst.accept(io2) catch {
                    out.* = error.AcceptFailed;
                    return;
                };
                defer sock.close();
                var conn = srv.accept(&sock) catch |e| {
                    out.* = e;
                    return;
                };
                defer conn.deinit();
                resumedFlags[i] = conn.resumed;
                var buf: [16]u8 = undefined;
                const n = conn.read(&buf) catch |e| {
                    out.* = e;
                    return;
                };
                if (!std.mem.eql(u8, buf[0..n], "ping")) {
                    out.* = error.BadReply;
                    return;
                }
                conn.writeAll("pong") catch |e| {
                    out.* = e;
                    return;
                };
            }
            if (resumedFlags[0]) {
                out.* = error.UnexpectedResumption;
                return;
            }
            if (!resumedFlags[1]) {
                out.* = error.ResumptionMissing;
                return;
            }
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });

    // First connection: full handshake, capture the issued ticket while
    // reading application data (the NST arrives ahead of it).
    var sock1 = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock1.close();
    var cli1 = try Client.init(a, ctx.io, .{});
    defer cli1.deinit();
    var conn1 = try cli1.connect(&sock1, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = testCertPem,
        .captureSession = true,
    });
    defer conn1.deinit();
    try std.testing.expect(!conn1.resumed());
    try conn1.writeAll("ping");
    var buf1: [16]u8 = undefined;
    var got1: usize = 0;
    while (got1 < "pong".len) {
        const n = try conn1.read(buf1[got1..]);
        if (n == 0) break;
        got1 += n;
    }
    try std.testing.expectEqualStrings("pong", buf1[0..got1]);
    var session = conn1.takeCapturedSession() orelse return error.NoTicketCaptured;
    defer session.deinit(a);
    sock1.close();

    // Second connection: abbreviated handshake from the captured session.
    var sock2 = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock2.close();
    var cli2 = try Client.init(a, ctx.io, .{});
    defer cli2.deinit();
    var conn2 = try cli2.connect(&sock2, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = testCertPem,
        .session = &session,
    });
    defer conn2.deinit();
    try std.testing.expect(conn2.resumed());
    try conn2.writeAll("ping");
    var buf2: [16]u8 = undefined;
    var got2: usize = 0;
    while (got2 < "pong".len) {
        const n = try conn2.read(buf2[got2..]);
        if (n == 0) break;
        got2 += n;
    }
    try std.testing.expectEqualStrings("pong", buf2[0..got2]);
    sock2.close();

    th.join();
    try std.testing.expect(result == null);
}

test "post-handshake NewSessionTicket is discarded when capture is off" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    // Server issues a NewSessionTicket after the handshake (ticketKeys set);
    // the client declines to capture it. Without discarding the NST record,
    // the first application read would fail with error.TlsRecordError.
    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
        .ticketKeys = .{ .current = @as([32]u8, @splat(0x5E)) },
    });
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server, out: *?anyerror) void {
            var sock = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer sock.close();
            var conn = srv.accept(&sock) catch |e| {
                out.* = e;
                return;
            };
            defer conn.deinit();
            var buf: [16]u8 = undefined;
            const n = conn.read(&buf) catch |e| {
                out.* = e;
                return;
            };
            if (!std.mem.eql(u8, buf[0..n], "ping")) {
                out.* = error.BadReply;
                return;
            }
            conn.writeAll("pong") catch |e| {
                out.* = e;
                return;
            };
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock.close();
    var cli = try Client.init(a, ctx.io, .{});
    defer cli.deinit();
    var conn = try cli.connect(&sock, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = testCertPem,
        .captureSession = false,
    });
    defer conn.deinit();
    try conn.writeAll("ping");
    var buf: [16]u8 = undefined;
    var got: usize = 0;
    while (got < "pong".len) {
        const n = try conn.read(buf[got..]);
        if (n == 0) break;
        got += n;
    }
    try std.testing.expectEqualStrings("pong", buf[0..got]);
    try std.testing.expect(conn.takeCapturedSession() == null);
    sock.close();

    th.join();
    try std.testing.expect(result == null);
}

test "post-handshake KeyUpdate rotates keys in both directions over loopback" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
    });
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server, out: *?anyerror) void {
            var sock = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer sock.close();
            var conn = srv.accept(&sock) catch |e| {
                out.* = e;
                return;
            };
            defer conn.deinit();

            // Ask the client to update, then send with our new send keys.
            conn.sendKeyUpdate(true) catch |e| {
                out.* = e;
                return;
            };
            conn.writeAll("pong") catch |e| {
                out.* = e;
                return;
            };

            // The client's KeyUpdate answer is consumed transparently before
            // the application record encrypted under its new keys.
            var buf: [16]u8 = undefined;
            const n = conn.read(&buf) catch |e| {
                out.* = e;
                return;
            };
            if (!std.mem.eql(u8, buf[0..n], "ping")) {
                out.* = error.BadReply;
                return;
            }
            conn.writeAll("done") catch |e| {
                out.* = e;
                return;
            };
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock.close();
    var cli = try Client.init(a, ctx.io, .{});
    defer cli.deinit();
    var conn = try cli.connect(&sock, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = testCertPem,
    });
    defer conn.deinit();

    var pong: [16]u8 = undefined;
    var got: usize = 0;
    while (got < "pong".len) {
        const n = try conn.read(pong[got..]);
        if (n == 0) break;
        got += n;
    }
    try std.testing.expectEqualStrings("pong", pong[0..got]);

    try conn.writeAll("ping");
    var done: [16]u8 = undefined;
    got = 0;
    while (got < "done".len) {
        const n = try conn.read(done[got..]);
        if (n == 0) break;
        got += n;
    }
    try std.testing.expectEqualStrings("done", done[0..got]);
    sock.close();

    th.join();
    try std.testing.expect(result == null);
}

test "processPostHandshakeRecord handles coalesced tickets, last wins" {
    const a = std.testing.allocator;
    const first = handshakeMod.NewSessionTicket{
        .lifetimeSecs = 100,
        .ageAdd = 1,
        .nonce = &[_]u8{0xA1},
        .ticket = &(@as([8]u8, @splat(0x11))),
    };
    const second = handshakeMod.NewSessionTicket{
        .lifetimeSecs = 200,
        .ageAdd = 2,
        .nonce = &[_]u8{ 0xB2, 0xB3 },
        .ticket = &(@as([8]u8, @splat(0x22))),
    };
    const m1 = try first.encode(a);
    defer a.free(m1);
    const m2 = try second.encode(a);
    defer a.free(m2);

    // Two tickets concatenated in one record, as servers coalesce them
    // (issue #52: this used to fail with ProtocolViolation).
    var rec = std.ArrayList(u8).empty;
    defer rec.deinit(a);
    try rec.appendSlice(a, m1);
    try rec.appendSlice(a, m2);

    const writeBuf = try a.alloc(u8, 64);
    const readBuf = try a.alloc(u8, 64);
    var conn = NativeConnection{
        .socket = undefined,
        .allocator = a,
        .io = std.Io.Threaded.global_single_threaded.io(),
        .appKeys = undefined,
        .writeBuf = writeBuf,
        .readBuf = readBuf,
        .resumptionMaster = @as([32]u8, @splat(0x33)),
        .sessionHost = try a.dupe(u8, "example.com"),
        .captureSession = true,
        .postHandshake = handshakeMod.MessageReassembler.init(a),
    };
    defer conn.deinit();

    try conn.processPostHandshakeRecord(rec.items, rec.items.len);
    var sess = conn.takeCapturedSession().?;
    defer sess.deinit(a);
    // Latest ticket replaces the earlier one.
    try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0x22)), sess.ticket);
    try std.testing.expectEqual(@as(u32, 200), sess.lifetimeSecs);

    // A single ticket still captures.
    try conn.processPostHandshakeRecord(m1, m1.len);
    var single = conn.takeCapturedSession().?;
    defer single.deinit(a);
    try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0x11)), single.ticket);

    // A fragmented handshake frame is retained until its final record.
    try conn.processPostHandshakeRecord(m1[0..3], 3);
    try conn.processPostHandshakeRecord(m1[3..], m1.len - 3);
    var fragmented = conn.takeCapturedSession().?;
    defer fragmented.deinit(a);
    try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0x11)), fragmented.ticket);
    try conn.processPostHandshakeRecord(&.{ 4, 0, 1, 0 }, 4);
    try std.testing.expectEqual(@as(usize, 4), conn.postHandshake.buffer.items.len);
    conn.postHandshake.reset();
    var dirty = std.ArrayList(u8).empty;
    defer dirty.deinit(a);
    try dirty.appendSlice(a, m1);
    try dirty.append(a, 0xFF);
    try conn.processPostHandshakeRecord(dirty.items, dirty.items.len);
    try std.testing.expectEqual(@as(usize, 1), conn.postHandshake.buffer.items.len);
    conn.postHandshake.reset();

    // A valid ticket followed by a non-ticket message fails loudly. The
    // valid ticket is still captured (single pass); drain it here.
    var mixed = std.ArrayList(u8).empty;
    defer mixed.deinit(a);
    try mixed.appendSlice(a, m1);
    try mixed.appendSlice(a, &.{ 24, 0, 0, 1, 0xAA });
    try std.testing.expectError(error.TlsRecordError, conn.processPostHandshakeRecord(mixed.items, mixed.items.len));
    if (conn.takeCapturedSession()) |s| {
        var leftover = s;
        leftover.deinit(a);
    }

    // Rejections without any valid ticket leave nothing behind.
    try std.testing.expect(conn.pendingSession == null);
}

test "post-handshake KeyUpdate must be last and rotates only receive keys" {
    const a = std.testing.allocator;
    const keys = engineMod.DerivedKeys{
        .clientKey = @splat(0x11),
        .clientIv = @splat(0x22),
        .serverKey = @splat(0x33),
        .serverIv = @splat(0x44),
        .clientTrafficSecret = @splat(0x55),
        .serverTrafficSecret = @splat(0x66),
        .cipher = .aes128Gcm,
        .clientKeyLen = 16,
        .serverKeyLen = 16,
    };
    const oldClientKey = keys.clientKey;
    const oldClientSecret = keys.clientTrafficSecret;
    var expectedSecret: [32]u8 = undefined;
    engineMod.hkdfExpandLabel(keys.serverTrafficSecret, "traffic upd", &expectedSecret);
    var expectedKey: [32]u8 = undefined;
    engineMod.hkdfExpandLabel(expectedSecret, "key", expectedKey[0..16]);
    var expectedIv: [12]u8 = undefined;
    engineMod.hkdfExpandLabel(expectedSecret, "iv", &expectedIv);

    var conn = NativeConnection{
        .socket = undefined,
        .allocator = a,
        .io = std.Io.Threaded.global_single_threaded.io(),
        .appKeys = keys,
        .writeBuf = try a.alloc(u8, 64),
        .readBuf = try a.alloc(u8, 64),
        .txSeq = 3,
        .rxSeq = 9,
        .postHandshake = handshakeMod.MessageReassembler.init(a),
    };
    defer conn.deinit();

    var update: [5]u8 = undefined;
    (handshakeMod.KeyUpdate{}).encode(&update);
    try conn.processPostHandshakeRecord(update[0..3], 3);
    try std.testing.expectError(
        error.TlsRecordError,
        conn.processPostHandshakeRecord(&.{ update[3], update[4], 0x16 }, 3),
    );
    try std.testing.expectEqual(@as(u64, 0), conn.appKeys.serverEpoch);
    conn.postHandshake.reset();
    try conn.processPostHandshakeRecord(&update, update.len);
    try std.testing.expectEqual(@as(u64, 1), conn.appKeys.serverEpoch);
    try std.testing.expectEqual(@as(u64, 0), conn.appKeys.clientEpoch);
    try std.testing.expectEqualSlices(u8, &expectedSecret, &conn.appKeys.serverTrafficSecret);
    try std.testing.expectEqualSlices(u8, expectedKey[0..16], conn.appKeys.serverKeySlice());
    try std.testing.expectEqualSlices(u8, &expectedIv, &conn.appKeys.serverIv);
    try std.testing.expectEqualSlices(u8, &oldClientKey, &conn.appKeys.clientKey);
    try std.testing.expectEqualSlices(u8, &oldClientSecret, &conn.appKeys.clientTrafficSecret);
    try std.testing.expectEqual(@as(u64, 0), conn.rxSeq);
    try std.testing.expectEqual(@as(u64, 3), conn.txSeq);

    // A KeyUpdate with any trailing handshake bytes is invalid and must not
    // advance the receive epoch.
    var trailing: [6]u8 = undefined;
    @memcpy(trailing[0..5], &update);
    trailing[5] = 0xAA;
    const epochBefore = conn.appKeys.serverEpoch;
    const secretBefore = conn.appKeys.serverTrafficSecret;
    try std.testing.expectError(error.TlsRecordError, conn.processPostHandshakeRecord(&trailing, trailing.len));
    try std.testing.expectEqual(epochBefore, conn.appKeys.serverEpoch);
    try std.testing.expectEqualSlices(u8, &secretBefore, &conn.appKeys.serverTrafficSecret);

    // Unknown complete post-handshake messages fail loudly; an empty fragment
    // is a valid no-op while reassembly waits for the next TLS record.
    try std.testing.expectError(error.TlsRecordError, conn.processPostHandshakeRecord(&.{ 22, 0, 0, 0 }, 4));
}

test "tls client retries after hello retry request over loopback" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    // Scripted server: HRR unconditionally (to exercise the production
    // client retry path), then a real engine-driven full flight.
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, out: *?anyerror) void {
            var sock = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer sock.close();
            var eng = engineMod.Engine.init(std.heap.page_allocator, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });
            defer eng.deinit();
            // CH1 (with share — production client always offers; the HRR
            // here is unconditional to drive the retry path).
            const ch1 = readPlain(io2, &sock) catch |e| {
                out.* = e;
                return;
            };
            defer std.heap.page_allocator.free(ch1);
            eng.processClientHello(ch1) catch |e| {
                out.* = e;
                return;
            };
            const hrr = eng.produceHelloRetryRequest() catch |e| {
                out.* = e;
                return;
            };
            defer std.heap.page_allocator.free(hrr);
            writePlain(io2, &sock, hrr) catch |e| {
                out.* = e;
                return;
            };
            // CH2 then the real flight.
            const ch2 = readPlain(io2, &sock) catch |e| {
                out.* = e;
                return;
            };
            defer std.heap.page_allocator.free(ch2);
            eng.processClientHello(ch2) catch |e| {
                out.* = e;
                return;
            };
            var flight = eng.produceServerFlight(ch2[4..], testCertPem, testKeyPem, &.{}, &.{}, null) catch |e| {
                out.* = e;
                return;
            };
            defer flight.deinit(std.heap.page_allocator);
            writePlain(io2, &sock, flight.serverHello) catch |e| {
                out.* = e;
                return;
            };
            const hs = eng.hsKeys orelse {
                out.* = error.NoKeys;
                return;
            };
            var seq: u64 = 0;
            writeHs(io2, &sock, hs, &seq, flight.encryptedExtensions) catch |e| {
                out.* = e;
                return;
            };
            writeHs(io2, &sock, hs, &seq, flight.certificate) catch |e| {
                out.* = e;
                return;
            };
            writeHs(io2, &sock, hs, &seq, flight.certificateVerify) catch |e| {
                out.* = e;
                return;
            };
            writeHs(io2, &sock, hs, &seq, flight.finished) catch |e| {
                out.* = e;
                return;
            };
            // Client Finished, then app-data echo.
            var hsBuf = std.ArrayList(u8).empty;
            defer hsBuf.deinit(std.heap.page_allocator);
            var rx: u64 = 0;
            readHs(io2, &sock, hs, &rx, &hsBuf) catch |e| {
                out.* = e;
                return;
            };
            eng.verifyClientFinished(hsBuf.items) catch |e| {
                out.* = e;
                return;
            };
            const ap = eng.apKeys orelse {
                out.* = error.NoKeys;
                return;
            };
            var appBuf: [64]u8 = undefined;
            const n = readApp(io2, &sock, ap, &appBuf) catch |e| {
                out.* = e;
                return;
            };
            if (!std.mem.eql(u8, appBuf[0..n], "hrr-ping")) {
                out.* = error.BadReply;
                return;
            }
            writeApp(io2, &sock, ap, "hrr-pong") catch |e| {
                out.* = e;
                return;
            };
            out.* = null;
        }

        fn readPlain(io2: std.Io, sock: *tcp.Socket) ![]u8 {
            _ = io2;
            var hdr: [5]u8 = undefined;
            var have: usize = 0;
            while (have < 5) {
                const n = try sock.read(hdr[have..]);
                if (n == 0) return error.Closed;
                have += n;
            }
            const len: usize = (@as(usize, hdr[3]) << 8) | hdr[4];
            const body = try std.heap.page_allocator.alloc(u8, len);
            errdefer std.heap.page_allocator.free(body);
            var got: usize = 0;
            while (got < len) {
                const n = try sock.read(body[got..]);
                if (n == 0) return error.Closed;
                got += n;
            }
            return body;
        }

        fn writePlain(io2: std.Io, sock: *tcp.Socket, msg: []const u8) !void {
            _ = io2;
            var hdr: [5]u8 = .{ 0x16, 0x03, 0x03, 0, 0 };
            std.mem.writeInt(u16, hdr[3..5], @intCast(msg.len), .big);
            try sock.writeAll(&hdr);
            try sock.writeAll(msg);
        }

        fn writeHs(io2: std.Io, sock: *tcp.Socket, keys: engineMod.DerivedKeys, seq: *u64, msg: []const u8) !void {
            _ = io2;
            const enc = try recordMod.encodeRecord(.handshake, msg, seq.*, keys.serverKeySlice(), &keys.serverIv, keys.cipher);
            seq.* += 1;
            try sock.writeAll(enc.bytes[0..enc.len]);
        }

        fn readHs(io2: std.Io, sock: *tcp.Socket, keys: engineMod.DerivedKeys, rx: *u64, out: *std.ArrayList(u8)) !void {
            _ = io2;
            var hdr: [5]u8 = undefined;
            var have: usize = 0;
            while (have < 5) {
                const n = try sock.read(hdr[have..]);
                if (n == 0) return error.Closed;
                have += n;
            }
            const len: usize = (@as(usize, hdr[3]) << 8) | hdr[4];
            var wire: [recordMod.maxRecordWire]u8 = undefined;
            @memcpy(wire[0..5], &hdr);
            var got: usize = 0;
            while (got < len) {
                const n = try sock.read(wire[5 + got ..][0 .. len - got]);
                if (n == 0) return error.Closed;
                got += n;
            }
            var plain: [recordMod.maxRecordPlaintext + 1]u8 = undefined;
            const dec = try recordMod.decodeRecord(wire[0..][0 .. 5 + len], &plain, rx.*, keys.clientKeySlice(), &keys.clientIv, keys.cipher);
            rx.* += 1;
            try out.appendSlice(std.heap.page_allocator, dec.plaintext);
        }

        fn readApp(io2: std.Io, sock: *tcp.Socket, keys: engineMod.DerivedKeys, buf: []u8) !usize {
            _ = io2;
            var hdr: [5]u8 = undefined;
            var have: usize = 0;
            while (have < 5) {
                const n = try sock.read(hdr[have..]);
                if (n == 0) return error.Closed;
                have += n;
            }
            const len: usize = (@as(usize, hdr[3]) << 8) | hdr[4];
            var wire: [recordMod.maxRecordWire]u8 = undefined;
            @memcpy(wire[0..5], &hdr);
            var got: usize = 0;
            while (got < len) {
                const n = try sock.read(wire[5 + got ..][0 .. len - got]);
                if (n == 0) return error.Closed;
                got += n;
            }
            var plain: [recordMod.maxRecordPlaintext + 1]u8 = undefined;
            const dec = try recordMod.decodeRecord(wire[0..][0 .. 5 + len], &plain, 0, keys.clientKeySlice(), &keys.clientIv, keys.cipher);
            const n = @min(dec.plaintext.len, buf.len);
            @memcpy(buf[0..n], dec.plaintext[0..n]);
            return n;
        }

        fn writeApp(io2: std.Io, sock: *tcp.Socket, keys: engineMod.DerivedKeys, msg: []const u8) !void {
            _ = io2;
            const enc = try recordMod.encodeRecord(.application_data, msg, 0, keys.serverKeySlice(), &keys.serverIv, keys.cipher);
            try sock.writeAll(enc.bytes[0..enc.len]);
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &result });

    // Production client path: HRR retry is inside `handshake`.
    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock.close();
    var cli = try Client.init(a, ctx.io, .{});
    defer cli.deinit();
    var conn = try cli.connect(&sock, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = testCertPem,
    });
    defer conn.deinit();
    try std.testing.expect(!conn.resumed());
    try conn.writeAll("hrr-ping");
    var buf: [16]u8 = undefined;
    var got: usize = 0;
    while (got < "hrr-pong".len) {
        const n = try conn.read(buf[got..]);
        if (n == 0) break;
        got += n;
    }
    try std.testing.expectEqualStrings("hrr-pong", buf[0..got]);
    sock.close();

    th.join();
    try std.testing.expect(result == null);
}

// Loopback native handshake: ALPN h2 negotiated, chain anchors in the
// custom CA, hostname verified, app data round-trips.
test "native client handshake negotiates h2 with verified chain" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try testServer(a, ctx.io);
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server, out: *?anyerror) void {
            var sock = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer sock.close();
            var conn = srv.accept(&sock) catch |e| {
                out.* = e;
                return;
            };
            defer conn.deinit();
            var buf: [64]u8 = undefined;
            const n = conn.read(&buf) catch |e| {
                out.* = e;
                return;
            };
            if (!std.mem.eql(u8, buf[0..n], "h2-hello")) {
                out.* = error.BadReply;
                return;
            }
            conn.writeAll("h2-world") catch |e| {
                out.* = e;
                return;
            };
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock.close();
    var cli = try Client.init(a, ctx.io, .{});
    defer cli.deinit();
    var conn = try cli.connect(&sock, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = testCertPem,
        .alpn = &.{.h2},
    });
    defer conn.deinit();
    try std.testing.expect(conn.alpn().? == .h2);

    try conn.writeAll("h2-hello");
    var buf: [64]u8 = undefined;
    var got: usize = 0;
    while (got < "h2-world".len) {
        const n = try conn.read(buf[got..]);
        if (n == 0) break;
        got += n;
    }
    try std.testing.expectEqualStrings("h2-world", buf[0..got]);

    th.join();
    try std.testing.expect(result == null);
}

test "native client rejects hostname mismatch" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try testServer(a, ctx.io);
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server) void {
            var sock = lst.accept(io2) catch return;
            defer sock.close();
            if (srv.accept(&sock)) |conn| {
                var c = conn;
                c.deinit();
            } else |_| {}
        }
    };
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server });
    defer th.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    defer sock.close();
    var cli = try Client.init(a, ctx.io, .{});
    defer cli.deinit();
    // Chain anchors fine, but the cert is for 127.0.0.1/localhost.
    try std.testing.expectError(error.CertificateHostMismatch, cli.connect(&sock, "wrong.invalid", .{
        .verify = .caBundle,
        .caPem = testCertPem,
    }));
}

test "native client verify none skips chain checks" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try testServer(a, ctx.io);
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server, out: *?anyerror) void {
            var sock = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer sock.close();
            if (srv.accept(&sock)) |conn| {
                var c = conn;
                c.deinit();
                out.* = null;
            } else |e| {
                out.* = e;
            }
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock.close();
    var cli = try Client.init(a, ctx.io, .{ .verify = .none });
    defer cli.deinit();
    var conn = try cli.connect(&sock, "anything.invalid", .{});
    defer conn.deinit();

    th.join();
    try std.testing.expect(result == null);
}

test "native client falls back to http/1.1 alpn when h2 not offered" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try testServer(a, ctx.io);
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server, out: *?anyerror) void {
            var sock = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer sock.close();
            if (srv.accept(&sock)) |conn| {
                var c = conn;
                c.deinit();
                out.* = null;
            } else |e| {
                out.* = e;
            }
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock.close();
    var cli = try Client.init(a, ctx.io, .{ .verify = .none });
    defer cli.deinit();
    var conn = try cli.connect(&sock, "127.0.0.1", .{ .alpn = &.{.@"http/1.1"}, .transport = .native });
    defer conn.deinit();
    try std.testing.expect(conn.alpn().? == .@"http/1.1");

    th.join();
    try std.testing.expect(result == null);
}

test "native client presents certificate to requiring server" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
        .clientAuth = .required,
        .clientCaPem = testCertPem,
    });
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server, out: *?anyerror) void {
            var sock = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer sock.close();
            var conn = srv.accept(&sock) catch |e| {
                out.* = e;
                return;
            };
            defer conn.deinit();
            var buf: [64]u8 = undefined;
            const n = conn.read(&buf) catch |e| {
                out.* = e;
                return;
            };
            if (!std.mem.eql(u8, buf[0..n], "mtls-cli")) {
                out.* = error.BadReply;
                return;
            }
            conn.writeAll("mtls-srv") catch |e| {
                out.* = e;
                return;
            };
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock.close();
    var cli = try Client.init(a, ctx.io, .{
        .verify = .caBundle,
        .caPem = testCertPem,
        .clientCertPem = testCertPem,
        .clientKeyPem = testKeyPem,
    });
    defer cli.deinit();
    var conn = try cli.connect(&sock, "127.0.0.1", .{});
    defer conn.deinit();

    try conn.writeAll("mtls-cli");
    var buf: [64]u8 = undefined;
    var got: usize = 0;
    while (got < "mtls-srv".len) {
        const n = try conn.read(buf[got..]);
        if (n == 0) break;
        got += n;
    }
    try std.testing.expectEqualStrings("mtls-srv", buf[0..got]);

    th.join();
    try std.testing.expect(result == null);
}

test "native client without certificate fails required server" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
        .clientAuth = .required,
        .clientCaPem = testCertPem,
    });
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server, out: *?anyerror) void {
            var sock = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer sock.close();
            if (srv.accept(&sock)) |conn| {
                var c = conn;
                c.deinit();
                out.* = error.UnexpectedSuccess;
            } else |e| {
                out.* = e;
            }
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock.close();
    var cli = try Client.init(a, ctx.io, .{ .verify = .none });
    defer cli.deinit();
    // No client certificate configured while the server requires one.
    // Close first so the blocked server reader observes EOF and exits;
    // joining against the open connection would deadlock (see the
    // join-ordering rule documented in the H2 transport test).
    try std.testing.expectError(error.ClientCertificateRequired, cli.connect(&sock, "127.0.0.1", .{}));
    sock.close();

    th.join();
    // Server side only ever sees the connection vanish mid-flight.
    const r = result.?;
    try std.testing.expect(r == error.IoError or r == error.TlsHandshakeFailed);
}

test "tls.Client defaults verify and parse trust once" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    // .{} is a safe default: system trust, h2+http/1.1 ALPN, auto transport.
    var client = try Client.init(a, io, .{});
    defer client.deinit();
    try std.testing.expect(client.config.verify == .caBundle);
    try std.testing.expect(client.trust != null);
    try std.testing.expect(client.identityChain == null);
    // Explicit overrides stick per field only.
    var strict = try Client.init(a, io, .{ .verify = .none });
    defer strict.deinit();
    try std.testing.expect(strict.config.verify == .none);
    try std.testing.expect(strict.trust == null);
    try std.testing.expect(strict.config.transport == .auto);
}

test "standard transport uses the owner's configured CA bundle" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
    });
    defer server.deinit();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server) void {
            var sock = lst.accept(io) catch return;
            defer sock.close();
            var conn = srv.accept(&sock) catch return;
            defer conn.deinit();
            var input: [4]u8 = undefined;
            var read: usize = 0;
            while (read < input.len) {
                const n = conn.read(input[read..]) catch return;
                if (n == 0) return;
                read += n;
            }
            if (!std.mem.eql(u8, &input, "ping")) return;
            conn.writeAll("pong") catch {};
        }
    };
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server });
    defer thread.join();

    var owner = try Client.init(a, ctx.io, .{
        .verify = .caBundle,
        .caPem = testCertPem,
        .alpn = &.{.@"http/1.1"},
        .transport = .std,
    });
    defer owner.deinit();

    var addr = try addressMod.Address.parseIp("127.0.0.1");
    addr.port = port;
    var sock = try tcp.connectAddressStream(ctx.io, &addr);
    defer sock.close();
    var conn = try owner.connect(&sock, "localhost", .{});
    defer conn.deinit();
    try std.testing.expect(conn.backend == .std);

    try conn.writeAll("ping");
    var response: [4]u8 = undefined;
    var received: usize = 0;
    while (received < response.len) {
        const n = try conn.read(response[received..]);
        if (n == 0) return error.UnexpectedEof;
        received += n;
    }
    try std.testing.expectEqualStrings("pong", &response);
}

test "standard transport short read returns on keep-alive connection" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
    });
    defer server.deinit();

    // Answer one request, then hold the connection open waiting for the
    // next one (keep-alive). A client read larger than the reply must
    // return the short reply instead of blocking for more bytes.
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, out: *?anyerror) void {
            var sock = lst.accept(io) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer sock.close();
            var conn = srv.accept(&sock) catch |e| {
                out.* = e;
                return;
            };
            defer conn.deinit();
            var input: [4]u8 = undefined;
            var received: usize = 0;
            while (received < input.len) {
                const n = conn.read(input[received..]) catch |e| {
                    out.* = e;
                    return;
                };
                if (n == 0) {
                    out.* = error.UnexpectedEof;
                    return;
                }
                received += n;
            }
            if (!std.mem.eql(u8, &input, "ping")) {
                out.* = error.BadReply;
                return;
            }
            conn.writeAll("pong") catch |e| {
                out.* = e;
                return;
            };
            // Keep-alive: block here until the client goes away.
            var extra: [64]u8 = undefined;
            _ = conn.read(&extra) catch {};
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });

    var owner = try Client.init(a, ctx.io, .{
        .verify = .caBundle,
        .caPem = testCertPem,
        .alpn = &.{.@"http/1.1"},
        .transport = .std,
    });
    defer owner.deinit();

    var addr = try addressMod.Address.parseIp("127.0.0.1");
    addr.port = port;
    var sock = try tcp.connectAddressStream(ctx.io, &addr);
    errdefer sock.close();
    var conn = try owner.connect(&sock, "localhost", .{});
    try std.testing.expect(conn.backend == .std);

    try conn.writeAll("ping");
    // The reply is 4 bytes but the buffer is far larger, and the server
    // keeps the socket open: this read must return the 4 available bytes
    // promptly rather than wait for the buffer to fill or the peer to close.
    var big: [8192]u8 = undefined;
    const n = try conn.read(&big);
    try std.testing.expectEqual(@as(usize, 4), n);
    try std.testing.expectEqualStrings("pong", big[0..n]);
    conn.deinit();
    // Close first so the blocked server reader observes EOF and exits;
    // joining against the open connection would deadlock.
    sock.close();

    thread.join();
    try std.testing.expect(result == null);
}

test "tls.Client rejects garbage identity at init" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const badPem = "-----BEGIN CERTIFICATE-----\nbm90LWEtdmFsaWQtY2VydA==\n-----END CERTIFICATE-----\n";
    var maybe: ?Client = Client.init(a, io, .{
        .clientCertPem = badPem,
        .clientKeyPem = testKeyPem,
    }) catch null;
    if (maybe) |*c| {
        c.deinit();
        return error.ExpectedInitFailure;
    }
}

test "tls.Client serves concurrent connects from one owner" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
    });
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server, n: usize) void {
            var i: usize = 0;
            while (i < n) : (i += 1) {
                var sock = lst.accept(io2) catch return;
                errdefer sock.close();
                var conn = srv.accept(&sock) catch return;
                defer conn.deinit();
                var buf: [8]u8 = undefined;
                _ = conn.read(&buf) catch return;
                conn.writeAll("ok") catch return;
            }
        }
    };
    const workers = 4;
    const perWorker = 4;
    const ath = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, workers * perWorker });
    defer ath.join();

    var owner = try Client.init(a, ctx.io, .{ .verify = .none });
    defer owner.deinit();
    const Worker = struct {
        fn run(o: *Client, io2: std.Io, p: u16, fails: *std.atomic.Value(usize)) void {
            var i: usize = 0;
            while (i < perWorker) : (i += 1) {
                var sock = tcp.connect(io2, "127.0.0.1", p) catch {
                    _ = fails.fetchAdd(1, .seq_cst);
                    return;
                };
                errdefer sock.close();
                var conn = o.connect(&sock, "127.0.0.1", .{}) catch {
                    _ = fails.fetchAdd(1, .seq_cst);
                    return;
                };
                defer conn.deinit();
                conn.writeAll("hi") catch {
                    _ = fails.fetchAdd(1, .seq_cst);
                    return;
                };
                var buf: [8]u8 = undefined;
                var got: usize = 0;
                while (got < 2) {
                    const n = conn.read(buf[got..]) catch break;
                    if (n == 0) break;
                    got += n;
                }
                if (got != 2 or !std.mem.eql(u8, buf[0..2], "ok")) {
                    _ = fails.fetchAdd(1, .seq_cst);
                }
            }
        }
    };
    var fails = std.atomic.Value(usize).init(0);
    var threads: [workers]std.Thread = undefined;
    for (&threads) |*th| th.* = try std.Thread.spawn(.{}, Worker.run, .{ &owner, ctx.io, port, &fails });
    for (&threads) |*th| th.join();
    try std.testing.expectEqual(@as(usize, 0), fails.load(.seq_cst));
}
