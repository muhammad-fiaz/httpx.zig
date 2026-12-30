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
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;

const engineMod = @import("engine.zig");
const handshakeMod = @import("handshake.zig");
const recordMod = @import("record.zig");
const alpnMod = @import("../common/alpn.zig");
const certMod = @import("../common/certificate.zig");
const keyMod = @import("../common/key.zig");
const ocspMod = @import("../common/ocsp.zig");
const sctMod = @import("../common/sct.zig");
const verifyMod = @import("../common/verification.zig");
const trustStoreMod = @import("../common/trust.zig");
const clockMod = @import("../../../common/root.zig").clock;
const addressMod = @import("../../../net/address.zig");
const tcp = @import("../../../sockets/root.zig").tcp;
const serverMod = @import("server.zig");
const transportMod = @import("../common/transport.zig");
const sessionMod = @import("session.zig");
const errorsMod = @import("../errors.zig");
const tls12Client = @import("../tls12/client.zig");
const tls12Cipher = @import("../tls12/cipher.zig");
const tls12Record = @import("../tls12/record.zig");
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

// Errors

/// TLS client errors.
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
    suite: @import("types.zig").CipherSuite = .AES_128_GCM_SHA256,

    /// True when this connection resumed via PSK (abbreviated flight).
    resumed: bool = false,

    /// Resumption master secret for deriving NST-based PSKs. Present
    /// exactly when the handshake completed; consumed by ticket capture.
    resumptionMaster: ?[48]u8 = null,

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
    /// Rx sequence. Defaults to `0`.
    rxSeq: u64 = 0,

    /// Write buffer for outgoing encrypted records.
    writeBuf: []u8,

    /// Read buffer for incoming encrypted records.
    readBuf: []u8,

    /// Leftover plaintext from a previous read (partial record).
    leftoverBuf: [recordMod.maxRecordPlaintext + 1]u8 = undefined,
    /// Leftover length. Defaults to `0`.
    leftoverLen: usize = 0,
    leftover: []const u8 = &.{},
    /// When false (default), a clean TCP EOF without `close_notify` fails
    /// closed with `error.TlsRecordError` (truncation-attack protection).
    allowTruncation: bool = false,
    readState: transportMod.ReadState = .open,
    /// No more records may be sent: `close_notify` was sent, or the
    /// connection failed.
    writeClosed: bool = false,

    /// Releases resources owned by this instance.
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
        std.crypto.secureZero(u8, &self.leftoverBuf);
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

    /// Sends `close_notify`, ending the write side only (RFC 8446 Section 6.1).
    pub fn closeNotify(self: *NativeConnection) void {
        if (self.writeClosed or !self.socket.isAlive()) return;
        self.writeClosed = true;
        const alert = (handshakeMod.Alert{ .level = .warning, .description = .closeNotify }).encode();
        const encoded = recordMod.encodeRecord(
            .alert,
            &alert,
            self.txSeq,
            self.appKeys.clientKeySlice(),
            &self.appKeys.clientIv,
            self.appKeys.cipher,
        ) catch return;
        self.socket.writeAll(encoded.bytes[0..encoded.len]) catch {};
    }

    /// Encrypt and send application data.
    pub fn writeAll(self: *NativeConnection, plaintext: []const u8) Error!void {
        if (self.writeClosed) return error.IoError;
        // A failed record may be partly sent; its nonce must not be reused.
        errdefer self.writeClosed = true;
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
        switch (self.readState) {
            .open => {},
            .closed => return 0,
            .failed => return error.TlsRecordError,
        }

        // Nothing may be sent after a fatal error (RFC 8446 Section 6.2).
        // A socket error such as a timeout is not one.
        var fatal = true;
        errdefer if (fatal) {
            self.readState = .failed;
            self.writeClosed = true;
        };

        while (true) {
            var hdrBuf: [5]u8 = undefined;
            var totalRead: usize = 0;
            while (totalRead < 5) {
                const n = self.socket.read(hdrBuf[totalRead..]) catch {
                    fatal = false;
                    return error.IoError;
                };
                if (n == 0) {
                    // A FIN in the middle of a record or incomplete post-handshake
                    // message is always a truncation attack. A FIN at a record
                    // boundary without `close_notify` is only accepted when the
                    // caller explicitly opted in via `allowTruncation`.
                    if (totalRead == 0) {
                        if (self.postHandshake.buffer.items.len != 0) return error.TlsRecordError;
                        if (!self.allowTruncation) return error.TlsRecordError;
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
                recordLen > recordMod.maxRecordPlaintext + recordMod.maxRecordExpansion + tagLen)
            {
                return error.TlsRecordError;
            }

            var wireBuf: [recordMod.maxRecordWire]u8 = undefined;
            @memcpy(wireBuf[0..5], &hdrBuf);
            totalRead = 0;
            while (totalRead < recordLen) {
                const n = self.socket.read(wireBuf[5 + totalRead ..][0 .. recordLen - totalRead]) catch {
                    fatal = false;
                    return error.IoError;
                };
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
            defer std.crypto.secureZero(u8, &decryptBuf);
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
                // May be empty (RFC 8446 Section 5.1); returning 0 would mean EOF.
                .application_data => if (result.plaintext.len == 0) continue,
                .handshake => {
                    self.processPostHandshakeRecord(result.plaintext, result.plaintext.len) catch |err| {
                        // Failing to answer a KeyUpdate only ends sending.
                        fatal = err != error.IoError;
                        return err;
                    };
                    continue;
                },
                .alert => {
                    if (result.plaintext.len != 2) return error.TlsRecordError;
                    const alert = handshakeMod.Alert.decode(.{ result.plaintext[0], result.plaintext[1] }) catch return error.TlsRecordError;
                    if (alert.description == .closeNotify) {
                        self.readState = .closed;
                        return 0;
                    }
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
        const nowMs: u64 = @intCast(@max(clockMod.millisNow(self.io), 0));
        var fresh = sessionMod.clientSessionFromTicketWithAlpn(
            self.allocator,
            nst,
            master[0..],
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
        if (self.writeClosed) return;
        errdefer self.writeClosed = true;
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
    /// Validation schema for `Config`.
    pub const ConfigSchema = z.objectOf(.{
        // Certificate verification mode. Defaults to `.caBundle`.
        .verify = z.withDefault(z.enumType(transportMod.VerifyMode, .{}), .caBundle),
        // Optional PEM-encoded CA certificate(s) replacing the system bundle.
        .caPem = z.optional(z.string(.{ .min = 1 })),
        // Optional PEM-encoded client certificate chain for mTLS; must be set
        // together with `clientKeyPem`.
        .clientCertPem = z.optional(z.string(.{ .min = 1 })),
        // Optional PEM-encoded client private key for mTLS; must be set
        // together with `clientCertPem`.
        .clientKeyPem = z.optional(z.string(.{ .min = 1 })),
        // ALPN protocols offered in preference order. Defaults to `h2` and
        // `http/1.1`.
        .alpn = z.withDefault(z.array(z.enumType(alpnMod.Protocol, .{}), .{}), &.{ .h2, .@"http/1.1" }),
        // Minimum TLS protocol version permitted. Defaults to `.tls13`.
        .minVersion = z.withDefault(z.enumType(errorsMod.Version, .{}), .tls13),
        // Maximum TLS protocol version offered. Defaults to `.tls13`.
        .maxVersion = z.withDefault(z.enumType(errorsMod.Version, .{}), .tls13),
        // Ordered AEAD cipher suite list offered for TLS 1.3 connections.
        .tls13CipherSuites = z.withDefault(z.array(z.enumType(handshakeMod.ClientHello.CipherSuite, .{}), .{}), &engineMod.TLS_CIPHER_SUITES),
        // Ordered AEAD cipher suite list offered for TLS 1.2 connections.
        .tls12CipherSuites = z.withDefault(z.array(z.enumType(tls12Cipher.CipherSuite, .{}), .{}), &tls12Cipher.DEFAULT_SUITES),
        // Requests OCSP stapling (RFC 6066/8446) in ClientHello. Defaults to `true`.
        .requestOcspStaple = z.withDefault(z.boolean(.{}), true),
        // Fails the handshake when the server does not staple a valid fresh OCSP response.
        .requireOcspStaple = z.withDefault(z.boolean(.{}), false),
        // Requests Certificate Transparency SCTs (RFC 6962) in ClientHello. Defaults to `true`.
        .requestSct = z.withDefault(z.boolean(.{}), true),
    }, .{});
    /// Client-side TLS configuration. `.{}` is a safe default: system
    /// trust, `h2`+`http/1.1` ALPN, no client identity. All slices are
    /// borrowed and must outlive the client.
    pub const Config = ConfigSchema.Value;

    /// Validation schema for `ConnectOptions`.
    pub const ConnectOptionsSchema = z.objectOf(.{
        // Overrides `Config.verify`; `null` inherits the client setting.
        .verify = z.optional(z.enumType(transportMod.VerifyMode, .{})),
        // Overrides `Config.caPem` with PEM CA certificate(s).
        .caPem = z.optional(z.string(.{ .min = 1 })),
        // Pre-parsed CA bundle used when the caller manages bundle loading.
        .caBundle = z.optional(typedSchema(*std.crypto.Certificate.Bundle)),
        // Lock protecting the shared `caBundle`. Defaults to `null`.
        .caBundleLock = z.optional(typedSchema(*std.Io.RwLock)),
        // Overrides `Config.clientCertPem`; must be paired with `clientKeyPem`.
        .clientCertPem = z.optional(z.string(.{ .min = 1 })),
        // Overrides `Config.clientKeyPem`; must be paired with `clientCertPem`.
        .clientKeyPem = z.optional(z.string(.{ .min = 1 })),
        // Overrides the ALPN protocol preference list.
        .alpn = z.optional(z.array(z.enumType(alpnMod.Protocol, .{}), .{})),
        // Overrides `Config.minVersion`; `null` inherits it.
        .minVersion = z.optional(z.enumType(errorsMod.Version, .{})),
        // Overrides `Config.maxVersion`; `null` inherits it.
        .maxVersion = z.optional(z.enumType(errorsMod.Version, .{})),
        // Overrides `Config.tls13CipherSuites`; `null` inherits it.
        .tls13CipherSuites = z.optional(z.array(z.enumType(handshakeMod.ClientHello.CipherSuite, .{}), .{})),
        // Overrides `Config.tls12CipherSuites`; `null` inherits it.
        .tls12CipherSuites = z.optional(z.array(z.enumType(tls12Cipher.CipherSuite, .{}), .{})),
        // Optional TLS 1.3 client session for PSK resumption.
        .session = z.optional(typedSchema(*const sessionMod.ClientSession)),
        // Optional TLS 1.2 client session for RFC 5077 ticket or session-ID
        // resumption. Used when TLS 1.2 is negotiated.
        .tls12Session = z.optional(typedSchema(*const tls12Client.ClientSession)),
        // Captures the negotiated session into the session cache when set.
        // Defaults to `false`.
        .captureSession = z.withDefault(z.boolean(.{}), false),
        // Allows truncated handshake data to be accepted during tests.
        // Defaults to `false`.
        .allowTruncation = z.withDefault(z.boolean(.{}), false),
        // Optional per-handshake read/write timeout in milliseconds.
        .handshakeTimeoutMs = z.optional(z.integer(u32, .{})),
        // Overrides `Config.requestOcspStaple`; `null` inherits it.
        .requestOcspStaple = z.optional(z.boolean(.{})),
        // Overrides `Config.requireOcspStaple`; `null` inherits it.
        .requireOcspStaple = z.optional(z.boolean(.{})),
        // Overrides `Config.requestSct`; `null` inherits it.
        .requestSct = z.optional(z.boolean(.{})),
    }, .{});
    /// Per-connection overrides. Every field is optional: null inherits the
    /// corresponding `Config` value (explicit values win per field only).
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

    /// Validates `config`, parses its trust store and optional mTLS identity,
    /// and returns a client ready for `connect`. `.{}` uses safe defaults.
    ///
    /// Returns `error.InvalidConfig` when config fields fail validation or only
    /// one of `clientCertPem`/`clientKeyPem` is set.
    pub fn init(allocator: Allocator, io: std.Io, config: Config) !Client {
        {
            var scratch: [4096]u8 = undefined;
            const issue = z.checkFirst(ConfigSchema, config, &scratch, .{}) catch
                return error.InvalidConfig;
            if (issue != null) return error.InvalidConfig;
            if ((config.clientCertPem == null) != (config.clientKeyPem == null)) {
                return error.InvalidConfig;
            }
            if (@backingInt(config.minVersion) > @backingInt(config.maxVersion)) {
                return error.UnsupportedProtocol;
            }
        }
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

    /// Releases resources owned by this instance.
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

    /// Established native TLS connection over a borrowed socket. `deinit`
    /// releases TLS state and closes the socket.
    pub const Connection = struct {
        allocator: Allocator,
        socket: *tcp.Socket,
        backend: Backend,
        /// True when `captureSession` was enabled for this connection.
        captureTls12Session: bool = false,

        /// Tagged union for backend.
        pub const Backend = union(enum) {
            /// Native TLS 1.3 connection.
            native: NativeConnection,
            /// Native TLS 1.2 connection.
            tls12: tls12Client.Connection,
        };

        /// Negotiated TLS protocol version.
        pub fn version(self: *const Connection) errorsMod.Version {
            return switch (self.backend) {
                .native => .tls13,
                .tls12 => .tls12,
            };
        }

        /// Reads bytes into the destination buffer.
        pub fn read(self: *Connection, buf: []u8) !usize {
            return switch (self.backend) {
                .native => |*t| try t.read(buf),
                .tls12 => |*t| try t.read(buf),
            };
        }

        /// Writes all bytes from the source buffer.
        pub fn writeAll(self: *Connection, bytes: []const u8) !void {
            return switch (self.backend) {
                .native => |*t| try t.writeAll(bytes),
                .tls12 => |*t| try t.writeAll(bytes),
            };
        }

        /// Releases the connection, including its socket. After this
        /// returns, neither the connection nor the socket passed to
        /// `connect` may be used or closed again.
        pub fn deinit(self: *Connection) void {
            switch (self.backend) {
                .native => |*t| {
                    t.closeNotify();
                    t.deinit();
                    self.socket.close();
                },
                .tls12 => |*t| {
                    t.closeNotify();
                    t.deinit();
                    self.socket.close();
                },
            }
        }

        /// Negotiated ALPN protocol, if any.
        pub fn alpn(self: *const Connection) ?alpnMod.Protocol {
            return switch (self.backend) {
                .native => |*t| t.alpn,
                .tls12 => |*t| t.alpn(),
            };
        }

        /// True when this connection resumed via PSK or TLS 1.2 session ID.
        pub fn resumed(self: *const Connection) bool {
            return switch (self.backend) {
                .native => |*t| t.resumed,
                .tls12 => |*t| t.resumed,
            };
        }

        /// Takes ownership of the latest captured resumption session, if
        /// session capture was enabled and a ticket arrived. Caller must
        /// `deinit` the result.
        pub fn takeCapturedSession(self: *Connection) ?sessionMod.ClientSession {
            return switch (self.backend) {
                .native => |*t| t.takeCapturedSession(),
                .tls12 => null,
            };
        }

        /// Returns a copy of the negotiated TLS 1.2 session when session
        /// capture was enabled and the server issued a ticket or session ID.
        /// The caller should call `zero()` on the returned value when done.
        pub fn takeCapturedTls12Session(self: *Connection) ?tls12Client.ClientSession {
            if (!self.captureTls12Session) return null;
            return switch (self.backend) {
                .native => null,
                .tls12 => |*t| t.exportSession(),
            };
        }

        /// Rebinds the borrowed socket pointer after moving the connection
        /// alongside an owned socket.
        pub fn rebindSocket(self: *Connection, sock: *tcp.Socket) void {
            self.socket = sock;
            switch (self.backend) {
                .native => |*t| t.socket = sock,
                .tls12 => |*t| t.socket = sock,
            }
        }
    };

    /// Heap-owned TLS HTTP/1.x connection for connection pooling.
    /// Owns both the underlying `tcp.Socket` and `Client.Connection` so the
    /// borrowed socket pointer remains stable across pool parking and reuse.
    pub const PooledTlsConn = struct {
        allocator: Allocator,
        sock: tcp.Socket,
        conn: Connection,
        /// Time the connection was created, in milliseconds.
        createdAtMs: i64,

        /// Reports whether reusable.
        pub fn isReusable(self: *const PooledTlsConn) bool {
            return self.sock.isAlive();
        }

        /// Releases resources owned by this instance.
        pub fn deinit(self: *PooledTlsConn) void {
            self.conn.rebindSocket(&self.sock);
            self.conn.deinit();
            self.allocator.destroy(self);
        }
    };

    /// Connects TLS to `host` over an already-connected TCP socket:
    /// SNI (DNS names only), ALPN offer, optional PSK resumption offer,
    /// HelloRetryRequest retry, chain + hostname verification (skipped on
    /// abbreviated resumption, where the binder authenticates), Finished
    /// exchange. Returns an owned `Connection` borrowing `socket`.
    pub fn connect(self: *Client, socket: *tcp.Socket, host: []const u8, opts: ConnectOptions) !Connection {
        const a = self.allocator;
        const verify = opts.verify orelse self.config.verify;
        const caPem = opts.caPem orelse self.config.caPem;
        const alpnList = opts.alpn orelse self.config.alpn;
        const minVersion = opts.minVersion orelse self.config.minVersion;
        const maxVersion = opts.maxVersion orelse self.config.maxVersion;
        if (@backingInt(minVersion) > @backingInt(maxVersion)) {
            return error.UnsupportedProtocol;
        }
        const effCertPem = opts.clientCertPem orelse self.config.clientCertPem;
        const effKeyPem = opts.clientKeyPem orelse self.config.clientKeyPem;

        if (opts.handshakeTimeoutMs) |hsMs| {
            socket.setReadTimeoutMs(hsMs);
            socket.setWriteTimeoutMs(hsMs);
        }

        if (maxVersion == .tls12) {
            var c12 = try tls12Client.connect(a, self.io, socket, host, .{
                .verify = verify,
                .caPem = caPem,
                .caBundle = opts.caBundle,
                .caBundleLock = opts.caBundleLock,
                .clientCertPem = effCertPem,
                .clientKeyPem = effKeyPem,
                .alpn = alpnList,
                .cipherSuites = opts.tls12CipherSuites orelse self.config.tls12CipherSuites,
                .extendedMasterSecret = true,
                .resumeSession = opts.tls12Session,
                .rejectDowngrade = false,
                .allowTruncation = opts.allowTruncation,
                .requestOcspStaple = opts.requestOcspStaple orelse self.config.requestOcspStaple,
                .requireOcspStaple = opts.requireOcspStaple orelse self.config.requireOcspStaple,
                .requestSct = opts.requestSct orelse self.config.requestSct,
            });
            errdefer c12.deinit();
            return .{ .allocator = a, .socket = socket, .backend = .{ .tls12 = c12 }, .captureTls12Session = opts.captureSession };
        }

        // Resolve the mTLS identity: the owner's parsed identity when the
        // effective pair matches it, otherwise a per-handshake parse.
        var tempChain: ?certMod.CertificateChain = null;
        defer if (tempChain) |*c| c.deinit();
        var tempKey: ?[]u8 = null;
        defer if (tempKey) |k| {
            std.crypto.secureZero(u8, k);
            a.free(k);
        };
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

        const allowTls12 = minVersion == .tls12 and maxVersion == .tls13;
        var backend = try self.connectNativeOrTls12(socket, host, verify, caPem, opts.caBundle, opts.caBundleLock, alpnList, opts.session, opts.tls12Session, opts.captureSession, idChain, idKeyDer, allowTls12, opts.tls13CipherSuites orelse self.config.tls13CipherSuites, opts.tls12CipherSuites orelse self.config.tls12CipherSuites, effCertPem, effKeyPem, opts.allowTruncation, opts.requestOcspStaple orelse self.config.requestOcspStaple, opts.requireOcspStaple orelse self.config.requireOcspStaple, opts.requestSct orelse self.config.requestSct);
        errdefer switch (backend) {
            .native => |*t| t.deinit(),
            .tls12 => |*t| t.deinit(),
        };
        return .{ .allocator = a, .socket = socket, .backend = backend, .captureTls12Session = opts.captureSession };
    }

    fn serverHelloSelectsTls13(shMsg: []const u8) bool {
        if (shMsg.len < 4 + 35) return false;
        const body = shMsg[4..];
        const sidLen: usize = body[34];
        // server_version (2) + random (32) + sidLen (1) + sid + cipher (2) + comp (1)
        var pos: usize = 35 + sidLen + 3;
        if (pos + 2 > body.len) return false;
        const extLen: usize = std.mem.readInt(u16, body[pos..][0..2], .big);
        pos += 2;
        const extEnd = @min(body.len, pos + extLen);
        while (pos + 4 <= extEnd) {
            const et = std.mem.readInt(u16, body[pos..][0..2], .big);
            const el = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
            pos += 4;
            if (pos + el > extEnd) break;
            if (et == 0x002b and el == 2) {
                return std.mem.readInt(u16, body[pos..][0..2], .big) == 0x0304;
            }
            pos += el;
        }
        return false;
    }

    fn pemEqual(a: ?[]const u8, b: ?[]const u8) bool {
        if (a == null or b == null) return a == null and b == null;
        return a.?.ptr == b.?.ptr and a.?.len == b.?.len;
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
    fn connectNativeOrTls12(
        self: *Client,
        socket: *tcp.Socket,
        host: []const u8,
        verify: transportMod.VerifyMode,
        caPem: ?[]const u8,
        caBundle: ?*std.crypto.Certificate.Bundle,
        caBundleLock: ?*std.Io.RwLock,
        alpnList: []const alpnMod.Protocol,
        session: ?*const sessionMod.ClientSession,
        tls12Session: ?*const tls12Client.ClientSession,
        captureSession: bool,
        idChain: ?*const certMod.CertificateChain,
        idKeyDer: ?[]const u8,
        allowTls12: bool,
        tls13Suites: []const handshakeMod.ClientHello.CipherSuite,
        tls12Suites: []const tls12Cipher.CipherSuite,
        effCertPem: ?[]const u8,
        effKeyPem: ?[]const u8,
        allowTruncation: bool,
        requestOcspStaple: bool,
        requireOcspStaple: bool,
        requestSct: bool,
    ) !Connection.Backend {
        const a = self.allocator;

        var engine = engineMod.Engine.init(a, self.io, .{ .role = .client });
        defer engine.deinit();
        engine.allowTls12Fallback = allowTls12;
        engine.requestOcspStaple = requestOcspStaple;
        engine.requestSct = requestSct;
        if (tls13Suites.len > 0) engine.tls13CipherSuites = tls13Suites;
        var tls12WireBuf: [64]u16 = undefined;
        if (allowTls12 and tls12Suites.len > 0) {
            if (tls12Suites.len > tls12WireBuf.len) return error.InvalidConfig;
            for (tls12Suites, 0..) |s, idx| {
                tls12WireBuf[idx] = @backingInt(s);
            }
            engine.tls12FallbackSuites = tls12WireBuf[0..tls12Suites.len];
        }

        // SNI only for DNS names; IP literals carry none.
        const sni: ?[]const u8 = if (addressMod.Address.parseIp(host)) |_| null else |_| host;
        const nowMsSigned: i64 = clockMod.millisNow(self.io);
        const nowMs: u64 = @intCast(@max(nowMsSigned, 0));

        // For TLS 1.2 fallback, include the session_ticket extension. A usable
        // cached ticket is offered; otherwise an empty extension advertises
        // ticket support so the server can issue one.
        var tls12TicketOffered = false;
        if (allowTls12) {
            if (tls12Session) |s12| {
                if (s12.ticketLen > 0 and s12.ticketUsable(nowMsSigned)) {
                    engine.tls12SessionTicketOffer = s12.ticket();
                    tls12TicketOffered = true;
                }
            }
        }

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

        // ServerHello arrives as one plaintext record. When TLS 1.2 fallback
        // is enabled and the server did not select TLS 1.3 (no supported_versions
        // = 0x0304), continue directly on this socket using native TLS 1.2 with
        // RFC 8446 §4.1.3 downgrade-sentinel enforcement enabled.
        const shRec = try readPlaintextRecord(a, socket);
        defer a.free(shRec);
        if (shRec.len < 4) return error.TlsHandshakeFailed;
        const shMsgLen: usize = 4 + ((@as(usize, shRec[1]) << 16) | (@as(usize, shRec[2]) << 8) | shRec[3]);
        if (shMsgLen > shRec.len) return error.TlsHandshakeFailed;
        const shMsg = shRec[0..shMsgLen];
        const shRest = shRec[shMsgLen..];

        if (allowTls12 and shMsg[0] == @backingInt(handshakeMod.HandshakeType.server_hello) and !serverHelloSelectsTls13(shMsg)) {
            if (ch.len < 38) return error.TlsHandshakeFailed;
            const clientRandom: [32]u8 = ch[6..38].*;
            var c12 = try tls12Client.continueFromServerHello(a, self.io, socket, host, .{
                .verify = verify,
                .caPem = caPem,
                .caBundle = caBundle,
                .caBundleLock = caBundleLock,
                .clientCertPem = effCertPem,
                .clientKeyPem = effKeyPem,
                .alpn = alpnList,
                .cipherSuites = tls12Suites,
                .resumeSession = if (tls12TicketOffered) tls12Session else null,
                .rejectDowngrade = true,
                .allowTruncation = allowTruncation,
                .requestOcspStaple = requestOcspStaple,
                .requireOcspStaple = requireOcspStaple,
                .requestSct = requestSct,
            }, clientRandom, ch, shMsg, shRest);
            errdefer c12.deinit();
            return .{ .tls12 = c12 };
        }

        try engine.processServerHello(shMsg);
        if (engine.hrrPendingGroup != null) {
            const ch2 = try produceHello(&engine, alpnWire, sni, offerSession, nowMs);
            defer a.free(ch2);
            engine.hrrPendingGroup = null;
            try writePlaintextHandshakeRecord(socket, ch2);
            const sh2Rec = try readPlaintextRecord(a, socket);
            defer a.free(sh2Rec);
            if (sh2Rec.len < 4 or sh2Rec[0] != @backingInt(handshakeMod.HandshakeType.server_hello)) return error.TlsHandshakeFailed;
            const sh2Len: usize = (@as(usize, sh2Rec[1]) << 16) | (@as(usize, sh2Rec[2]) << 8) | sh2Rec[3];
            if (4 + sh2Len > sh2Rec.len) return error.TlsHandshakeFailed;
            try engine.processServerHello(sh2Rec[0 .. 4 + sh2Len]);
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
        var sawEe = false;
        var sawCr = false;
        var sawCert = false;
        var sawCv = false;
        var sawFin = false;
        while (!sawFin) {
            try readHandshakeRecord(socket, engine.hsKeys orelse return error.TlsHandshakeFailed, &hsRx, &hsBuf, a);
            if (hsBuf.items.len > 1 << 20) return error.TlsHandshakeFailed;
            while (true) {
                if (hsBuf.items.len < 4) break;
                const t = hsBuf.items[0];
                const blen: usize = (@as(usize, hsBuf.items[1]) << 16) | (@as(usize, hsBuf.items[2]) << 8) | hsBuf.items[3];
                if (blen > (1 << 20) - 4) return error.TlsHandshakeFailed;
                if (hsBuf.items.len < 4 + blen) break;
                const msg = hsBuf.items[0 .. 4 + blen];
                const ee = @backingInt(handshakeMod.HandshakeType.encrypted_extensions);
                const cr = @backingInt(handshakeMod.HandshakeType.certificate_request);
                const cert = @backingInt(handshakeMod.HandshakeType.certificate);
                const cv = @backingInt(handshakeMod.HandshakeType.certificate_verify);
                const fin = @backingInt(handshakeMod.HandshakeType.finished);
                if (t == ee) {
                    if (sawEe or sawCr or sawCert or sawCv or sawFin) return error.TlsHandshakeFailed;
                    try engine.processEncryptedExtensions(msg);
                    sawEe = true;
                } else if (t == cr) {
                    if (!sawEe or sawCr or sawCert or sawCv or sawFin) return error.TlsHandshakeFailed;
                    try engine.processCertificateRequest(msg);
                    sawCr = true;
                } else if (t == cert) {
                    if (!sawEe or sawCert or sawCv or sawFin) return error.TlsHandshakeFailed;
                    // Feeds the transcript AND returns the DERs (single
                    // parse); chain verification happens below.
                    var presented = try engine.processClientCertificate(msg);
                    defer presented.deinit();
                    for (presented.ders) |d| {
                        try certDers.append(a, try a.dupe(u8, d));
                    }
                    sawCert = true;
                } else if (t == cv) {
                    if (!sawCert or sawCv or sawFin) return error.TlsHandshakeFailed;
                    if (certDers.items.len == 0) return error.TlsHandshakeFailed;
                    try engine.processServerCertificateVerify(msg, certDers.items[0]);
                    sawCv = true;
                } else if (t == fin) {
                    if (!sawEe or sawFin) return error.TlsHandshakeFailed;
                    if (engine.resumptionPsk == null and !sawCv) return error.TlsHandshakeFailed;
                    if (engine.resumptionPsk != null and (sawCr or sawCert or sawCv)) return error.TlsHandshakeFailed;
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
            try self.verifyServerChain(verify, caPem, caBundle, caBundleLock, host, certDers.items);
            if (verify != .none) {
                if (engine.stapledOcspDer) |ocspDer| {
                    const nowSec: i64 = @divFloor(clockMod.millisNow(self.io), 1000);
                    ocspMod.verifyStapledOcsp(a, ocspDer, certDers.items, nowSec) catch return error.TlsHandshakeFailed;
                } else if (requireOcspStaple) {
                    return error.TlsHandshakeFailed;
                }
                if (engine.peerSctList) |sctBytes| {
                    const parsedScts = sctMod.parseSctList(a, sctBytes) catch return error.TlsHandshakeFailed;
                    a.free(parsedScts);
                }
            }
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
        return .{ .native = .{
            .socket = socket,
            .allocator = a,
            .io = self.io,
            .alpn = alpn,
            .appKeys = apKeys,
            .suite = engine.selectedSuite,
            .resumed = resumed,
            .allowTruncation = allowTruncation,
            .resumptionMaster = resumptionMaster,
            .captureSession = captureSession,
            .sessionHost = hostCopy,
            .postHandshake = handshakeMod.MessageReassembler.init(a),
            .writeBuf = writeBuf,
            .readBuf = readBufApp,
        } };
    }

    /// Verifies the server certificate chain against the effective trust:
    /// the owner's parsed store when the effective (verify, caPem) pair
    /// matches what was configured, otherwise a per-handshake store built
    /// with exactly the historical policy (shared with the QUIC native
    /// client — see verify.zig).
    fn verifyServerChain(
        self: *Client,
        verify: transportMod.VerifyMode,
        caPem: ?[]const u8,
        caBundle: ?*std.crypto.Certificate.Bundle,
        caBundleLock: ?*std.Io.RwLock,
        host: []const u8,
        ders: []const []const u8,
    ) !void {
        const a = self.allocator;
        if (verify == .none) return;
        if (ders.len == 0) return error.MissingCertificate;
        if (verify == .caBundle and caPem == null and caBundle != null) {
            return verifyMod.verifyServerChainWithBundle(a, self.io, caBundle.?, caBundleLock, host, ders);
        }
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
        var ccsCount: u8 = 0;
        while (true) {
            var hdr: [5]u8 = undefined;
            var have: usize = 0;
            while (have < 5) {
                const n = socket.read(hdr[have..]) catch return error.IoError;
                if (n == 0) return error.TlsHandshakeFailed;
                have += n;
            }
            if (hdr[1] != 0x03 or hdr[2] != 0x03) return error.TlsHandshakeFailed;
            if (hdr[0] == @backingInt(recordMod.ContentType.change_cipher_spec)) {
                // Middlebox-compatibility CCS (RFC 8446 Section 5.4).
                ccsCount += 1;
                if (ccsCount > 2) return error.TlsHandshakeFailed;
                const skipLen: usize = (@as(usize, hdr[3]) << 8) | hdr[4];
                if (skipLen != 1) return error.TlsHandshakeFailed;
                var b: [1]u8 = undefined;
                const n = socket.read(&b) catch return error.IoError;
                if (n != 1 or b[0] != 0x01) return error.TlsHandshakeFailed;
                continue;
            }
            if (hdr[0] != @backingInt(recordMod.ContentType.handshake)) return error.TlsHandshakeFailed;
            const len: usize = (@as(usize, hdr[3]) << 8) | hdr[4];
            if (len > recordMod.maxRecordPlaintext + 16) return error.TlsHandshakeFailed;
            const body = try a.alloc(u8, len);
            errdefer a.free(body);
            var got: usize = 0;
            while (got < len) {
                const n = socket.read(body[got..]) catch return error.IoError;
                if (n == 0) return error.TlsHandshakeFailed;
                got += n;
            }
            return body;
        }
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
        var ccsCount: u8 = 0;
        while (true) {
            var hdr: [5]u8 = undefined;
            var have: usize = 0;
            while (have < 5) {
                const n = socket.read(hdr[have..]) catch return error.IoError;
                if (n == 0) return error.TlsHandshakeFailed;
                have += n;
            }
            if (hdr[1] != 0x03 or hdr[2] != 0x03) return error.TlsHandshakeFailed;
            if (hdr[0] == @backingInt(recordMod.ContentType.change_cipher_spec)) {
                ccsCount += 1;
                if (ccsCount > 2) return error.TlsHandshakeFailed;
                const skipLen: usize = (@as(usize, hdr[3]) << 8) | hdr[4];
                if (skipLen != 1) return error.TlsHandshakeFailed;
                var b: [1]u8 = undefined;
                const n = socket.read(&b) catch return error.IoError;
                if (n != 1 or b[0] != 0x01) return error.TlsHandshakeFailed;
                continue;
            }
            if (hdr[0] != @backingInt(recordMod.ContentType.application_data)) {
                return error.TlsHandshakeFailed;
            }
            const recLen: usize = (@as(usize, hdr[3]) << 8) | hdr[4];
            if (recLen < hsKeys.cipher.tagLen() or
                recLen > recordMod.maxRecordPlaintext + recordMod.maxRecordExpansion + hsKeys.cipher.tagLen())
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
            var plainBuf: [recordMod.maxRecordPlaintext + recordMod.maxRecordExpansion]u8 = undefined;
            defer std.crypto.secureZero(u8, &plainBuf);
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

const testCertPem = @embedFile("../testdata/localhostCert.pem");
const testKeyPem = @embedFile("../testdata/localhostKey.pem");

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
    if (builtin.single_threaded) return;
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

test "unified client captures and resumes TLS 1.2 tickets across version fallback" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    // TLS 1.2-only unified server issuing RFC 5077 tickets.
    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
        .minVersion = .tls12,
        .maxVersion = .tls12,
        .ticketKeys = .{ .current = (@as([32]u8, @splat(0x6C))) },
        .ticketLifetimeSecs = 3600,
    });
    defer server.deinit();
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server, out: *?anyerror) void {
            var resumed: [2]bool = .{ false, false };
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
                resumed[i] = conn.resumed;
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
            if (resumed[0] or !resumed[1]) {
                out.* = error.ResumptionMismatch;
                return;
            }
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });

    // Unified client permits both versions; the server selects TLS 1.2.
    var cli1 = try Client.init(a, ctx.io, .{ .minVersion = .tls12, .maxVersion = .tls13 });
    defer cli1.deinit();
    var sock1 = try tcp.connect(ctx.io, "127.0.0.1", port);
    defer sock1.close();
    var conn1 = try cli1.connect(&sock1, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = testCertPem,
        .captureSession = true,
    });
    defer conn1.deinit();
    try std.testing.expectEqual(errorsMod.Version.tls12, conn1.version());
    try std.testing.expect(!conn1.resumed());
    try conn1.writeAll("ping");
    var buf1: [16]u8 = undefined;
    const n1 = try conn1.read(&buf1);
    try std.testing.expectEqualStrings("pong", buf1[0..n1]);
    var session = conn1.takeCapturedTls12Session() orelse return error.NoTicketCaptured;
    defer session.zero();
    try std.testing.expect(session.ticket().len > 0);

    var cli2 = try Client.init(a, ctx.io, .{ .minVersion = .tls12, .maxVersion = .tls13 });
    defer cli2.deinit();
    var sock2 = try tcp.connect(ctx.io, "127.0.0.1", port);
    defer sock2.close();
    var conn2 = try cli2.connect(&sock2, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = testCertPem,
        .tls12Session = &session,
        .captureSession = true,
    });
    defer conn2.deinit();
    try std.testing.expectEqual(errorsMod.Version.tls12, conn2.version());
    try std.testing.expect(conn2.resumed());
    try conn2.writeAll("ping");
    var buf2: [16]u8 = undefined;
    const n2 = try conn2.read(&buf2);
    try std.testing.expectEqualStrings("pong", buf2[0..n2]);
    var renewed = conn2.takeCapturedTls12Session();
    defer if (renewed) |*s| s.zero();
    try std.testing.expect(renewed != null and renewed.?.ticket().len > 0);

    th.join();
    try std.testing.expect(result == null);
}

test "post-handshake NewSessionTicket is discarded when capture is off" {
    if (builtin.single_threaded) return;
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
    if (builtin.single_threaded) return;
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

test "TLS 1.3 empty application data records are not end of stream" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
    });
    defer server.deinit();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, out: *anyerror!void) void {
            out.* = serve(lst, io, srv);
        }
        fn serve(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server) !void {
            var sock = try lst.accept(io);
            defer sock.close();
            var conn = try srv.accept(&sock);
            defer conn.deinit();
            var buf: [16]u8 = undefined;
            const n = try conn.read(&buf);
            try std.testing.expectEqualStrings("ping", buf[0..n]);

            const empty = try recordMod.encodeRecord(.application_data, "", conn.txSeq, conn.appKeys.serverKeySlice(), &conn.appKeys.serverIv, conn.appKeys.cipher);
            try sock.writeAll(empty.bytes[0..empty.len]);
            conn.txSeq += 1;
            try conn.writeAll("pong");
        }
    };

    var cli = try Client.init(a, ctx.io, .{ .caPem = testCertPem });
    defer cli.deinit();
    var result: anyerror!void = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });
    {
        defer th.join();
        var sock = try tcp.connect(ctx.io, "127.0.0.1", listener.localPort());
        errdefer sock.close();
        var conn = try cli.connect(&sock, "127.0.0.1", .{});
        defer conn.deinit();

        const c = &conn.backend.native;
        const empty = try recordMod.encodeRecord(.application_data, "", c.txSeq, c.appKeys.clientKeySlice(), &c.appKeys.clientIv, c.appKeys.cipher);
        try sock.writeAll(empty.bytes[0..empty.len]);
        c.txSeq += 1;
        try conn.writeAll("ping");

        var buf: [16]u8 = undefined;
        const n = try conn.read(&buf);
        try std.testing.expectEqualStrings("pong", buf[0..n]);
    }
    try result;
}

test "TLS 1.3 client sends close_notify once unless the connection failed" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
    });
    defer server.deinit();

    const Case = enum { deinit, halfClose, failedWrite, failedKeyUpdate };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, case: Case, out: *anyerror!void) void {
            out.* = serve(lst, io, srv, case);
        }
        fn serve(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, case: Case) !void {
            var sock = try lst.accept(io);
            defer sock.close();
            var conn = try srv.accept(&sock);
            defer conn.deinit();
            var buf: [16]u8 = undefined;
            if (case == .deinit or case == .halfClose) {
                try std.testing.expectError(error.TlsCloseNotify, conn.read(&buf));
            }
            if (case == .halfClose) try conn.writeAll("pong");
            if (case == .failedKeyUpdate) {
                try conn.sendKeyUpdate(true);
                try conn.writeAll("ping");
            }
            // Nothing else arrives before the TCP close.
            try std.testing.expectEqual(@as(usize, 0), try sock.read(&buf));
        }
    };

    var cli = try Client.init(a, ctx.io, .{ .caPem = testCertPem });
    defer cli.deinit();

    for (std.enums.values(Case)) |case| {
        var result: anyerror!void = error.NotRun;
        const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, case, &result });
        {
            defer th.join();
            var sock = try tcp.connect(ctx.io, "127.0.0.1", listener.localPort());
            errdefer sock.close();
            var conn = try cli.connect(&sock, "127.0.0.1", .{});
            defer conn.deinit();
            var buf: [16]u8 = undefined;
            switch (case) {
                .deinit => {},
                .halfClose => {
                    conn.backend.native.closeNotify();
                    try std.testing.expectError(error.IoError, conn.writeAll("late"));
                    const n = try conn.read(&buf);
                    try std.testing.expectEqualStrings("pong", buf[0..n]);
                },
                .failedWrite => {
                    sock.shutdownWrite();
                    try std.testing.expectError(error.IoError, conn.writeAll("x"));
                    try std.testing.expect(conn.backend.native.writeClosed);
                },
                .failedKeyUpdate => {
                    sock.shutdownWrite();
                    try std.testing.expectError(error.IoError, conn.read(&buf));
                    try std.testing.expect(conn.backend.native.writeClosed);
                    // Not being able to answer a KeyUpdate doesn't end reading.
                    const n = try conn.read(&buf);
                    try std.testing.expectEqualStrings("ping", buf[0..n]);
                },
            }
        }
        try result;
    }
}

test "TLS 1.2 client sends close_notify on deinit even with allowTruncation" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
        .minVersion = .tls12,
        .maxVersion = .tls12,
    });
    defer server.deinit();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, out: *anyerror!void) void {
            out.* = serve(lst, io, srv);
        }
        fn serve(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server) !void {
            var sock = try lst.accept(io);
            defer sock.close();
            var conn = try srv.accept(&sock);
            defer conn.deinit();
            var buf: [16]u8 = undefined;
            // Server has allowTruncation=false, so 0 proves close_notify arrived.
            try std.testing.expectEqual(@as(usize, 0), try conn.read(&buf));
        }
    };

    var cli = try Client.init(a, ctx.io, .{
        .caPem = testCertPem,
        .minVersion = .tls12,
        .maxVersion = .tls12,
    });
    defer cli.deinit();

    var result: anyerror!void = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &result });
    {
        defer th.join();
        var sock = try tcp.connect(ctx.io, "127.0.0.1", listener.localPort());
        errdefer sock.close();
        var conn = try cli.connect(&sock, "127.0.0.1", .{ .allowTruncation = true });
        defer conn.deinit();
    }
    try result;
}

test "TLS sends nothing after a fatal read error" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    const Case = struct {
        wire: []const u8,
        sendsCloseNotify: bool = false,

        fn failRead(case: @This(), sock: *tcp.Socket, conn: anytype) !void {
            if (case.sendsCloseNotify) sock.setReadTimeoutMs(50);
            var buf: [16]u8 = undefined;
            if (conn.read(&buf)) |_| return error.TestUnexpectedResult else |_| {}
        }

        fn observe(case: @This(), sock: *tcp.Socket) !void {
            try sock.writeAll(case.wire);
            var buf: [64]u8 = undefined;
            const n = try sock.read(&buf);
            try std.testing.expectEqual(case.sendsCloseNotify, n != 0);
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, case: Case, fails: bool, out: *anyerror!void) void {
            out.* = serve(lst, io, srv, case, fails);
        }
        fn serve(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, case: Case, fails: bool) !void {
            var sock = try lst.accept(io);
            defer sock.close();
            var conn = try srv.accept(&sock);
            defer conn.deinit();
            if (!fails) return case.observe(&sock);
            try case.failRead(&sock, &conn);
            conn.sendCloseNotify();
        }
    };

    for ([_]errorsMod.Version{ .tls12, .tls13 }) |version| {
        var server = try serverMod.Server.init(a, ctx.io, .{
            .certificatePem = testCertPem,
            .privateKeyPem = testKeyPem,
            .minVersion = version,
            .maxVersion = version,
        });
        defer server.deinit();
        var cli = try Client.init(a, ctx.io, .{
            .caPem = testCertPem,
            .minVersion = version,
            .maxVersion = version,
        });
        defer cli.deinit();

        for ([_]Case{
            .{ .wire = "\x17\x03\x03\x00\x20" ++ "failsauthentication_failsauthent" },
            .{ .wire = "\x17\x03\x03\xff\xff" }, // too large
            .{ .wire = "\x17\x03\x01\x00\x20" }, // wrong version
            .{ .wire = "", .sendsCloseNotify = true }, // timeout, not fatal
            .{ .wire = "\x17\x03\x03\x00\x20", .sendsCloseNotify = true }, // timeout after the header
        }) |case| {
            for ([_]bool{ false, true }) |serverFails| {
                var result: anyerror!void = error.NotRun;
                const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, case, serverFails, &result });
                {
                    defer th.join();
                    var sock = try tcp.connect(ctx.io, "127.0.0.1", listener.localPort());
                    errdefer sock.close();
                    var conn = try cli.connect(&sock, "127.0.0.1", .{});
                    defer conn.deinit();
                    if (serverFails) try case.observe(&sock) else try case.failRead(&sock, &conn);
                }
                try result;
            }
        }
    }
}

test "TLS 1.3 server sends close_notify once unless a send failed" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    var server = try serverMod.Server.init(a, ctx.io, .{
        .certificatePem = testCertPem,
        .privateKeyPem = testKeyPem,
    });
    defer server.deinit();

    const Case = enum { close, failedWrite, failedKeyUpdate };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, case: Case, out: *anyerror!void) void {
            out.* = serve(lst, io, srv, case);
        }
        fn serve(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, case: Case) !void {
            var sock = try lst.accept(io);
            defer sock.close();
            var conn = try srv.accept(&sock);
            defer conn.deinit();
            var buf: [16]u8 = undefined;
            switch (case) {
                .close => {},
                .failedWrite, .failedKeyUpdate => {
                    sock.shutdownWrite();
                    if (case == .failedWrite) {
                        try std.testing.expectError(error.IoError, conn.writeAll("x"));
                    } else {
                        // Fails to answer the client's KeyUpdate.
                        try std.testing.expectError(error.IoError, conn.read(&buf));
                    }
                    // Would seal an alert with the failed record's nonce.
                    const seq = conn.txSeq;
                    conn.sendCloseNotify();
                    try std.testing.expectEqual(seq, conn.txSeq);
                },
            }
            conn.sendCloseNotify();
            conn.sendCloseNotify();
            try std.testing.expectError(error.IoError, conn.writeAll("late"));
            try std.testing.expectError(error.IoError, conn.sendKeyUpdate(false));
            if (case != .failedWrite) {
                // Not being able to answer a KeyUpdate doesn't end reading.
                const n = try conn.read(&buf);
                try std.testing.expectEqualStrings("ping", buf[0..n]);
            }
        }
    };

    var cli = try Client.init(a, ctx.io, .{ .caPem = testCertPem });
    defer cli.deinit();

    for (std.enums.values(Case)) |case| {
        var result: anyerror!void = error.NotRun;
        const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, case, &result });
        {
            defer th.join();
            var sock = try tcp.connect(ctx.io, "127.0.0.1", listener.localPort());
            errdefer sock.close();
            var conn = try cli.connect(&sock, "127.0.0.1", .{});
            defer conn.deinit();
            const c = &conn.backend.native;
            var buf: [16]u8 = undefined;
            switch (case) {
                .close, .failedKeyUpdate => {
                    var update: [5]u8 = undefined;
                    (handshakeMod.KeyUpdate{ .requestUpdate = true }).encode(&update);
                    const wire = try recordMod.encodeRecord(.handshake, &update, c.txSeq, c.appKeys.clientKeySlice(), &c.appKeys.clientIv, c.appKeys.cipher);
                    try sock.writeAll(wire.bytes[0..wire.len]);
                    try std.testing.expect(c.appKeys.updateClientTrafficKeys());
                    c.txSeq = 0;
                    try conn.writeAll("ping");
                },
                .failedWrite => {},
            }
            // close_notify reads as 0.
            if (case == .close) {
                try std.testing.expectEqual(@as(usize, 0), try conn.read(&buf));
            }
            // Nothing else arrives before the TCP close.
            try std.testing.expectEqual(@as(usize, 0), try sock.read(&buf));
        }
        try result;
    }
}

test "TLS reads stay ended after close_notify or a fatal error" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);

    const Case = enum {
        closeNotify,
        badRecord,
        renegotiation,

        fn check(case: @This(), reader: anytype, writer: anytype, key: []const u8, iv: []const u8) !void {
            const Writer = @TypeOf(writer.*);
            const seq = writer.txSeq;
            switch (case) {
                .closeNotify => {
                    if (@hasDecl(Writer, "closeNotify")) writer.closeNotify() else writer.sendCloseNotify();
                    // Let it wrongly keep sending.
                    writer.txSeq = seq + 1;
                    writer.writeClosed = false;
                },
                .badRecord => try writer.socket.writeAll("\x17\x03\x03\x00\x20" ++ "failsauthentication_failsauthent"),
                .renegotiation => if (@hasField(Writer, "keys")) {
                    var wire: [tls12Record.maxWireLen]u8 = undefined;
                    try writer.socket.writeAll(try tls12Record.seal(.handshake, &.{ 0, 0, 0, 0 }, seq, key, iv, writer.keys.suite, &wire));
                    writer.txSeq = seq + 1;
                } else return,
            }
            // Must never be returned.
            try writer.writeAll("late");

            var buf: [16]u8 = undefined;
            for (0..2) |i| {
                const n: anyerror!usize = reader.read(&buf);
                if (case == .closeNotify) {
                    // The TLS 1.3 server reports close_notify as an error.
                    try std.testing.expectEqual(@as(usize, 0), n catch |err| if (err == error.TlsCloseNotify) 0 else return err);
                } else if (case == .renegotiation and i == 0) {
                    if (n) |_| return error.TestUnexpectedResult else |_| {}
                } else {
                    try std.testing.expectError(error.TlsRecordError, n);
                }
            }
        }
    };
    const ServerConn = serverMod.Server.Connection;
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, sock: *tcp.Socket, out: *anyerror!ServerConn) void {
            out.* = accept(lst, io, srv, sock);
        }
        fn accept(lst: *tcp.Listener, io: std.Io, srv: *serverMod.Server, sock: *tcp.Socket) !ServerConn {
            sock.* = try lst.accept(io);
            errdefer sock.close();
            return try srv.accept(sock);
        }
    };

    for ([_]errorsMod.Version{ .tls12, .tls13 }) |version| {
        var server = try serverMod.Server.init(a, ctx.io, .{
            .certificatePem = testCertPem,
            .privateKeyPem = testKeyPem,
            .minVersion = version,
            .maxVersion = version,
        });
        defer server.deinit();
        var cli = try Client.init(a, ctx.io, .{ .caPem = testCertPem, .minVersion = version, .maxVersion = version });
        defer cli.deinit();

        for (std.enums.values(Case)) |case| {
            for ([_]bool{ false, true }) |serverReads| {
                var serverSock: tcp.Socket = undefined;
                var accepted: anyerror!ServerConn = error.NotRun;
                const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &server, &serverSock, &accepted });
                var sock = try tcp.connect(ctx.io, "127.0.0.1", listener.localPort());
                var conn = cli.connect(&sock, "127.0.0.1", .{}) catch |err| {
                    sock.close();
                    th.join();
                    return err;
                };
                defer conn.deinit();
                th.join();
                var serverConn = try accepted;
                defer serverSock.close();
                defer serverConn.deinit();
                sock.setReadTimeoutMs(2_000);
                serverSock.setReadTimeoutMs(2_000);

                switch (conn.backend) {
                    .native => |*c| if (serverReads)
                        try case.check(&serverConn, c, "", "")
                    else
                        try case.check(&conn, &serverConn, "", ""),
                    .tls12 => |*c| if (serverReads) {
                        try case.check(&serverConn, c, c.keys.clientKeySlice(), c.keys.clientIvSlice());
                    } else {
                        const s = &serverConn.tls12Conn.?;
                        try case.check(&conn, s, s.keys.serverKeySlice(), s.keys.serverIvSlice());
                    },
                }
            }
        }
    }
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
        .resumptionMaster = @as([48]u8, @splat(0x33)),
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
    var expectedSecret: [48]u8 = @splat(0);
    engineMod.hkdfExpandLabel(keys.serverTrafficSecret[0..keys.secretLen], "traffic upd", expectedSecret[0..keys.secretLen]);
    var expectedKey: [32]u8 = undefined;
    engineMod.hkdfExpandLabel(expectedSecret[0..keys.secretLen], "key", expectedKey[0..16]);
    var expectedIv: [12]u8 = undefined;
    engineMod.hkdfExpandLabel(expectedSecret[0..keys.secretLen], "iv", &expectedIv);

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
    if (builtin.single_threaded) return;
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
    if (builtin.single_threaded) return;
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
    if (builtin.single_threaded) return;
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
    if (builtin.single_threaded) return;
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
    if (builtin.single_threaded) return;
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
    var conn = try cli.connect(&sock, "127.0.0.1", .{ .alpn = &.{.@"http/1.1"} });
    defer conn.deinit();
    try std.testing.expect(conn.alpn().? == .@"http/1.1");

    th.join();
    try std.testing.expect(result == null);
}

test "native client presents certificate to requiring server" {
    if (builtin.single_threaded) return;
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
    if (builtin.single_threaded) return;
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
}

test "native TLS client uses the owner's configured CA bundle" {
    if (builtin.single_threaded) return;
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
    });
    defer owner.deinit();

    var addr = try addressMod.Address.parseIp("127.0.0.1");
    addr.port = port;
    var sock = try tcp.connectAddressStream(ctx.io, &addr);
    errdefer sock.close();
    var conn = try owner.connect(&sock, "localhost", .{});
    defer conn.deinit();
    try std.testing.expect(conn.backend == .native);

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

test "native TLS short read returns on keep-alive connection" {
    if (builtin.single_threaded) return;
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
    });
    defer owner.deinit();

    var addr = try addressMod.Address.parseIp("127.0.0.1");
    addr.port = port;
    var sock = try tcp.connectAddressStream(ctx.io, &addr);
    errdefer sock.close();
    var conn = try owner.connect(&sock, "localhost", .{});
    try std.testing.expect(conn.backend == .native);

    try conn.writeAll("ping");
    // The reply is 4 bytes but the buffer is far larger, and the server
    // keeps the socket open: this read must return the 4 available bytes
    // promptly rather than wait for the buffer to fill or the peer to close.
    var big: [8192]u8 = undefined;
    const n = try conn.read(&big);
    try std.testing.expectEqual(@as(usize, 4), n);
    try std.testing.expectEqualStrings("pong", big[0..n]);
    conn.deinit();

    thread.join();
    try std.testing.expect(result == null);
}

test "tls.Client rejects invalid config and partial identity at init" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    try std.testing.expectError(error.InvalidConfig, Client.init(a, io, .{ .caPem = "" }));
    try std.testing.expectError(error.InvalidConfig, Client.init(a, io, .{ .clientCertPem = "cert" }));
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
    if (builtin.single_threaded) return;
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

test "tls.Client validates stapled OCSP response and SCT list over loopback" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const Helper = struct {
        fn appendTlv(out: *std.ArrayList(u8), alloc: Allocator, tag: u8, payload: []const u8) !void {
            try out.append(alloc, tag);
            if (payload.len < 128) {
                try out.append(alloc, @intCast(payload.len));
            } else if (payload.len < 256) {
                try out.appendSlice(alloc, &.{ 0x81, @intCast(payload.len) });
            } else {
                try out.appendSlice(alloc, &.{ 0x82, @intCast(payload.len >> 8), @intCast(payload.len & 0xFF) });
            }
            try out.appendSlice(alloc, payload);
        }

        fn buildSignedOcsp(alloc: Allocator, serial: []const u8, statusTag: u8, keyPem: []const u8) ![]u8 {
            const parsedKey = try keyMod.parsePrivateKeyPem(alloc, keyPem);
            defer {
                std.crypto.secureZero(u8, parsedKey.der);
                alloc.free(parsedKey.der);
            }
            const scalar = try keyMod.parseEcPrivateScalar(alloc, parsedKey.der);
            const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
            const P256 = std.crypto.ecc.P256;
            const kp = EcdsaP256.KeyPair{
                .secret_key = try EcdsaP256.SecretKey.fromBytes(scalar),
                .public_key = .{ .p = try P256.basePoint.mul(scalar, .big) },
            };

            var certIdInner: std.ArrayList(u8) = .empty;
            defer certIdInner.deinit(alloc);
            try appendTlv(&certIdInner, alloc, 0x06, &.{0x00});
            try appendTlv(&certIdInner, alloc, 0x04, &.{});
            try appendTlv(&certIdInner, alloc, 0x04, &.{});
            try appendTlv(&certIdInner, alloc, 0x02, serial);
            var certId: std.ArrayList(u8) = .empty;
            defer certId.deinit(alloc);
            try appendTlv(&certId, alloc, 0x30, certIdInner.items);

            var singleInner: std.ArrayList(u8) = .empty;
            defer singleInner.deinit(alloc);
            try singleInner.appendSlice(alloc, certId.items);
            try appendTlv(&singleInner, alloc, statusTag, &.{});
            try appendTlv(&singleInner, alloc, 0x18, "20260101000000Z");
            var single: std.ArrayList(u8) = .empty;
            defer single.deinit(alloc);
            try appendTlv(&single, alloc, 0x30, singleInner.items);

            var responses: std.ArrayList(u8) = .empty;
            defer responses.deinit(alloc);
            try appendTlv(&responses, alloc, 0x30, single.items);

            var tbsInner: std.ArrayList(u8) = .empty;
            defer tbsInner.deinit(alloc);
            try appendTlv(&tbsInner, alloc, 0x82, &.{ 1, 2, 3, 4 });
            try appendTlv(&tbsInner, alloc, 0x18, "20260101000000Z");
            try tbsInner.appendSlice(alloc, responses.items);
            var tbs: std.ArrayList(u8) = .empty;
            defer tbs.deinit(alloc);
            try appendTlv(&tbs, alloc, 0x30, tbsInner.items);

            const sig = try kp.sign(tbs.items, null);
            var sigDerBuf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
            const sigDer = sig.toDer(&sigDerBuf);
            var bitStrPayload: std.ArrayList(u8) = .empty;
            defer bitStrPayload.deinit(alloc);
            try bitStrPayload.append(alloc, 0x00);
            try bitStrPayload.appendSlice(alloc, sigDer);

            var sigAlgInner: std.ArrayList(u8) = .empty;
            defer sigAlgInner.deinit(alloc);
            try appendTlv(&sigAlgInner, alloc, 0x06, &.{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 });

            var basicInner: std.ArrayList(u8) = .empty;
            defer basicInner.deinit(alloc);
            try basicInner.appendSlice(alloc, tbs.items);
            try appendTlv(&basicInner, alloc, 0x30, sigAlgInner.items);
            try appendTlv(&basicInner, alloc, 0x03, bitStrPayload.items);
            var basic: std.ArrayList(u8) = .empty;
            defer basic.deinit(alloc);
            try appendTlv(&basic, alloc, 0x30, basicInner.items);

            var rbSeqInner: std.ArrayList(u8) = .empty;
            defer rbSeqInner.deinit(alloc);
            try appendTlv(&rbSeqInner, alloc, 0x06, &ocspMod.OID_ID_PKIX_OCSP_BASIC);
            try appendTlv(&rbSeqInner, alloc, 0x04, basic.items);
            var rbSeq: std.ArrayList(u8) = .empty;
            defer rbSeq.deinit(alloc);
            try appendTlv(&rbSeq, alloc, 0x30, rbSeqInner.items);

            var respInner: std.ArrayList(u8) = .empty;
            defer respInner.deinit(alloc);
            try appendTlv(&respInner, alloc, 0x0A, &.{0x00});
            try appendTlv(&respInner, alloc, 0xA0, rbSeq.items);
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(alloc);
            try appendTlv(&out, alloc, 0x30, respInner.items);
            return out.toOwnedSlice(alloc);
        }
    };

    var chain = try certMod.parseCertificateChainPem(a, testCertPem);
    defer chain.deinit();
    const leafSerial = chain.leaf().?.serialNumber().?;

    const goodOcsp = try Helper.buildSignedOcsp(a, leafSerial, 0x80, testKeyPem);
    defer a.free(goodOcsp);
    const revokedOcsp = try Helper.buildSignedOcsp(a, leafSerial, 0x81, testKeyPem);
    defer a.free(revokedOcsp);
    const wrongSerialOcsp = try Helper.buildSignedOcsp(a, &.{0x42}, 0x80, testKeyPem);
    defer a.free(wrongSerialOcsp);
    const forgedOcsp = try a.dupe(u8, goodOcsp);
    defer a.free(forgedOcsp);
    forgedOcsp[forgedOcsp.len - 1] ^= 0xFF;

    // Valid RFC 6962 SCT list containing 1 SCT
    var sctList: [53]u8 = @splat(0);
    std.mem.writeInt(u16, sctList[0..2], 51, .big); // list len
    std.mem.writeInt(u16, sctList[2..4], 49, .big); // sct len
    sctList[4] = 0; // v1
    @memset(sctList[5..37], 0x42); // logId
    std.mem.writeInt(u64, sctList[37..45], 1700000000000, .big); // timestampMs
    std.mem.writeInt(u16, sctList[45..47], 0, .big); // ext len
    sctList[47] = 4; // sha256
    sctList[48] = 3; // ecdsa
    std.mem.writeInt(u16, sctList[49..51], 2, .big); // sig len
    sctList[51] = 0xDE;
    sctList[52] = 0xAD;

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, srv: *serverMod.Server) void {
            var sock = lst.accept(io2) catch return;
            defer sock.close();
            var conn = srv.accept(&sock) catch return;
            defer conn.deinit();
            var buf: [8]u8 = undefined;
            _ = conn.read(&buf) catch return;
            conn.writeAll("ok") catch return;
        }
    };

    // 1. Valid signed OCSP staple + SCT accepted with requireOcspStaple = true
    {
        var listener = try tcp.Listener.bind(ctx.io, 0);
        defer listener.close(ctx.io);
        var srv = try serverMod.Server.init(a, ctx.io, .{
            .certificatePem = testCertPem,
            .privateKeyPem = testKeyPem,
            .ocspResponseDer = goodOcsp,
            .sctListBytes = &sctList,
        });
        defer srv.deinit();
        const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &srv });
        defer th.join();

        var cli = try Client.init(a, ctx.io, .{
            .verify = .caBundle,
            .caPem = testCertPem,
            .requestOcspStaple = true,
            .requireOcspStaple = true,
            .requestSct = true,
        });
        defer cli.deinit();
        var sock = try tcp.connect(ctx.io, "127.0.0.1", listener.localPort());
        defer sock.close();
        var conn = try cli.connect(&sock, "127.0.0.1", .{});
        defer conn.deinit();
        try conn.writeAll("hi");
        var reply: [4]u8 = undefined;
        const n = try conn.read(&reply);
        try std.testing.expectEqualStrings("ok", reply[0..n]);
    }

    // 2. Revoked, wrong-serial, and forged-signature OCSP staples rejected by client
    const badSamples = [_][]const u8{ revokedOcsp, wrongSerialOcsp, forgedOcsp };
    for (badSamples) |bad| {
        var listener = try tcp.Listener.bind(ctx.io, 0);
        defer listener.close(ctx.io);
        var srv = try serverMod.Server.init(a, ctx.io, .{
            .certificatePem = testCertPem,
            .privateKeyPem = testKeyPem,
            .ocspResponseDer = bad,
        });
        defer srv.deinit();
        const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &srv });
        defer th.join();

        var cli = try Client.init(a, ctx.io, .{
            .verify = .caBundle,
            .caPem = testCertPem,
            .requestOcspStaple = true,
        });
        defer cli.deinit();
        var sock = try tcp.connect(ctx.io, "127.0.0.1", listener.localPort());
        defer sock.close();
        try std.testing.expectError(error.TlsHandshakeFailed, cli.connect(&sock, "127.0.0.1", .{}));
    }
}
