//! Native TLS 1.2 (RFC 5246 / RFC 5077 / RFC 5288 / RFC 5746 / RFC 7627 / RFC 7905 / RFC 8422)
//! server over TCP.
//!
//! Supports ECDHE-ECDSA/RSA (X25519 / secp256r1), Extended Master Secret, SCSV
//! renegotiation signaling, RFC 8446 TLS 1.2 downgrade sentinel, mTLS client
//! certificates, session-ID and RFC 5077 stateless ticket resumption, ALPN,
//! and SNI.

const std = @import("std");
const Allocator = std.mem.Allocator;
const X25519 = std.crypto.dh.X25519;
const P256 = std.crypto.ecc.P256;
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const P384 = std.crypto.ecc.P384;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const Ed25519 = std.crypto.sign.Ed25519;

const alpnMod = @import("../common/alpn.zig");
const certMod = @import("../common/certificate.zig");
const keyMod = @import("../common/key.zig");
const keylogMod = @import("../common/keylog.zig");
const rsaMod = @import("../common/rsa.zig");
const transportMod = @import("../common/transport.zig");
const verifyMod = @import("../common/verification.zig");
const trustStoreMod = @import("../common/trust.zig");
const syncMod = @import("../../../common/root.zig").sync;
const clockMod = @import("../../../common/root.zig").clock;
const tcp = @import("../../../sockets/root.zig").tcp;
const cipher = @import("cipher.zig");
const hs = @import("handshake.zig");
const ks = @import("key_schedule.zig");
const rec = @import("record.zig");
const ticketMod = @import("ticket.zig");

pub const Error = error{
    TlsHandshakeFailed,
    TlsRecordError,
    UnsupportedProtocol,
    UnsupportedCipher,
    RenegotiationRejected,
    PrivateKeyInvalid,
    MissingCertificate,
    ClientCertificateRequired,
    ClientCertificateInvalid,
    IoError,
    OutOfMemory,
    SequenceOverflow,
    RecordTooLarge,
    InvalidKeyLength,
    InvalidIvLength,
};

pub const ClientAuthMode = enum {
    disabled,
    optional,
    required,
};

pub const CachedSession = struct {
    sessionId: [32]u8,
    masterSecret: [48]u8,
    suite: cipher.CipherSuite,
    extendedMasterSecret: bool,
    createdMs: u64 = 0,
    lifetimeSecs: u32 = 7200,
    alpnBuf: [16]u8 = @splat(0),
    alpnLen: u8 = 0,
};

/// Bounded thread-safe server-side TLS 1.2 session-ID resumption store.
pub const SessionStore = struct {
    mutex: syncMod.Spinlock = .{},
    entries: [64]?CachedSession = @splat(null),
    nextSlot: usize = 0,

    pub fn put(self: *SessionStore, entry: CachedSession) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.entries[self.nextSlot]) |*old| {
            std.crypto.secureZero(u8, &old.masterSecret);
        }
        self.entries[self.nextSlot] = entry;
        self.nextSlot = (self.nextSlot + 1) % self.entries.len;
    }

    pub fn get(self: *SessionStore, sessionId: []const u8) ?CachedSession {
        if (sessionId.len != 32) return null;
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.entries) |maybe| {
            if (maybe) |e| {
                if (std.crypto.timing_safe.eql([32]u8, e.sessionId, sessionId[0..32].*)) {
                    return e;
                }
            }
        }
        return null;
    }

    pub fn deinit(self: *SessionStore) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (&self.entries) |*slot| {
            if (slot.*) |*e| std.crypto.secureZero(u8, &e.masterSecret);
            slot.* = null;
        }
    }
};

pub const AcceptOptions = struct {
    certificatePem: []const u8,
    privateKeyPem: []const u8,
    alpn: []const alpnMod.Protocol = &alpnMod.DEFAULT_TCP_PREFERENCE,
    customAlpn: []const []const u8 = &.{},
    curves: []const cipher.NamedCurve = &cipher.DEFAULT_CURVES,
    clientAuth: ClientAuthMode = .disabled,
    clientCaPem: ?[]const u8 = null,
    sessionStore: ?*SessionStore = null,
    /// RFC 5077 stateless ticket keys. When set, clients that offer the
    /// session_ticket extension receive a NewSessionTicket after a full
    /// handshake and can resume with the ticket.
    ticketKeys: ?ticketMod.TicketKeys = null,
    /// RFC 5077 ticket_lifetime_hint in seconds. Defaults to `7200`.
    ticketLifetimeSecs: u32 = 7200,
    /// When true, sets RFC 8446 §4.1.3 `DOWNGRD\x01` in ServerHello.random[24..32].
    tls13Enabled: bool = true,
    allowTruncation: bool = false,
    ocspResponseDer: ?[]const u8 = null,
    sctListBytes: ?[]const u8 = null,
    keyLogFile: ?[]const u8 = null,
    keyLogCallback: ?keylogMod.KeyLogCallback = null,
};

const RawRecord = struct { ct: rec.ContentType, fragment: []u8 };

fn readExact(socket: *tcp.Socket, buf: []u8) Error!bool {
    var got: usize = 0;
    while (got < buf.len) {
        const n = socket.read(buf[got..]) catch return error.IoError;
        if (n == 0) {
            if (got == 0) return false;
            return error.TlsRecordError;
        }
        got += n;
    }
    return true;
}

fn readRecord(allocator: Allocator, socket: *tcp.Socket, allowLegacyClientHello: bool) Error!?RawRecord {
    var hdr: [5]u8 = undefined;
    if (!try readExact(socket, &hdr)) return null;
    const ct = rec.ContentType.fromWire(hdr[0]) orelse return error.TlsRecordError;
    // RFC 5246 Appendix E.1 permits an initial ClientHello record to use the
    // TLS 1.0 legacy record version 0x0301. Later records must use 0x0303.
    const versionOk = hdr[1] == 0x03 and (hdr[2] == 0x03 or (allowLegacyClientHello and hdr[2] == 0x01));
    if (!versionOk) return error.UnsupportedProtocol;
    const len = std.mem.readInt(u16, hdr[3..5], .big);
    if (len > rec.maxCiphertext) return error.RecordTooLarge;
    const frag = try allocator.alloc(u8, len);
    errdefer allocator.free(frag);
    if (!try readExact(socket, frag)) return error.TlsRecordError;
    return .{ .ct = ct, .fragment = frag };
}

fn writeHandshakeRecord(socket: *tcp.Socket, msg: []const u8) Error!void {
    var buf: [rec.maxWireLen]u8 = undefined;
    var off: usize = 0;
    while (off < msg.len) {
        const chunk = @min(msg.len - off, rec.maxPlaintext);
        const wire = rec.encodePlain(.handshake, msg[off..][0..chunk], &buf) catch return error.TlsRecordError;
        socket.writeAll(wire) catch return error.IoError;
        off += chunk;
    }
}

fn mapRecErr(err: rec.RecordError) Error {
    return switch (err) {
        error.SequenceOverflow => error.SequenceOverflow,
        error.RecordTooLarge => error.RecordTooLarge,
        error.InvalidKeyLength => error.InvalidKeyLength,
        error.InvalidIvLength => error.InvalidIvLength,
        error.TlsRecordError => error.TlsRecordError,
    };
}

/// Completed native TLS 1.2 server connection borrowing `socket`.
pub const Connection = struct {
    allocator: Allocator,
    io: std.Io,
    socket: *tcp.Socket,
    keys: cipher.TrafficKeys,
    negotiatedAlpn: ?alpnMod.Protocol = null,
    negotiatedAlpnRawBuf: [255]u8 = @splat(0),
    negotiatedAlpnRawLen: u8 = 0,
    serverName: ?[]u8 = null,
    resumed: bool = false,
    extendedMasterSecret: bool = false,
    clientAuthenticated: bool = false,
    txSeq: u64 = 0,
    rxSeq: u64 = 0,
    allowTruncation: bool = false,
    leftoverBuf: [rec.maxPlaintext]u8 = undefined,
    leftoverStart: usize = 0,
    leftoverLen: usize = 0,
    readState: transportMod.ReadState = .open,
    /// No more records may be sent: an alert was sent or a write failed.
    writeClosed: bool = false,

    pub fn alpn(self: *const Connection) ?alpnMod.Protocol {
        return self.negotiatedAlpn;
    }

    pub fn alpnRaw(self: *const Connection) ?[]const u8 {
        return if (self.negotiatedAlpnRawLen > 0) self.negotiatedAlpnRawBuf[0..self.negotiatedAlpnRawLen] else null;
    }

    fn sendEncryptedAlert(self: *Connection, level: u8, desc: u8) void {
        if (self.writeClosed or !self.socket.isAlive()) return;
        self.writeClosed = true;
        var wireBuf: [rec.maxWireLen]u8 = undefined;
        const alertPayload = [_]u8{ level, desc };
        const wire = rec.seal(.alert, &alertPayload, self.txSeq, self.keys.serverKeySlice(), self.keys.serverIvSlice(), self.keys.suite, &wireBuf) catch return;
        self.txSeq +|= 1;
        self.socket.writeAll(wire) catch {};
    }

    pub fn deinit(self: *Connection) void {
        if (self.serverName) |s| self.allocator.free(s);
        std.crypto.secureZero(u8, &self.leftoverBuf);
        self.keys.zero();
    }

    pub fn closeNotify(self: *Connection) void {
        self.sendEncryptedAlert(1, 0);
    }

    pub fn writeAll(self: *Connection, plaintext: []const u8) Error!void {
        if (self.writeClosed) return error.IoError;
        // A failed record may be partly sent; its nonce must not be reused.
        errdefer self.writeClosed = true;
        var wireBuf: [rec.maxWireLen]u8 = undefined;
        var off: usize = 0;
        while (off < plaintext.len) {
            const chunk = @min(plaintext.len - off, rec.maxPlaintext);
            const wire = rec.seal(.application_data, plaintext[off..][0..chunk], self.txSeq, self.keys.serverKeySlice(), self.keys.serverIvSlice(), self.keys.suite, &wireBuf) catch |e| return mapRecErr(e);
            self.socket.writeAll(wire) catch return error.IoError;
            if (self.txSeq == std.math.maxInt(u64)) return error.SequenceOverflow;
            self.txSeq += 1;
            off += chunk;
        }
    }

    pub fn read(self: *Connection, dest: []u8) Error!usize {
        if (dest.len == 0) return 0;
        if (self.leftoverLen > 0) {
            const n = @min(self.leftoverLen, dest.len);
            @memcpy(dest[0..n], self.leftoverBuf[self.leftoverStart..][0..n]);
            self.leftoverStart += n;
            self.leftoverLen -= n;
            if (self.leftoverLen == 0) self.leftoverStart = 0;
            return n;
        }
        switch (self.readState) {
            .open => {},
            .closed => return 0,
            .failed => return error.TlsRecordError,
        }

        // Nothing may be sent after a fatal error (RFC 5246 Section 7.2.2).
        // A socket error such as a timeout is not one.
        var fatal = true;
        errdefer if (fatal) {
            self.readState = .failed;
            self.writeClosed = true;
        };

        while (true) {
            const r = (readRecord(self.allocator, self.socket, false) catch |err| {
                fatal = err != error.IoError;
                return err;
            }) orelse {
                if (self.allowTruncation) return 0;
                return error.TlsRecordError;
            };
            defer self.allocator.free(r.fragment);

            var plainBuf: [rec.maxPlaintext]u8 = undefined;
            defer std.crypto.secureZero(u8, &plainBuf);
            const plain = rec.open(r.ct, r.fragment, self.rxSeq, self.keys.clientKeySlice(), self.keys.clientIvSlice(), self.keys.suite, &plainBuf) catch |e| return mapRecErr(e);
            if (self.rxSeq == std.math.maxInt(u64)) return error.SequenceOverflow;
            self.rxSeq += 1;

            switch (r.ct) {
                .application_data => {
                    if (plain.len == 0) continue;
                    const take = @min(plain.len, dest.len);
                    @memcpy(dest[0..take], plain[0..take]);
                    if (plain.len > take) {
                        const rem = plain.len - take;
                        @memcpy(self.leftoverBuf[0..rem], plain[take..]);
                        self.leftoverStart = 0;
                        self.leftoverLen = rem;
                    }
                    return take;
                },
                .alert => {
                    if (plain.len >= 2 and plain[0] == 1 and plain[1] == 0) {
                        self.readState = .closed;
                        // RFC 5246 Section 7.2.1 requires a close_notify in reply.
                        self.closeNotify();
                        return 0;
                    }
                    return error.TlsRecordError;
                },
                .handshake => {
                    // Reject client-initiated mid-connection renegotiation (ClientHello)
                    // with fatal `no_renegotiation` (100) per RFC 5246 / RFC 5746.
                    self.sendEncryptedAlert(2, 100);
                    return error.RenegotiationRejected;
                },
                else => return error.TlsHandshakeFailed,
            }
        }
    }
};

fn selectAlpn(offered: []const []const u8, prefs: []const alpnMod.Protocol) ?alpnMod.Protocol {
    for (prefs) |p| {
        const name = p.wireName();
        for (offered) |o| {
            if (std.mem.eql(u8, o, name)) return p;
        }
    }
    return null;
}

/// Accepts one native TLS 1.2 handshake (full or resumed) over `socket`.
pub fn accept(
    allocator: Allocator,
    io: std.Io,
    socket: *tcp.Socket,
    opts: AcceptOptions,
) Error!Connection {
    return acceptWithClientHello(allocator, io, socket, opts, null);
}

/// Accepts one native TLS 1.2 handshake over `socket`, optionally reusing an
/// already-read `ClientHello` handshake message (4-byte header + body).
/// Enables single-socket TLS 1.3 / TLS 1.2 version dispatch without re-reading.
pub fn acceptWithClientHello(
    allocator: Allocator,
    io: std.Io,
    socket: *tcp.Socket,
    opts: AcceptOptions,
    initialClientHello: ?[]const u8,
) Error!Connection {
    var chain = certMod.parseCertificateChainPem(allocator, opts.certificatePem) catch return error.MissingCertificate;
    defer chain.deinit();
    if (chain.count() == 0) return error.MissingCertificate;

    const leafCert = chain.leaf() orelse return error.MissingCertificate;
    const certIsRsa = switch (leafCert.parsed.pub_key_algo) {
        .rsaEncryption, .rsassa_pss => true,
        else => false,
    };
    const certIsEd25519 = leafCert.parsed.pub_key_algo == .curveEd25519;
    const certIsP384 = switch (leafCert.parsed.pub_key_algo) {
        .X9_62_id_ecPublicKey => |c| c == .secp384r1,
        else => false,
    };
    var rsaKey = rsaMod.parsePrivateKey(allocator, opts.privateKeyPem) catch null;
    defer if (rsaKey) |*k| k.deinit();
    var ecScalarStorage: [32]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &ecScalarStorage);
    var ecScalar384Storage: [48]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &ecScalar384Storage);
    var edSeedStorage: [32]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &edSeedStorage);
    var ecKpOpt: ?EcdsaP256.KeyPair = null;
    var ec384KpOpt: ?EcdsaP384.KeyPair = null;
    var edKpOpt: ?Ed25519.KeyPair = null;
    if (certIsRsa) {
        if (rsaKey == null) return error.PrivateKeyInvalid;
    } else if (certIsEd25519) {
        edSeedStorage = keyMod.parseEd25519PrivateSeed(allocator, opts.privateKeyPem) catch return error.PrivateKeyInvalid;
        edKpOpt = Ed25519.KeyPair.generateDeterministic(edSeedStorage) catch return error.PrivateKeyInvalid;
    } else if (certIsP384) {
        ecScalar384Storage = keyMod.parseEcPrivateScalar384(allocator, opts.privateKeyPem) catch return error.PrivateKeyInvalid;
        const ecPubPt = P384.basePoint.mul(ecScalar384Storage, .big) catch return error.PrivateKeyInvalid;
        ec384KpOpt = .{
            .secret_key = EcdsaP384.SecretKey.fromBytes(ecScalar384Storage) catch return error.PrivateKeyInvalid,
            .public_key = .{ .p = ecPubPt },
        };
    } else {
        ecScalarStorage = keyMod.parseEcPrivateScalar(allocator, opts.privateKeyPem) catch return error.PrivateKeyInvalid;
        const ecPubPt = P256.basePoint.mul(ecScalarStorage, .big) catch return error.PrivateKeyInvalid;
        ecKpOpt = .{
            .secret_key = EcdsaP256.SecretKey.fromBytes(ecScalarStorage) catch return error.PrivateKeyInvalid,
            .public_key = .{ .p = ecPubPt },
        };
    }

    var transcript: hs.Transcript = .{};
    // Raw handshake bytes retained only when client authentication is enabled
    // so CertificateVerify (RFC 5246 §7.4.8) hashes the raw messages once.
    const keepRaw = opts.clientAuth != .disabled;
    var rawTranscript: std.ArrayList(u8) = .empty;
    defer rawTranscript.deinit(allocator);
    var hsBuf: std.ArrayList(u8) = .empty;
    defer hsBuf.deinit(allocator);

    const HsMsg = struct { msgType: hs.HandshakeType, raw: []u8 };
    const nextHs = struct {
        fn pop(a: Allocator, sock: *tcp.Socket, buf: *std.ArrayList(u8), allowLegacyClientHello: bool) Error!HsMsg {
            while (true) {
                if (buf.items.len >= 4) {
                    const mLen: usize = (@as(usize, buf.items[1]) << 16) |
                        (@as(usize, buf.items[2]) << 8) | buf.items[3];
                    const total = 4 + mLen;
                    if (total > 1024 * 1024) return error.TlsHandshakeFailed;
                    if (buf.items.len >= total) {
                        const mt = hs.HandshakeType.fromWire(buf.items[0]) orelse return error.TlsHandshakeFailed;
                        const owned = a.dupe(u8, buf.items[0..total]) catch return error.OutOfMemory;
                        const rem = buf.items.len - total;
                        if (rem > 0) std.mem.copyForwards(u8, buf.items[0..rem], buf.items[total..]);
                        buf.items.len = rem;
                        return .{ .msgType = mt, .raw = owned };
                    }
                }
                const r = (try readRecord(a, sock, allowLegacyClientHello)) orelse return error.TlsHandshakeFailed;
                defer a.free(r.fragment);
                if (r.ct != .handshake or r.fragment.len == 0) return error.TlsHandshakeFailed;
                buf.appendSlice(a, r.fragment) catch return error.OutOfMemory;
            }
        }
    }.pop;

    // 1. ClientHello (either pre-read by unified server dispatcher or from wire)
    const chMsg: HsMsg = if (initialClientHello) |raw| blk: {
        if (raw.len < 4) return error.TlsHandshakeFailed;
        const mt = hs.HandshakeType.fromWire(raw[0]) orelse return error.TlsHandshakeFailed;
        const owned = allocator.dupe(u8, raw) catch return error.OutOfMemory;
        break :blk .{ .msgType = mt, .raw = owned };
    } else try nextHs(allocator, socket, &hsBuf, true);
    defer allocator.free(chMsg.raw);
    if (chMsg.msgType != .client_hello) return error.TlsHandshakeFailed;
    var ch = hs.decodeClientHelloFor(allocator, chMsg.raw[4..], if (certIsRsa) .rsa else .ecdsa) catch |e| switch (e) {
        error.UnsupportedProtocol => return error.UnsupportedProtocol,
        else => return error.TlsHandshakeFailed,
    };
    defer ch.deinit();
    const suite = ch.selectedSuite orelse return error.UnsupportedCipher;
    const selectedCustomAlpn: ?[]const u8 = if (ch.alpnList.len > 0 and opts.customAlpn.len > 0)
        alpnMod.negotiateServerWire(opts.customAlpn, ch.alpnList)
    else
        null;
    const selectedAlpn: ?alpnMod.Protocol = if (selectedCustomAlpn) |nm|
        alpnMod.Protocol.fromWire(nm)
    else if (ch.alpnList.len > 0 and opts.customAlpn.len == 0)
        selectAlpn(ch.alpnList, opts.alpn)
    else
        null;
    const selectedAlpnWire: []const u8 = selectedCustomAlpn orelse if (selectedAlpn) |p| p.wireName() else "";
    var alpnRawBuf: [255]u8 = @splat(0);
    var alpnRawLen: u8 = 0;
    if (selectedAlpnWire.len > 0) {
        const cl = @min(selectedAlpnWire.len, alpnRawBuf.len);
        @memcpy(alpnRawBuf[0..cl], selectedAlpnWire[0..cl]);
        alpnRawLen = @intCast(cl);
    }
    transcript.update(chMsg.raw);
    if (keepRaw) rawTranscript.appendSlice(allocator, chMsg.raw) catch return error.OutOfMemory;

    var serverRandom: [32]u8 = undefined;
    io.randomSecure(&serverRandom) catch return error.TlsHandshakeFailed;
    if (opts.tls13Enabled) @memcpy(serverRandom[24..32], &hs.tls12DowngradeSentinel);

    const usedEms = ch.extendedMasterSecret;
    const nowMs: u64 = @intCast(@max(clockMod.millisNow(io), 0));

    var resumeMasterOpt: ?[48]u8 = null;
    defer if (resumeMasterOpt) |*m| std.crypto.secureZero(u8, m);
    var resumeSidBuf: [32]u8 = @splat(0);
    var resumeSidLen: u8 = 0;
    var resumeRenewTicket = false;

    // RFC 5077 ticket resumption. When a non-empty ticket is presented the
    // server MUST NOT fall back to stateful session-ID resumption (§3.4).
    const presentedTicket: ?[]const u8 = if (ch.ticketSupport) ch.sessionTicket else null;
    if (presentedTicket) |blob| {
        if (opts.ticketKeys) |keys| {
            if (keys.open(blob, nowMs)) |opened_val| {
                var opened = opened_val;
                defer std.crypto.secureZero(u8, &opened.masterSecret);
                const alpnMatches = std.mem.eql(u8, selectedAlpnWire, opened.alpnName());
                if (opened.suite == suite and opened.extendedMasterSecret == usedEms and alpnMatches) {
                    resumeMasterOpt = opened.masterSecret;
                    if (ch.sessionIdLen > 0) {
                        @memcpy(resumeSidBuf[0..ch.sessionIdLen], ch.sessionId());
                        resumeSidLen = ch.sessionIdLen;
                    }
                    resumeRenewTicket = true;
                }
            } else |_| {}
        }
    } else if (opts.sessionStore) |store| {
        if (store.get(ch.sessionId())) |cached| {
            const lifeMs = @as(u64, cached.lifetimeSecs) *| 1000;
            const fresh = cached.lifetimeSecs > 0 and (cached.createdMs == 0 or (nowMs >= cached.createdMs and nowMs - cached.createdMs <= lifeMs));
            const alpnOk = std.mem.eql(u8, selectedAlpnWire, cached.alpnBuf[0..cached.alpnLen]);
            if (fresh and alpnOk and cached.suite == suite and cached.extendedMasterSecret == usedEms) {
                resumeMasterOpt = cached.masterSecret;
                resumeSidBuf = cached.sessionId;
                resumeSidLen = 32;
            }
        }
    }

    // Abbreviated resumption handshake for a valid ticket or stored session ID.
    if (resumeMasterOpt) |masterCopy| {
        var master = masterCopy;
        defer std.crypto.secureZero(u8, &master);
        const resumedSid: []const u8 = resumeSidBuf[0..resumeSidLen];
        const shMsg = hs.encodeServerHello(allocator, .{
            .random = serverRandom,
            .sessionId = resumedSid,
            .suite = suite,
            .alpn = selectedAlpn,
            .customAlpn = selectedCustomAlpn,
            .extendedMasterSecret = usedEms,
            .renegotiationInfo = ch.renegotiationInfo,
            .sessionTicket = resumeRenewTicket,
        }) catch return error.OutOfMemory;
        defer allocator.free(shMsg);
        transcript.update(shMsg);
        try writeHandshakeRecord(socket, shMsg);

        // RFC 5077 §3.3 permits renewing the ticket in an abbreviated
        // handshake before ChangeCipherSpec. The renewed ticket enters the
        // transcript used by Finished.
        if (resumeRenewTicket) {
            const ticketKeys = opts.ticketKeys orelse return error.TlsHandshakeFailed;
            const newTicket = ticketKeys.seal(
                io,
                master,
                suite,
                usedEms,
                selectedAlpnWire,
                nowMs,
                opts.ticketLifetimeSecs,
            ) catch return error.TlsHandshakeFailed;
            const nstMsg = hs.encodeNewSessionTicket(allocator, opts.ticketLifetimeSecs, &newTicket) catch return error.OutOfMemory;
            defer allocator.free(nstMsg);
            transcript.update(nstMsg);
            try writeHandshakeRecord(socket, nstMsg);
        }

        keylogMod.emit(io, opts.keyLogFile, opts.keyLogCallback, .CLIENT_RANDOM, ch.random, &master);
        var keys = ks.deriveKeyBlock(suite, master, ch.random, serverRandom);
        errdefer keys.zero();

        var ccsBuf: [6]u8 = undefined;
        const ccsWire = rec.encodePlain(.change_cipher_spec, &.{1}, &ccsBuf) catch return error.TlsRecordError;
        socket.writeAll(ccsWire) catch return error.IoError;

        const sVerify = if (suite.usesSha384())
            ks.computeVerifyData(suite, master, false, &transcript.finish384())
        else
            ks.computeVerifyData(suite, master, false, &transcript.finish256());
        const sFinMsg = hs.encodeFinished(allocator, sVerify) catch return error.OutOfMemory;
        defer allocator.free(sFinMsg);
        transcript.update(sFinMsg);
        var wireBuf: [rec.maxWireLen]u8 = undefined;
        const sFinWire = rec.seal(.handshake, sFinMsg, 0, keys.serverKeySlice(), keys.serverIvSlice(), suite, &wireBuf) catch |e| return mapRecErr(e);
        socket.writeAll(sFinWire) catch return error.IoError;

        const cCcs = (try readRecord(allocator, socket, false)) orelse return error.TlsHandshakeFailed;
        defer allocator.free(cCcs.fragment);
        if (cCcs.ct != .change_cipher_spec or cCcs.fragment.len != 1 or cCcs.fragment[0] != 1) {
            return error.TlsHandshakeFailed;
        }
        const cFinRec = (try readRecord(allocator, socket, false)) orelse return error.TlsHandshakeFailed;
        defer allocator.free(cFinRec.fragment);
        if (cFinRec.ct != .handshake) return error.TlsHandshakeFailed;
        var plainBuf: [rec.maxPlaintext]u8 = undefined;
        defer std.crypto.secureZero(u8, &plainBuf);
        const cFinPlain = rec.open(.handshake, cFinRec.fragment, 0, keys.clientKeySlice(), keys.clientIvSlice(), suite, &plainBuf) catch |e| return mapRecErr(e);
        if (cFinPlain.len != 16 or cFinPlain[0] != @backingInt(hs.HandshakeType.finished) or cFinPlain[3] != 12) {
            return error.TlsHandshakeFailed;
        }
        const expectCli = if (suite.usesSha384())
            ks.computeVerifyData(suite, master, true, &transcript.finish384())
        else
            ks.computeVerifyData(suite, master, true, &transcript.finish256());
        if (!std.crypto.timing_safe.eql([12]u8, cFinPlain[4..16].*, expectCli)) {
            return error.TlsHandshakeFailed;
        }

        const sniOwned: ?[]u8 = if (ch.serverName) |s| allocator.dupe(u8, s) catch return error.OutOfMemory else null;
        return .{
            .allocator = allocator,
            .io = io,
            .socket = socket,
            .keys = keys,
            .negotiatedAlpn = selectedAlpn,
            .negotiatedAlpnRawBuf = alpnRawBuf,
            .negotiatedAlpnRawLen = alpnRawLen,
            .serverName = sniOwned,
            .resumed = true,
            .extendedMasterSecret = usedEms,
            .txSeq = 1,
            .rxSeq = 1,
            .allowTruncation = opts.allowTruncation,
        };
    }

    // On a full handshake with ticket support, issue a stateless ticket when
    // key material is configured. RFC 5077 §3.4: the ServerHello session ID
    // is empty when issuing a ticket.
    const issueTicket = opts.ticketKeys != null and opts.ticketLifetimeSecs > 0 and ch.ticketSupport;

    // Issue a fresh 32-byte session ID when stateful resumption is enabled
    // and no ticket is being issued.
    var newSid: [32]u8 = undefined;
    const issuedSid: []const u8 = if (opts.sessionStore != null and !issueTicket) blk: {
        io.randomSecure(&newSid) catch return error.TlsHandshakeFailed;
        break :blk &newSid;
    } else &.{};

    const sendOcsp = ch.requestsOcsp and opts.ocspResponseDer != null;
    const sendSct: ?[]const u8 = if (ch.requestsSct) opts.sctListBytes else null;

    // 2. ServerHello
    const shMsg = hs.encodeServerHello(allocator, .{
        .random = serverRandom,
        .sessionId = issuedSid,
        .suite = suite,
        .alpn = selectedAlpn,
        .customAlpn = selectedCustomAlpn,
        .extendedMasterSecret = usedEms,
        .renegotiationInfo = ch.renegotiationInfo,
        .sessionTicket = issueTicket,
        .statusRequest = sendOcsp,
        .sctList = sendSct,
    }) catch return error.OutOfMemory;
    defer allocator.free(shMsg);
    transcript.update(shMsg);
    if (keepRaw) rawTranscript.appendSlice(allocator, shMsg) catch return error.OutOfMemory;
    try writeHandshakeRecord(socket, shMsg);

    // 3. Certificate
    const certMsg = hs.encodeCertificate(allocator, chain.certs) catch return error.OutOfMemory;
    defer allocator.free(certMsg);
    transcript.update(certMsg);
    if (keepRaw) rawTranscript.appendSlice(allocator, certMsg) catch return error.OutOfMemory;
    try writeHandshakeRecord(socket, certMsg);

    // 3b. Optional CertificateStatus (OCSP stapling, RFC 6066 §8)
    if (sendOcsp) {
        const csMsg = hs.encodeCertificateStatus(allocator, opts.ocspResponseDer.?) catch return error.OutOfMemory;
        defer allocator.free(csMsg);
        transcript.update(csMsg);
        if (keepRaw) rawTranscript.appendSlice(allocator, csMsg) catch return error.OutOfMemory;
        try writeHandshakeRecord(socket, csMsg);
    }

    // 4. ECDHE keypair + ServerKeyExchange
    const curve: cipher.NamedCurve = blkCurve: {
        const pref = if (opts.curves.len > 0) opts.curves else &cipher.DEFAULT_CURVES;
        const anyOffered = ch.supportsX25519 or ch.supportsP256 or ch.supportsP384;
        if (!anyOffered) break :blkCurve pref[0];
        for (pref) |c| {
            switch (c) {
                .x25519 => if (ch.supportsX25519) break :blkCurve .x25519,
                .secp256r1 => if (ch.supportsP256) break :blkCurve .secp256r1,
                .secp384r1 => if (ch.supportsP384) break :blkCurve .secp384r1,
            }
        }
        return error.TlsHandshakeFailed;
    };
    var xSecret: [32]u8 = undefined;
    var pScalar: [32]u8 = undefined;
    var p384Scalar: [48]u8 = undefined;
    defer std.crypto.secureZero(u8, &xSecret);
    defer std.crypto.secureZero(u8, &pScalar);
    defer std.crypto.secureZero(u8, &p384Scalar);

    var serverPubBuf: [97]u8 = undefined;
    var serverPubLen: usize = 0;
    switch (curve) {
        .x25519 => {
            var seed: [32]u8 = undefined;
            io.randomSecure(&seed) catch return error.TlsHandshakeFailed;
            const kp = X25519.KeyPair.generateDeterministic(seed);
            std.crypto.secureZero(u8, &seed);
            xSecret = kp.secret_key;
            @memcpy(serverPubBuf[0..32], &kp.public_key);
            serverPubLen = 32;
        },
        .secp256r1 => {
            io.randomSecure(&pScalar) catch return error.TlsHandshakeFailed;
            const pt = P256.basePoint.mul(pScalar, .big) catch return error.TlsHandshakeFailed;
            const sec1 = pt.toUncompressedSec1();
            @memcpy(serverPubBuf[0..65], &sec1);
            serverPubLen = 65;
        },
        .secp384r1 => {
            io.randomSecure(&p384Scalar) catch return error.TlsHandshakeFailed;
            const pt = P384.basePoint.mul(p384Scalar, .big) catch return error.TlsHandshakeFailed;
            const sec1 = pt.toUncompressedSec1();
            @memcpy(serverPubBuf[0..97], &sec1);
            serverPubLen = 97;
        },
    }

    var paramsBuf: [4 + 97]u8 = undefined;
    paramsBuf[0] = 3;
    std.mem.writeInt(u16, paramsBuf[1..3], @backingInt(curve), .big);
    paramsBuf[3] = @intCast(serverPubLen);
    @memcpy(paramsBuf[4..][0..serverPubLen], serverPubBuf[0..serverPubLen]);
    const params = paramsBuf[0 .. 4 + serverPubLen];

    var sigBuf: [rsaMod.max_modulus_len]u8 = undefined;
    var sigDerBuf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
    var skeSigAlg: u16 = cipher.sigAlgEcdsaP256Sha256;
    var skeSig: []const u8 = undefined;
    if (rsaKey) |*rk| {
        var signed: [32 + 32 + 4 + 97]u8 = undefined;
        @memcpy(signed[0..32], &ch.random);
        @memcpy(signed[32..64], &serverRandom);
        @memcpy(signed[64..][0..params.len], params);
        const content = signed[0 .. 64 + params.len];
        if (ch.sigRsaPssRsaeSha256) {
            skeSigAlg = cipher.sigAlgRsaPssRsaeSha256;
            const n = rsaMod.signPss(rk, .sha256, content, io, &sigBuf) catch return error.TlsHandshakeFailed;
            skeSig = sigBuf[0..n];
        } else if (ch.sigRsaPssRsaeSha384) {
            skeSigAlg = cipher.sigAlgRsaPssRsaeSha384;
            const n = rsaMod.signPss(rk, .sha384, content, io, &sigBuf) catch return error.TlsHandshakeFailed;
            skeSig = sigBuf[0..n];
        } else if (ch.sigRsaPssRsaeSha512) {
            skeSigAlg = cipher.sigAlgRsaPssRsaeSha512;
            const n = rsaMod.signPss(rk, .sha512, content, io, &sigBuf) catch return error.TlsHandshakeFailed;
            skeSig = sigBuf[0..n];
        } else if (ch.sigRsaPkcs1Sha256) {
            skeSigAlg = cipher.sigAlgRsaPkcs1Sha256;
            const n = rsaMod.signPkcs1(rk, .sha256, content, io, &sigBuf) catch return error.TlsHandshakeFailed;
            skeSig = sigBuf[0..n];
        } else if (ch.sigRsaPkcs1Sha384) {
            skeSigAlg = cipher.sigAlgRsaPkcs1Sha384;
            const n = rsaMod.signPkcs1(rk, .sha384, content, io, &sigBuf) catch return error.TlsHandshakeFailed;
            skeSig = sigBuf[0..n];
        } else if (ch.sigRsaPkcs1Sha512) {
            skeSigAlg = cipher.sigAlgRsaPkcs1Sha512;
            const n = rsaMod.signPkcs1(rk, .sha512, content, io, &sigBuf) catch return error.TlsHandshakeFailed;
            skeSig = sigBuf[0..n];
        } else return error.TlsHandshakeFailed;
    } else if (edKpOpt) |edKp| {
        if (!ch.sigEd25519) return error.TlsHandshakeFailed;
        var signed: [32 + 32 + 4 + 97]u8 = undefined;
        @memcpy(signed[0..32], &ch.random);
        @memcpy(signed[32..64], &serverRandom);
        @memcpy(signed[64..][0..params.len], params);
        const sig = edKp.sign(signed[0 .. 64 + params.len], null) catch return error.TlsHandshakeFailed;
        const edBytes = sig.toBytes();
        @memcpy(sigBuf[0..edBytes.len], &edBytes);
        skeSigAlg = cipher.sigAlgEd25519;
        skeSig = sigBuf[0..edBytes.len];
    } else if (ec384KpOpt) |ec384Kp| {
        if (!ch.sigEcdsaP384Sha384) return error.TlsHandshakeFailed;
        var signerNoise: [EcdsaP384.noise_length]u8 = undefined;
        io.randomSecure(&signerNoise) catch return error.TlsHandshakeFailed;
        var signer = ec384Kp.signer(signerNoise) catch return error.TlsHandshakeFailed;
        signer.update(&ch.random);
        signer.update(&serverRandom);
        signer.update(params);
        const sig = signer.finalize() catch return error.TlsHandshakeFailed;
        skeSigAlg = cipher.sigAlgEcdsaP384Sha384;
        skeSig = sig.toDer(&sigDerBuf);
    } else {
        if (!ch.sigEcdsaP256Sha256) return error.TlsHandshakeFailed;
        const ecKp = ecKpOpt orelse return error.PrivateKeyInvalid;
        var signerNoise: [EcdsaP256.noise_length]u8 = undefined;
        io.randomSecure(&signerNoise) catch return error.TlsHandshakeFailed;
        var signer = ecKp.signer(signerNoise) catch return error.TlsHandshakeFailed;
        signer.update(&ch.random);
        signer.update(&serverRandom);
        signer.update(params);
        const sig = signer.finalize() catch return error.TlsHandshakeFailed;
        var sig256DerBuf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
        const s = sig.toDer(&sig256DerBuf);
        @memcpy(sigDerBuf[0..s.len], s);
        skeSig = sigDerBuf[0..s.len];
    }

    const skeMsg = hs.encodeServerKeyExchange(allocator, curve, serverPubBuf[0..serverPubLen], skeSigAlg, skeSig) catch return error.OutOfMemory;
    defer allocator.free(skeMsg);
    transcript.update(skeMsg);
    if (keepRaw) rawTranscript.appendSlice(allocator, skeMsg) catch return error.OutOfMemory;
    try writeHandshakeRecord(socket, skeMsg);

    // 5. Optional CertificateRequest (mTLS)
    if (opts.clientAuth != .disabled) {
        const crMsg = hs.encodeCertificateRequest(allocator) catch return error.OutOfMemory;
        defer allocator.free(crMsg);
        transcript.update(crMsg);
        if (keepRaw) rawTranscript.appendSlice(allocator, crMsg) catch return error.OutOfMemory;
        try writeHandshakeRecord(socket, crMsg);
    }

    // 6. ServerHelloDone
    const shdMsg = hs.encodeServerHelloDone(allocator) catch return error.OutOfMemory;
    defer allocator.free(shdMsg);
    transcript.update(shdMsg);
    if (keepRaw) rawTranscript.appendSlice(allocator, shdMsg) catch return error.OutOfMemory;
    try writeHandshakeRecord(socket, shdMsg);

    // 7. Optional Client Certificate (mTLS)
    var clientLeafDer: ?[]u8 = null;
    defer if (clientLeafDer) |d| allocator.free(d);
    var clientAuthenticated = false;
    var nextMsg = try nextHs(allocator, socket, &hsBuf, false);
    var nextOwned = true;
    defer if (nextOwned) allocator.free(nextMsg.raw);

    if (opts.clientAuth != .disabled) {
        if (nextMsg.msgType != .certificate) return error.TlsHandshakeFailed;
        const cDers = hs.decodeCertificate(allocator, nextMsg.raw[4..]) catch return error.ClientCertificateInvalid;
        defer {
            for (cDers) |d| allocator.free(d);
            allocator.free(cDers);
        }
        transcript.update(nextMsg.raw);
        if (keepRaw) rawTranscript.appendSlice(allocator, nextMsg.raw) catch return error.OutOfMemory;
        if (cDers.len == 0) {
            if (opts.clientAuth == .required) return error.ClientCertificateRequired;
        } else {
            var trust = trustStoreMod.TrustStore.init(allocator, io);
            defer trust.deinit();
            if (opts.clientCaPem) |pem| {
                trust.addCertPem(pem) catch return error.ClientCertificateInvalid;
            } else {
                trust.loadSystemTrust() catch return error.ClientCertificateInvalid;
            }
            const cliChain = certMod.CertificateChain{ .certs = cDers, .allocator = allocator };
            const nowSec: i64 = @divFloor(clockMod.millisNow(io), 1000);
            verifyMod.verifyCertificateChain(cliChain, &trust, null, nowSec) catch return error.ClientCertificateInvalid;
            clientLeafDer = allocator.dupe(u8, cDers[0]) catch return error.OutOfMemory;
        }
        allocator.free(nextMsg.raw);
        nextOwned = false;
        nextMsg = try nextHs(allocator, socket, &hsBuf, false);
        nextOwned = true;
    }

    // 8. ClientKeyExchange
    if (nextMsg.msgType != .client_key_exchange) return error.TlsHandshakeFailed;
    const peerPub = hs.decodeClientKeyExchange(nextMsg.raw[4..]) catch return error.TlsHandshakeFailed;
    transcript.update(nextMsg.raw);
    if (keepRaw) rawTranscript.appendSlice(allocator, nextMsg.raw) catch return error.OutOfMemory;

    var pmsBuf: [48]u8 = undefined;
    defer std.crypto.secureZero(u8, &pmsBuf);
    var pmsLen: usize = 32;
    switch (curve) {
        .x25519 => {
            if (peerPub.len != 32) return error.TlsHandshakeFailed;
            const ss = X25519.scalarmult(xSecret, peerPub[0..32].*) catch return error.TlsHandshakeFailed;
            @memcpy(pmsBuf[0..32], &ss);
            pmsLen = 32;
        },
        .secp256r1 => {
            if (peerPub.len != 65 or peerPub[0] != 0x04) return error.TlsHandshakeFailed;
            const peerPt = P256.fromSec1(peerPub) catch return error.TlsHandshakeFailed;
            const sharedPt = peerPt.mul(pScalar, .big) catch return error.TlsHandshakeFailed;
            const ss = sharedPt.affineCoordinates().x.toBytes(.big);
            @memcpy(pmsBuf[0..32], &ss);
            pmsLen = 32;
        },
        .secp384r1 => {
            if (peerPub.len != 97 or peerPub[0] != 0x04) return error.TlsHandshakeFailed;
            const peerPt = P384.fromSec1(peerPub) catch return error.TlsHandshakeFailed;
            const sharedPt = peerPt.mul(p384Scalar, .big) catch return error.TlsHandshakeFailed;
            const ss = sharedPt.affineCoordinates().x.toBytes(.big);
            @memcpy(pmsBuf[0..48], &ss);
            pmsLen = 48;
        },
    }
    const pms = pmsBuf[0..pmsLen];

    var master = if (usedEms)
        (if (suite.usesSha384())
            ks.deriveExtendedMasterSecret(suite, pms, &transcript.finish384())
        else
            ks.deriveExtendedMasterSecret(suite, pms, &transcript.finish256()))
    else
        ks.deriveMasterSecret(suite, pms, ch.random, serverRandom);
    defer std.crypto.secureZero(u8, &master);
    keylogMod.emit(io, opts.keyLogFile, opts.keyLogCallback, .CLIENT_RANDOM, ch.random, &master);

    // 9. Client CertificateVerify (mTLS)
    if (clientLeafDer) |leafBytes| {
        const cvMsg = try nextHs(allocator, socket, &hsBuf, false);
        defer allocator.free(cvMsg.raw);
        if (cvMsg.msgType != .certificate_verify) return error.ClientCertificateInvalid;
        const cv = hs.decodeCertificateVerify(cvMsg.raw[4..]) catch return error.ClientCertificateInvalid;
        if (cv.sigAlg == cipher.sigAlgEcdsaP256Sha256 or cv.sigAlg == cipher.sigAlgEcdsaP384Sha384) {
            var leaf = certMod.X509Certificate.parseDer(leafBytes) catch return error.ClientCertificateInvalid;
            const leafCurve = switch (leaf.parsed.pub_key_algo) {
                .X9_62_id_ecPublicKey => |c| c,
                else => return error.ClientCertificateInvalid,
            };
            const useSha384 = cv.sigAlg == cipher.sigAlgEcdsaP384Sha384;
            switch (leafCurve) {
                .X9_62_prime256v1 => {
                    if (useSha384) {
                        const Ecdsa256_384 = std.crypto.sign.ecdsa.Ecdsa(P256, std.crypto.hash.sha2.Sha384);
                        const pubKey = Ecdsa256_384.PublicKey.fromSec1(leaf.parsed.pubKey()) catch return error.ClientCertificateInvalid;
                        const cvSig = Ecdsa256_384.Signature.fromDer(cv.signature) catch return error.ClientCertificateInvalid;
                        var verifier = cvSig.verifier(pubKey) catch return error.ClientCertificateInvalid;
                        verifier.update(rawTranscript.items);
                        verifier.verify() catch return error.ClientCertificateInvalid;
                    } else {
                        const pubKey = EcdsaP256.PublicKey.fromSec1(leaf.parsed.pubKey()) catch return error.ClientCertificateInvalid;
                        const cvSig = EcdsaP256.Signature.fromDer(cv.signature) catch return error.ClientCertificateInvalid;
                        var verifier = cvSig.verifier(pubKey) catch return error.ClientCertificateInvalid;
                        verifier.update(rawTranscript.items);
                        verifier.verify() catch return error.ClientCertificateInvalid;
                    }
                },
                .secp384r1 => {
                    if (useSha384) {
                        const pubKey = EcdsaP384.PublicKey.fromSec1(leaf.parsed.pubKey()) catch return error.ClientCertificateInvalid;
                        const cvSig = EcdsaP384.Signature.fromDer(cv.signature) catch return error.ClientCertificateInvalid;
                        var verifier = cvSig.verifier(pubKey) catch return error.ClientCertificateInvalid;
                        verifier.update(rawTranscript.items);
                        verifier.verify() catch return error.ClientCertificateInvalid;
                    } else {
                        const Ecdsa384_256 = std.crypto.sign.ecdsa.Ecdsa(P384, std.crypto.hash.sha2.Sha256);
                        const pubKey = Ecdsa384_256.PublicKey.fromSec1(leaf.parsed.pubKey()) catch return error.ClientCertificateInvalid;
                        const cvSig = Ecdsa384_256.Signature.fromDer(cv.signature) catch return error.ClientCertificateInvalid;
                        var verifier = cvSig.verifier(pubKey) catch return error.ClientCertificateInvalid;
                        verifier.update(rawTranscript.items);
                        verifier.verify() catch return error.ClientCertificateInvalid;
                    }
                },
                else => return error.ClientCertificateInvalid,
            }
        } else if (cv.sigAlg == cipher.sigAlgEd25519) {
            var leaf = certMod.X509Certificate.parseDer(leafBytes) catch return error.ClientCertificateInvalid;
            if (leaf.parsed.pub_key_algo != .curveEd25519) return error.ClientCertificateInvalid;
            if (cv.signature.len != Ed25519.Signature.encoded_length) return error.ClientCertificateInvalid;
            const pubBytes = leaf.parsed.pubKey();
            if (pubBytes.len != Ed25519.PublicKey.encoded_length) return error.ClientCertificateInvalid;
            const pubKey = Ed25519.PublicKey.fromBytes(pubBytes[0..Ed25519.PublicKey.encoded_length].*) catch return error.ClientCertificateInvalid;
            const cvSig = Ed25519.Signature.fromBytes(cv.signature[0..Ed25519.Signature.encoded_length].*);
            cvSig.verify(rawTranscript.items, pubKey) catch return error.ClientCertificateInvalid;
        } else if (cv.sigAlg == cipher.sigAlgRsaPssRsaeSha256) {
            rsaMod.verifyPss(leafBytes, rawTranscript.items, cv.signature, .sha256) catch return error.ClientCertificateInvalid;
        } else if (cv.sigAlg == cipher.sigAlgRsaPssRsaeSha384) {
            rsaMod.verifyPss(leafBytes, rawTranscript.items, cv.signature, .sha384) catch return error.ClientCertificateInvalid;
        } else if (cv.sigAlg == cipher.sigAlgRsaPssRsaeSha512) {
            rsaMod.verifyPss(leafBytes, rawTranscript.items, cv.signature, .sha512) catch return error.ClientCertificateInvalid;
        } else if (cv.sigAlg == cipher.sigAlgRsaPkcs1Sha256) {
            rsaMod.verifyPkcs1(leafBytes, rawTranscript.items, cv.signature, .sha256) catch return error.ClientCertificateInvalid;
        } else if (cv.sigAlg == cipher.sigAlgRsaPkcs1Sha384) {
            rsaMod.verifyPkcs1(leafBytes, rawTranscript.items, cv.signature, .sha384) catch return error.ClientCertificateInvalid;
        } else if (cv.sigAlg == cipher.sigAlgRsaPkcs1Sha512) {
            rsaMod.verifyPkcs1(leafBytes, rawTranscript.items, cv.signature, .sha512) catch return error.ClientCertificateInvalid;
        } else return error.ClientCertificateInvalid;
        transcript.update(cvMsg.raw);
        clientAuthenticated = true;
    }

    var keys = ks.deriveKeyBlock(suite, master, ch.random, serverRandom);
    errdefer keys.zero();

    // 10. Client ChangeCipherSpec + encrypted Client Finished
    const cCcs = (try readRecord(allocator, socket, false)) orelse return error.TlsHandshakeFailed;
    defer allocator.free(cCcs.fragment);
    if (cCcs.ct != .change_cipher_spec or cCcs.fragment.len != 1 or cCcs.fragment[0] != 1) {
        return error.TlsHandshakeFailed;
    }
    const cFinRec = (try readRecord(allocator, socket, false)) orelse return error.TlsHandshakeFailed;
    defer allocator.free(cFinRec.fragment);
    if (cFinRec.ct != .handshake) return error.TlsHandshakeFailed;
    var plainBuf: [rec.maxPlaintext]u8 = undefined;
    defer std.crypto.secureZero(u8, &plainBuf);
    const cFinPlain = rec.open(.handshake, cFinRec.fragment, 0, keys.clientKeySlice(), keys.clientIvSlice(), suite, &plainBuf) catch |e| return mapRecErr(e);
    if (cFinPlain.len != 16 or cFinPlain[0] != @backingInt(hs.HandshakeType.finished) or cFinPlain[3] != 12) {
        return error.TlsHandshakeFailed;
    }
    const expectedClientVerify = if (suite.usesSha384())
        ks.computeVerifyData(suite, master, true, &transcript.finish384())
    else
        ks.computeVerifyData(suite, master, true, &transcript.finish256());
    if (!std.crypto.timing_safe.eql([12]u8, cFinPlain[4..16].*, expectedClientVerify)) {
        return error.TlsHandshakeFailed;
    }
    transcript.update(cFinPlain);

    // RFC 5077 §3.3: after verifying Client Finished, send NewSessionTicket
    // before ChangeCipherSpec. The ticket enters the Finished transcript.
    if (issueTicket) {
        const ticketKeys = opts.ticketKeys orelse return error.TlsHandshakeFailed;
        const ticketBlob = ticketKeys.seal(
            io,
            master,
            suite,
            usedEms,
            selectedAlpnWire,
            nowMs,
            opts.ticketLifetimeSecs,
        ) catch return error.TlsHandshakeFailed;
        const nstMsg = hs.encodeNewSessionTicket(allocator, opts.ticketLifetimeSecs, &ticketBlob) catch return error.OutOfMemory;
        defer allocator.free(nstMsg);
        transcript.update(nstMsg);
        try writeHandshakeRecord(socket, nstMsg);
    }

    // 11. Server ChangeCipherSpec + encrypted Server Finished
    var ccsBuf: [6]u8 = undefined;
    const ccsWire = rec.encodePlain(.change_cipher_spec, &.{1}, &ccsBuf) catch return error.TlsRecordError;
    socket.writeAll(ccsWire) catch return error.IoError;

    const serverVerify = if (suite.usesSha384())
        ks.computeVerifyData(suite, master, false, &transcript.finish384())
    else
        ks.computeVerifyData(suite, master, false, &transcript.finish256());
    const sFinMsg = hs.encodeFinished(allocator, serverVerify) catch return error.OutOfMemory;
    defer allocator.free(sFinMsg);

    var wireBuf: [rec.maxWireLen]u8 = undefined;
    const sFinWire = rec.seal(.handshake, sFinMsg, 0, keys.serverKeySlice(), keys.serverIvSlice(), suite, &wireBuf) catch |e| return mapRecErr(e);
    socket.writeAll(sFinWire) catch return error.IoError;

    if (opts.sessionStore) |store| {
        if (issuedSid.len == 32 and selectedAlpnWire.len <= 16) {
            var alpnStoreBuf: [16]u8 = @splat(0);
            if (selectedAlpnWire.len > 0) @memcpy(alpnStoreBuf[0..selectedAlpnWire.len], selectedAlpnWire);
            store.put(.{
                .sessionId = newSid,
                .masterSecret = master,
                .suite = suite,
                .extendedMasterSecret = usedEms,
                .createdMs = nowMs,
                .lifetimeSecs = opts.ticketLifetimeSecs,
                .alpnBuf = alpnStoreBuf,
                .alpnLen = @intCast(selectedAlpnWire.len),
            });
        }
    }

    const sniOwned: ?[]u8 = if (ch.serverName) |s| allocator.dupe(u8, s) catch return error.OutOfMemory else null;

    return .{
        .allocator = allocator,
        .io = io,
        .socket = socket,
        .keys = keys,
        .negotiatedAlpn = selectedAlpn,
        .negotiatedAlpnRawBuf = alpnRawBuf,
        .negotiatedAlpnRawLen = alpnRawLen,
        .serverName = sniOwned,
        .resumed = false,
        .extendedMasterSecret = usedEms,
        .clientAuthenticated = clientAuthenticated,
        .txSeq = 1,
        .rxSeq = 1,
        .allowTruncation = opts.allowTruncation,
    };
}

test "TLS 1.2 server record reader accepts legacy 0x0301 only for initial ClientHello" {
    const io = std.Io.Threaded.global_single_threaded.io();
    const a = std.testing.allocator;
    var listener = try tcp.Listener.bind(io, 0);
    defer listener.close(io);
    const port = listener.localPort();

    const Sender = struct {
        fn run(io_in: std.Io, port_in: u16) void {
            var s = tcp.connect(io_in, "127.0.0.1", port_in) catch return;
            defer s.close();
            const wire = [_]u8{ 0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00 };
            s.writeAll(&wire) catch {};
        }
    };

    const t1 = try std.Thread.spawn(.{}, Sender.run, .{ io, port });
    var sock1 = try listener.accept(io);
    defer sock1.close();
    const accepted = (try readRecord(a, &sock1, true)).?;
    defer a.free(accepted.fragment);
    try std.testing.expectEqual(rec.ContentType.handshake, accepted.ct);
    try std.testing.expectEqualSlices(u8, &.{ 1, 0, 0, 0 }, accepted.fragment);
    t1.join();

    // The legacy version is rejected for later records.
    const t2 = try std.Thread.spawn(.{}, Sender.run, .{ io, port });
    var sock2 = try listener.accept(io);
    defer sock2.close();
    try std.testing.expectError(error.UnsupportedProtocol, readRecord(a, &sock2, false));
    t2.join();
}
