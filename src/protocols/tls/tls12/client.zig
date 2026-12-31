//! Native TLS 1.2 (RFC 5246 / RFC 5077 / RFC 5288 / RFC 5746 / RFC 7627 / RFC 7905 / RFC 8422)
//! client over TCP.
//!
//! Supports ECDHE-ECDSA/RSA (X25519 / secp256r1) with AES-GCM and
//! ChaCha20-Poly1305, Extended Master Secret, SCSV renegotiation signaling,
//! downgrade-sentinel checking, mTLS client certificates, session-ID and
//! RFC 5077 ticket resumption, ALPN, and SNI.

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
const ocspMod = @import("../common/ocsp.zig");
const rsaMod = @import("../common/rsa.zig");
const sctMod = @import("../common/sct.zig");
const transportMod = @import("../common/transport.zig");
const verifyMod = @import("../common/verification.zig");
const clockMod = @import("../../../common/root.zig").clock;
const ticketMod = @import("ticket.zig");
const tcp = @import("../../../sockets/root.zig").tcp;
const cipher = @import("cipher.zig");
const hs = @import("handshake.zig");
const ks = @import("key_schedule.zig");
const rec = @import("record.zig");

pub const Error = error{
    TlsHandshakeFailed,
    TlsRecordError,
    UnsupportedProtocol,
    UnsupportedCipher,
    DowngradeDetected,
    RenegotiationRejected,
    CertificateUntrusted,
    CertificateHostMismatch,
    CertificateExpired,
    CertificateSignatureInvalid,
    MissingCertificate,
    PrivateKeyInvalid,
    IoError,
    OutOfMemory,
    SequenceOverflow,
    RecordTooLarge,
    InvalidKeyLength,
    InvalidIvLength,
};

/// Resumable TLS 1.2 session state (session ID or RFC 5077 ticket, master secret, EMS binding).
pub const ClientSession = struct {
    sessionId: [32]u8,
    sessionIdLen: u8,
    masterSecret: [48]u8,
    suite: cipher.CipherSuite,
    extendedMasterSecret: bool,
    ticketBuf: [ticketMod.maxTicketLen]u8 = @splat(0),
    ticketLen: u16 = 0,
    ticketLifetimeSecs: u32 = 0,
    ticketIssuedMs: u64 = 0,

    pub fn id(self: *const ClientSession) []const u8 {
        return self.sessionId[0..self.sessionIdLen];
    }

    /// Returns the server-issued RFC 5077 ticket, or an empty slice.
    pub fn ticket(self: *const ClientSession) []const u8 {
        return self.ticketBuf[0..self.ticketLen];
    }

    /// True when a non-empty ticket is present and has not expired at `nowMs`.
    pub fn ticketUsable(self: *const ClientSession, nowMs: i64) bool {
        if (self.ticketLen == 0 or self.ticketLifetimeSecs == 0) return false;
        if (nowMs < 0) return false;
        const lifetimeMs: u64 = @as(u64, self.ticketLifetimeSecs) * 1000;
        if (self.ticketIssuedMs > std.math.maxInt(u64) - lifetimeMs) return false;
        return @as(u64, @intCast(nowMs)) <= self.ticketIssuedMs + lifetimeMs;
    }

    pub fn zero(self: *ClientSession) void {
        std.crypto.secureZero(u8, &self.masterSecret);
        std.crypto.secureZero(u8, &self.ticketBuf);
        self.ticketLen = 0;
    }
};

pub const ConnectOptions = struct {
    verify: transportMod.VerifyMode = .caBundle,
    caPem: ?[]const u8 = null,
    caBundle: ?*std.crypto.Certificate.Bundle = null,
    caBundleLock: ?*std.Io.RwLock = null,
    clientCertPem: ?[]const u8 = null,
    clientKeyPem: ?[]const u8 = null,
    alpn: []const alpnMod.Protocol = &.{.@"http/1.1"},
    customAlpn: []const []const u8 = &.{},
    cipherSuites: []const cipher.CipherSuite = &cipher.DEFAULT_SUITES,
    curves: []const cipher.NamedCurve = &cipher.DEFAULT_CURVES,
    extendedMasterSecret: bool = true,
    rejectDowngrade: bool = false,
    resumeSession: ?*const ClientSession = null,
    allowTruncation: bool = false,
    requestOcspStaple: bool = true,
    requireOcspStaple: bool = false,
    requestSct: bool = true,
    pinnedSpkiSha256: []const [32]u8 = &.{},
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

fn readRecord(allocator: Allocator, socket: *tcp.Socket) Error!?RawRecord {
    var hdr: [5]u8 = undefined;
    if (!try readExact(socket, &hdr)) return null;
    const ct = rec.ContentType.fromWire(hdr[0]) orelse return error.TlsRecordError;
    if (hdr[1] != 0x03 or hdr[2] != 0x03) return error.UnsupportedProtocol;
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

fn sendFatalAlert(socket: *tcp.Socket, desc: u8) void {
    var buf: [7]u8 = undefined;
    const wire = rec.encodePlain(.alert, &.{ 2, desc }, &buf) catch return;
    socket.writeAll(wire) catch {};
}

/// Completed native TLS 1.2 client connection borrowing `socket`.
pub const Connection = struct {
    allocator: Allocator,
    io: std.Io,
    socket: *tcp.Socket,
    keys: cipher.TrafficKeys,
    negotiatedAlpn: ?alpnMod.Protocol = null,
    negotiatedAlpnRawBuf: [255]u8 = @splat(0),
    negotiatedAlpnRawLen: u8 = 0,
    sessionState: ?ClientSession = null,
    resumed: bool = false,
    extendedMasterSecret: bool = false,
    renegotiationInfo: bool = false,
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
        const wire = rec.seal(
            .alert,
            &alertPayload,
            self.txSeq,
            self.keys.clientKeySlice(),
            self.keys.clientIvSlice(),
            self.keys.suite,
            &wireBuf,
        ) catch return;
        self.txSeq +|= 1;
        self.socket.writeAll(wire) catch {};
    }

    /// Exports the resumable session handle, if the server issued a session ID.
    pub fn exportSession(self: *const Connection) ?ClientSession {
        return self.sessionState;
    }

    pub fn deinit(self: *Connection) void {
        if (self.sessionState) |*s| s.zero();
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
            const wire = rec.seal(
                .application_data,
                plaintext[off..][0..chunk],
                self.txSeq,
                self.keys.clientKeySlice(),
                self.keys.clientIvSlice(),
                self.keys.suite,
                &wireBuf,
            ) catch |e| return mapRecErr(e);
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
            const r = (readRecord(self.allocator, self.socket) catch |err| {
                fatal = err != error.IoError;
                return err;
            }) orelse {
                if (self.allowTruncation) return 0;
                return error.TlsRecordError;
            };
            defer self.allocator.free(r.fragment);

            var plainBuf: [rec.maxPlaintext]u8 = undefined;
            defer std.crypto.secureZero(u8, &plainBuf);
            const plain = rec.open(
                r.ct,
                r.fragment,
                self.rxSeq,
                self.keys.serverKeySlice(),
                self.keys.serverIvSlice(),
                self.keys.suite,
                &plainBuf,
            ) catch |e| return mapRecErr(e);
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
                    // Reject server-initiated mid-connection renegotiation (HelloRequest)
                    // with fatal `no_renegotiation` (100) per RFC 5246 §7.4.1.1 / RFC 5746.
                    self.sendEncryptedAlert(2, 100);
                    return error.RenegotiationRejected;
                },
                else => return error.TlsHandshakeFailed,
            }
        }
    }
};

fn mapRecErr(err: rec.RecordError) Error {
    return switch (err) {
        error.SequenceOverflow => error.SequenceOverflow,
        error.RecordTooLarge => error.RecordTooLarge,
        error.InvalidKeyLength => error.InvalidKeyLength,
        error.InvalidIvLength => error.InvalidIvLength,
        error.TlsRecordError => error.TlsRecordError,
    };
}

/// Performs a full or resumed native TLS 1.2 client handshake over `socket`.
pub fn connect(
    allocator: Allocator,
    io: std.Io,
    socket: *tcp.Socket,
    host: []const u8,
    opts: ConnectOptions,
) Error!Connection {
    var clientRandom: [32]u8 = undefined;
    io.randomSecure(&clientRandom) catch return error.TlsHandshakeFailed;

    var transcript: hs.Transcript = .{};
    // Raw handshake bytes retained only when a client identity is configured
    // so CertificateVerify (RFC 5246 §7.4.8) hashes the raw messages once.
    const keepRaw = opts.clientCertPem != null and opts.clientKeyPem != null;
    var rawTranscript: std.ArrayList(u8) = .empty;
    defer rawTranscript.deinit(allocator);
    const isIp = transportMod.isIpLiteral(host);
    const sni: ?[]const u8 = if (host.len > 0 and !isIp) host else null;
    const nowMs: i64 = clockMod.millisNow(io);
    const offeredTicket: ?[]const u8 = if (opts.resumeSession) |s| blk: {
        if (s.ticketLen > 0 and s.ticketUsable(nowMs)) break :blk s.ticket();
        break :blk null;
    } else null;
    const offeredSid: []const u8 = if (opts.resumeSession) |s| blk: {
        if (s.ticketLen == 0 or offeredTicket != null) break :blk s.id();
        break :blk &.{};
    } else &.{};

    const chMsg = (hs.ClientHello{
        .random = clientRandom,
        .sessionId = offeredSid,
        .cipherSuites = opts.cipherSuites,
        .curves = opts.curves,
        .serverName = sni,
        .alpn = opts.alpn,
        .customAlpn = opts.customAlpn,
        .extendedMasterSecret = opts.extendedMasterSecret,
        .renegotiationInfo = true,
        .sessionTicket = offeredTicket,
        .ticketSupport = true,
        .requestOcspStaple = opts.requestOcspStaple,
        .requestSct = opts.requestSct,
    }).encode(allocator) catch return error.OutOfMemory;
    defer allocator.free(chMsg);
    transcript.update(chMsg);
    if (keepRaw) rawTranscript.appendSlice(allocator, chMsg) catch return error.OutOfMemory;
    try writeHandshakeRecord(socket, chMsg);

    var hsBuf: std.ArrayList(u8) = .empty;
    defer hsBuf.deinit(allocator);

    const HsMsg = struct { msgType: hs.HandshakeType, raw: []u8 };
    const nextHs = struct {
        fn pop(a: Allocator, sock: *tcp.Socket, buf: *std.ArrayList(u8)) Error!HsMsg {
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
                const r = (try readRecord(a, sock)) orelse return error.TlsHandshakeFailed;
                defer a.free(r.fragment);
                if (r.ct == .alert or r.ct != .handshake or r.fragment.len == 0) return error.TlsHandshakeFailed;
                buf.appendSlice(a, r.fragment) catch return error.OutOfMemory;
            }
        }
    }.pop;

    // 1. ServerHello
    const shMsg = try nextHs(allocator, socket, &hsBuf);
    defer allocator.free(shMsg.raw);
    if (shMsg.msgType != .server_hello) {
        sendFatalAlert(socket, 10);
        return error.TlsHandshakeFailed;
    }
    return continueFromServerHello(allocator, io, socket, host, opts, clientRandom, chMsg, shMsg.raw, hsBuf.items);
}

/// Completes a native TLS 1.2 client handshake starting immediately after a
/// `ServerHello` has been received for an already-sent `ClientHello` (used by
/// unified TLS 1.3 -> TLS 1.2 auto-negotiation on a single socket).
/// Always checks `hs.hasDowngradeSentinel` when `opts.rejectDowngrade` is set.
pub fn continueFromServerHello(
    allocator: Allocator,
    io: std.Io,
    socket: *tcp.Socket,
    host: []const u8,
    opts: ConnectOptions,
    clientRandom: [32]u8,
    chMsg: []const u8,
    shRaw: []const u8,
    initialHsBuf: []const u8,
) Error!Connection {
    if (shRaw.len < 4 or shRaw[0] != @backingInt(hs.HandshakeType.server_hello)) {
        sendFatalAlert(socket, 10);
        return error.TlsHandshakeFailed;
    }
    var transcript: hs.Transcript = .{};
    const keepRaw = opts.clientCertPem != null and opts.clientKeyPem != null;
    var rawTranscript: std.ArrayList(u8) = .empty;
    defer rawTranscript.deinit(allocator);
    transcript.update(chMsg);
    if (keepRaw) rawTranscript.appendSlice(allocator, chMsg) catch return error.OutOfMemory;

    var hsBuf: std.ArrayList(u8) = .empty;
    defer hsBuf.deinit(allocator);
    if (initialHsBuf.len > 0) hsBuf.appendSlice(allocator, initialHsBuf) catch return error.OutOfMemory;

    const HsMsg = struct { msgType: hs.HandshakeType, raw: []u8 };
    const nextHs = struct {
        fn pop(a: Allocator, sock: *tcp.Socket, buf: *std.ArrayList(u8)) Error!HsMsg {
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
                const r = (try readRecord(a, sock)) orelse return error.TlsHandshakeFailed;
                defer a.free(r.fragment);
                if (r.ct == .alert or r.ct != .handshake or r.fragment.len == 0) return error.TlsHandshakeFailed;
                buf.appendSlice(a, r.fragment) catch return error.OutOfMemory;
            }
        }
    }.pop;

    var sh = hs.decodeServerHello(allocator, shRaw[4..]) catch |e| switch (e) {
        error.UnsupportedProtocol => return error.UnsupportedProtocol,
        error.UnsupportedCipher => return error.UnsupportedCipher,
        else => return error.TlsHandshakeFailed,
    };
    defer sh.deinit();
    if (opts.rejectDowngrade and hs.hasDowngradeSentinel(sh.random)) {
        // RFC 8446 §4.1.3: abort with illegal_parameter (47) on unexpected downgrade sentinel.
        sendFatalAlert(socket, 47);
        return error.DowngradeDetected;
    }
    if (opts.cipherSuites.len > 0) {
        var suiteOffered = false;
        for (opts.cipherSuites) |cs| {
            if (cs == sh.suite) {
                suiteOffered = true;
                break;
            }
        }
        if (!suiteOffered) {
            sendFatalAlert(socket, 47);
            return error.UnsupportedCipher;
        }
    }
    if (sh.alpnRaw()) |selectedWire| {
        if (opts.customAlpn.len > 0) {
            var matched = false;
            for (opts.customAlpn) |offered| {
                if (std.mem.eql(u8, offered, selectedWire)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                sendFatalAlert(socket, 120);
                return error.TlsHandshakeFailed;
            }
        } else if (alpnMod.validateClientSelection(opts.alpn, selectedWire) == null) {
            sendFatalAlert(socket, 120);
            return error.TlsHandshakeFailed;
        }
    }
    transcript.update(shRaw);
    if (keepRaw) rawTranscript.appendSlice(allocator, shRaw) catch return error.OutOfMemory;

    const usedEms = opts.extendedMasterSecret and sh.extendedMasterSecret;
    const nowMs: i64 = clockMod.millisNow(io);
    const ticketOffered: ?[]const u8 = if (opts.resumeSession) |s| blk: {
        if (s.ticketLen > 0 and s.ticketUsable(nowMs)) break :blk s.ticket();
        break :blk null;
    } else null;

    // Abbreviated resumption handshake (RFC 5246 §7.3 and RFC 5077 §3.4).
    // Session ID resumption is recognized by the echoed ServerHello ID. Ticket
    // resumption is recognized by the next server record: CCS (accepted, no
    // renewal) or NewSessionTicket (accepted, renewed). A full handshake
    // rejection starts with a different handshake message such as Certificate.
    if (opts.resumeSession) |rsIn| {
        var rs = rsIn.*;
        var accepted = false;
        var serverCcsRead = false;
        if (ticketOffered != null) {
            if (hsBuf.items.len == 0) {
                const next = (try readRecord(allocator, socket)) orelse return error.TlsHandshakeFailed;
                if (next.ct == .change_cipher_spec) {
                    defer allocator.free(next.fragment);
                    if (next.fragment.len != 1 or next.fragment[0] != 1) return error.TlsHandshakeFailed;
                    accepted = true;
                    serverCcsRead = true;
                } else if (next.ct == .handshake) {
                    hsBuf.appendSlice(allocator, next.fragment) catch {
                        allocator.free(next.fragment);
                        return error.OutOfMemory;
                    };
                    allocator.free(next.fragment);
                } else {
                    allocator.free(next.fragment);
                    return error.TlsHandshakeFailed;
                }
            }
            if (!accepted and !serverCcsRead and hsBuf.items.len > 0 and
                hsBuf.items[0] == @backingInt(hs.HandshakeType.new_session_ticket))
            {
                const nstMsg = try nextHs(allocator, socket, &hsBuf);
                defer allocator.free(nstMsg.raw);
                if (nstMsg.msgType != .new_session_ticket) return error.TlsHandshakeFailed;
                const nst = hs.decodeNewSessionTicket(nstMsg.raw[4..]) catch return error.TlsHandshakeFailed;
                transcript.update(nstMsg.raw);
                if (nst.ticket.len > 0 and nst.ticket.len <= rs.ticketBuf.len) {
                    @memset(rs.ticketBuf[0..], 0);
                    @memcpy(rs.ticketBuf[0..nst.ticket.len], nst.ticket);
                    rs.ticketLen = @intCast(nst.ticket.len);
                    rs.ticketLifetimeSecs = nst.lifetimeHint;
                    rs.ticketIssuedMs = @intCast(@max(clockMod.millisNow(io), 0));
                    rs.sessionIdLen = 0;
                }
                accepted = true;
            }
        } else if (sh.sessionIdLen > 0 and std.mem.eql(u8, sh.sessionId(), rs.id())) {
            accepted = true;
        }

        if (accepted) {
            if (sh.suite != rs.suite or rs.extendedMasterSecret != usedEms) {
                sendFatalAlert(socket, 40);
                return error.TlsHandshakeFailed;
            }
            var master = rs.masterSecret;
            defer std.crypto.secureZero(u8, &master);
            keylogMod.emit(io, opts.keyLogFile, opts.keyLogCallback, .CLIENT_RANDOM, clientRandom, &master);
            var keys = ks.deriveKeyBlock(sh.suite, master, clientRandom, sh.random);
            errdefer keys.zero();

            // Server sends ChangeCipherSpec + Finished first on abbreviated handshake.
            if (!serverCcsRead) {
                const sCcs = (try readRecord(allocator, socket)) orelse return error.TlsHandshakeFailed;
                defer allocator.free(sCcs.fragment);
                if (sCcs.ct != .change_cipher_spec or sCcs.fragment.len != 1 or sCcs.fragment[0] != 1) {
                    return error.TlsHandshakeFailed;
                }
            }
            const sFinRec = (try readRecord(allocator, socket)) orelse return error.TlsHandshakeFailed;
            defer allocator.free(sFinRec.fragment);
            if (sFinRec.ct != .handshake) return error.TlsHandshakeFailed;
            var plainBuf: [rec.maxPlaintext]u8 = undefined;
            const sFinPlain = rec.open(.handshake, sFinRec.fragment, 0, keys.serverKeySlice(), keys.serverIvSlice(), sh.suite, &plainBuf) catch |e| return mapRecErr(e);
            if (sFinPlain.len != 16 or sFinPlain[0] != @backingInt(hs.HandshakeType.finished) or sFinPlain[3] != 12) {
                return error.TlsHandshakeFailed;
            }
            const expectSrv = if (sh.suite.usesSha384())
                ks.computeVerifyData(sh.suite, master, false, &transcript.finish384())
            else
                ks.computeVerifyData(sh.suite, master, false, &transcript.finish256());
            if (!std.crypto.timing_safe.eql([12]u8, sFinPlain[4..16].*, expectSrv)) {
                sendFatalAlert(socket, 51);
                return error.TlsHandshakeFailed;
            }
            transcript.update(sFinPlain);

            var ccsBuf: [6]u8 = undefined;
            const ccsWire = rec.encodePlain(.change_cipher_spec, &.{1}, &ccsBuf) catch return error.TlsRecordError;
            socket.writeAll(ccsWire) catch return error.IoError;

            const cliVerify = if (sh.suite.usesSha384())
                ks.computeVerifyData(sh.suite, master, true, &transcript.finish384())
            else
                ks.computeVerifyData(sh.suite, master, true, &transcript.finish256());
            const cFinMsg = hs.encodeFinished(allocator, cliVerify) catch return error.OutOfMemory;
            defer allocator.free(cFinMsg);
            var wireBuf: [rec.maxWireLen]u8 = undefined;
            const cFinWire = rec.seal(.handshake, cFinMsg, 0, keys.clientKeySlice(), keys.clientIvSlice(), sh.suite, &wireBuf) catch |e| return mapRecErr(e);
            socket.writeAll(cFinWire) catch return error.IoError;

            return .{
                .allocator = allocator,
                .io = io,
                .socket = socket,
                .keys = keys,
                .negotiatedAlpn = sh.alpn,
                .negotiatedAlpnRawBuf = sh.alpnRawBuf,
                .negotiatedAlpnRawLen = sh.alpnRawLen,
                .sessionState = rs,
                .resumed = true,
                .extendedMasterSecret = usedEms,
                .renegotiationInfo = sh.renegotiationInfo,
                .txSeq = 1,
                .rxSeq = 1,
                .allowTruncation = opts.allowTruncation,
            };
        }
    }

    // 2. Certificate
    const certMsg = try nextHs(allocator, socket, &hsBuf);
    defer allocator.free(certMsg.raw);
    if (certMsg.msgType != .certificate) return error.TlsHandshakeFailed;
    const ders = hs.decodeCertificate(allocator, certMsg.raw[4..]) catch return error.TlsHandshakeFailed;
    defer {
        for (ders) |d| allocator.free(d);
        allocator.free(ders);
    }
    if (ders.len == 0) return error.MissingCertificate;
    transcript.update(certMsg.raw);
    if (keepRaw) rawTranscript.appendSlice(allocator, certMsg.raw) catch return error.OutOfMemory;

    if (opts.verify == .caBundle and opts.caPem == null and opts.caBundle != null) {
        verifyMod.verifyServerChainWithBundle(allocator, io, opts.caBundle.?, opts.caBundleLock, host, ders) catch |e| switch (e) {
            error.CertificateExpired => return error.CertificateExpired,
            error.CertificateHostMismatch => return error.CertificateHostMismatch,
            error.CertificateUntrusted => return error.CertificateUntrusted,
            else => return error.TlsHandshakeFailed,
        };
    } else {
        verifyMod.verifyServerChain(allocator, io, opts.verify, opts.caPem, host, ders) catch |e| switch (e) {
            error.CertificateExpired => return error.CertificateExpired,
            error.CertificateHostMismatch => return error.CertificateHostMismatch,
            error.CertificateUntrusted => return error.CertificateUntrusted,
            else => return error.TlsHandshakeFailed,
        };
    }
    if (opts.pinnedSpkiSha256.len > 0) {
        verifyMod.verifySpkiPin(ders, opts.pinnedSpkiSha256) catch return error.CertificateUntrusted;
    }

    // 2b. Optional CertificateStatus (OCSP stapling, RFC 6066 §8) + SCT list parsing (RFC 6962)
    if (sh.statusRequest) {
        const csMsg = try nextHs(allocator, socket, &hsBuf);
        defer allocator.free(csMsg.raw);
        if (csMsg.msgType != .certificate_status) return error.TlsHandshakeFailed;
        transcript.update(csMsg.raw);
        if (keepRaw) rawTranscript.appendSlice(allocator, csMsg.raw) catch return error.OutOfMemory;
        const ocspDer = hs.decodeCertificateStatus(csMsg.raw[4..]) catch return error.TlsHandshakeFailed;
        if (opts.verify != .none) {
            const nowSec: i64 = @divFloor(clockMod.millisNow(io), 1000);
            ocspMod.verifyStapledOcsp(allocator, ocspDer, ders, nowSec) catch return error.TlsHandshakeFailed;
        }
    } else if (opts.requireOcspStaple and opts.verify != .none) {
        sendFatalAlert(socket, 113); // bad_certificate_status_response
        return error.TlsHandshakeFailed;
    }
    if (sh.sctList) |sctBytes| {
        if (opts.verify != .none) {
            const parsedScts = sctMod.parseSctList(allocator, sctBytes) catch return error.TlsHandshakeFailed;
            allocator.free(parsedScts);
        }
    }

    // 3. ServerKeyExchange
    const skeMsg = try nextHs(allocator, socket, &hsBuf);
    defer allocator.free(skeMsg.raw);
    if (skeMsg.msgType != .server_key_exchange) return error.TlsHandshakeFailed;
    const ske = hs.decodeServerKeyExchange(skeMsg.raw[4..]) catch return error.TlsHandshakeFailed;
    if (opts.curves.len > 0) {
        var curveOffered = false;
        for (opts.curves) |c| {
            if (c == ske.curve) {
                curveOffered = true;
                break;
            }
        }
        if (!curveOffered) {
            sendFatalAlert(socket, 47);
            return error.TlsHandshakeFailed;
        }
    }
    if (ske.sigAlg == cipher.sigAlgEcdsaP256Sha256 or ske.sigAlg == cipher.sigAlgEcdsaP384Sha384) {
        if (sh.suite.isRsa()) return error.CertificateSignatureInvalid;
        var leaf = certMod.X509Certificate.parseDer(ders[0]) catch return error.TlsHandshakeFailed;
        const curve = switch (leaf.parsed.pub_key_algo) {
            .X9_62_id_ecPublicKey => |c| c,
            else => return error.CertificateSignatureInvalid,
        };
        const useSha384 = ske.sigAlg == cipher.sigAlgEcdsaP384Sha384;
        switch (curve) {
            .X9_62_prime256v1 => {
                if (useSha384) {
                    const Ecdsa256_384 = std.crypto.sign.ecdsa.Ecdsa(P256, std.crypto.hash.sha2.Sha384);
                    const leafPub = Ecdsa256_384.PublicKey.fromSec1(leaf.parsed.pubKey()) catch return error.CertificateSignatureInvalid;
                    const sig = Ecdsa256_384.Signature.fromDer(ske.signature) catch return error.CertificateSignatureInvalid;
                    var verifier = sig.verifier(leafPub) catch return error.CertificateSignatureInvalid;
                    verifier.update(&clientRandom);
                    verifier.update(&sh.random);
                    verifier.update(ske.params);
                    verifier.verify() catch return error.CertificateSignatureInvalid;
                } else {
                    const leafPub = EcdsaP256.PublicKey.fromSec1(leaf.parsed.pubKey()) catch return error.CertificateSignatureInvalid;
                    const sig = EcdsaP256.Signature.fromDer(ske.signature) catch return error.CertificateSignatureInvalid;
                    var verifier = sig.verifier(leafPub) catch return error.CertificateSignatureInvalid;
                    verifier.update(&clientRandom);
                    verifier.update(&sh.random);
                    verifier.update(ske.params);
                    verifier.verify() catch return error.CertificateSignatureInvalid;
                }
            },
            .secp384r1 => {
                if (useSha384) {
                    const leafPub = EcdsaP384.PublicKey.fromSec1(leaf.parsed.pubKey()) catch return error.CertificateSignatureInvalid;
                    const sig = EcdsaP384.Signature.fromDer(ske.signature) catch return error.CertificateSignatureInvalid;
                    var verifier = sig.verifier(leafPub) catch return error.CertificateSignatureInvalid;
                    verifier.update(&clientRandom);
                    verifier.update(&sh.random);
                    verifier.update(ske.params);
                    verifier.verify() catch return error.CertificateSignatureInvalid;
                } else {
                    const Ecdsa384_256 = std.crypto.sign.ecdsa.Ecdsa(P384, std.crypto.hash.sha2.Sha256);
                    const leafPub = Ecdsa384_256.PublicKey.fromSec1(leaf.parsed.pubKey()) catch return error.CertificateSignatureInvalid;
                    const sig = Ecdsa384_256.Signature.fromDer(ske.signature) catch return error.CertificateSignatureInvalid;
                    var verifier = sig.verifier(leafPub) catch return error.CertificateSignatureInvalid;
                    verifier.update(&clientRandom);
                    verifier.update(&sh.random);
                    verifier.update(ske.params);
                    verifier.verify() catch return error.CertificateSignatureInvalid;
                }
            },
            else => return error.CertificateSignatureInvalid,
        }
    } else if (ske.sigAlg == cipher.sigAlgEd25519) {
        if (sh.suite.isRsa()) return error.CertificateSignatureInvalid;
        var leaf = certMod.X509Certificate.parseDer(ders[0]) catch return error.TlsHandshakeFailed;
        if (leaf.parsed.pub_key_algo != .curveEd25519) return error.CertificateSignatureInvalid;
        if (ske.signature.len != Ed25519.Signature.encoded_length) return error.CertificateSignatureInvalid;
        const pubBytes = leaf.parsed.pubKey();
        if (pubBytes.len != Ed25519.PublicKey.encoded_length) return error.CertificateSignatureInvalid;
        const leafPub = Ed25519.PublicKey.fromBytes(pubBytes[0..Ed25519.PublicKey.encoded_length].*) catch return error.CertificateSignatureInvalid;
        const sig = Ed25519.Signature.fromBytes(ske.signature[0..Ed25519.Signature.encoded_length].*);
        var signed: [32 + 32 + 4 + 97]u8 = undefined;
        @memcpy(signed[0..32], &clientRandom);
        @memcpy(signed[32..64], &sh.random);
        if (ske.params.len > 4 + 97) return error.TlsHandshakeFailed;
        @memcpy(signed[64..][0..ske.params.len], ske.params);
        sig.verify(signed[0 .. 64 + ske.params.len], leafPub) catch return error.CertificateSignatureInvalid;
    } else if (ske.sigAlg == cipher.sigAlgRsaPssRsaeSha256 or ske.sigAlg == cipher.sigAlgRsaPssRsaeSha384 or ske.sigAlg == cipher.sigAlgRsaPssRsaeSha512 or ske.sigAlg == cipher.sigAlgRsaPkcs1Sha256 or ske.sigAlg == cipher.sigAlgRsaPkcs1Sha384 or ske.sigAlg == cipher.sigAlgRsaPkcs1Sha512) {
        if (!sh.suite.isRsa()) return error.CertificateSignatureInvalid;
        var signed: [32 + 32 + 4 + 97]u8 = undefined;
        @memcpy(signed[0..32], &clientRandom);
        @memcpy(signed[32..64], &sh.random);
        if (ske.params.len > 4 + 97) return error.TlsHandshakeFailed;
        @memcpy(signed[64..][0..ske.params.len], ske.params);
        const content = signed[0 .. 64 + ske.params.len];
        switch (ske.sigAlg) {
            cipher.sigAlgRsaPssRsaeSha256 => rsaMod.verifyPss(ders[0], content, ske.signature, .sha256) catch return error.CertificateSignatureInvalid,
            cipher.sigAlgRsaPssRsaeSha384 => rsaMod.verifyPss(ders[0], content, ske.signature, .sha384) catch return error.CertificateSignatureInvalid,
            cipher.sigAlgRsaPssRsaeSha512 => rsaMod.verifyPss(ders[0], content, ske.signature, .sha512) catch return error.CertificateSignatureInvalid,
            cipher.sigAlgRsaPkcs1Sha256 => rsaMod.verifyPkcs1(ders[0], content, ske.signature, .sha256) catch return error.CertificateSignatureInvalid,
            cipher.sigAlgRsaPkcs1Sha384 => rsaMod.verifyPkcs1(ders[0], content, ske.signature, .sha384) catch return error.CertificateSignatureInvalid,
            cipher.sigAlgRsaPkcs1Sha512 => rsaMod.verifyPkcs1(ders[0], content, ske.signature, .sha512) catch return error.CertificateSignatureInvalid,
            else => return error.TlsHandshakeFailed,
        }
    } else return error.TlsHandshakeFailed;
    transcript.update(skeMsg.raw);
    if (keepRaw) rawTranscript.appendSlice(allocator, skeMsg.raw) catch return error.OutOfMemory;

    // 4. Optional CertificateRequest (mTLS) + ServerHelloDone
    var gotCertReq = false;
    var nextMsg = try nextHs(allocator, socket, &hsBuf);
    var nextOwned = true;
    defer if (nextOwned) allocator.free(nextMsg.raw);
    if (nextMsg.msgType == .certificate_request) {
        gotCertReq = true;
        transcript.update(nextMsg.raw);
        if (keepRaw) rawTranscript.appendSlice(allocator, nextMsg.raw) catch return error.OutOfMemory;
        allocator.free(nextMsg.raw);
        nextOwned = false;
        nextMsg = try nextHs(allocator, socket, &hsBuf);
        nextOwned = true;
    }
    if (nextMsg.msgType != .server_hello_done or nextMsg.raw.len != 4) return error.TlsHandshakeFailed;
    transcript.update(nextMsg.raw);
    if (keepRaw) rawTranscript.appendSlice(allocator, nextMsg.raw) catch return error.OutOfMemory;

    // 5. Client Certificate (if requested by server)
    var sentClientCert = false;
    if (gotCertReq) {
        if (opts.clientCertPem != null and opts.clientKeyPem != null) {
            var cliChain = certMod.parseCertificateChainPem(allocator, opts.clientCertPem.?) catch return error.MissingCertificate;
            defer cliChain.deinit();
            const cliCertMsg = hs.encodeCertificate(allocator, cliChain.certs) catch return error.OutOfMemory;
            defer allocator.free(cliCertMsg);
            transcript.update(cliCertMsg);
            if (keepRaw) rawTranscript.appendSlice(allocator, cliCertMsg) catch return error.OutOfMemory;
            try writeHandshakeRecord(socket, cliCertMsg);
            sentClientCert = true;
        } else {
            const emptyCert = hs.encodeCertificate(allocator, &.{}) catch return error.OutOfMemory;
            defer allocator.free(emptyCert);
            transcript.update(emptyCert);
            try writeHandshakeRecord(socket, emptyCert);
        }
    }

    // 6. ECDHE key exchange -> pre-master secret + ClientKeyExchange
    var pmsBuf: [48]u8 = undefined;
    defer std.crypto.secureZero(u8, &pmsBuf);
    var pmsLen: usize = 32;
    var clientPubBuf: [97]u8 = undefined;
    var clientPubLen: usize = 0;

    switch (ske.curve) {
        .x25519 => {
            if (ske.pubKey.len != 32) return error.TlsHandshakeFailed;
            var seed: [32]u8 = undefined;
            io.randomSecure(&seed) catch return error.TlsHandshakeFailed;
            const kp = X25519.KeyPair.generateDeterministic(seed);
            std.crypto.secureZero(u8, &seed);
            const ss = X25519.scalarmult(kp.secret_key, ske.pubKey[0..32].*) catch return error.TlsHandshakeFailed;
            @memcpy(pmsBuf[0..32], &ss);
            pmsLen = 32;
            @memcpy(clientPubBuf[0..32], &kp.public_key);
            clientPubLen = 32;
        },
        .secp256r1 => {
            if (ske.pubKey.len != 65 or ske.pubKey[0] != 0x04) return error.TlsHandshakeFailed;
            const peerPt = P256.fromSec1(ske.pubKey) catch return error.TlsHandshakeFailed;
            var scalar: [32]u8 = undefined;
            io.randomSecure(&scalar) catch return error.TlsHandshakeFailed;
            defer std.crypto.secureZero(u8, &scalar);
            const ourPt = P256.basePoint.mul(scalar, .big) catch return error.TlsHandshakeFailed;
            const sharedPt = peerPt.mul(scalar, .big) catch return error.TlsHandshakeFailed;
            const ss = sharedPt.affineCoordinates().x.toBytes(.big);
            @memcpy(pmsBuf[0..32], &ss);
            pmsLen = 32;
            const sec1 = ourPt.toUncompressedSec1();
            @memcpy(clientPubBuf[0..65], &sec1);
            clientPubLen = 65;
        },
        .secp384r1 => {
            if (ske.pubKey.len != 97 or ske.pubKey[0] != 0x04) return error.TlsHandshakeFailed;
            const peerPt = P384.fromSec1(ske.pubKey) catch return error.TlsHandshakeFailed;
            var scalar: [48]u8 = undefined;
            io.randomSecure(&scalar) catch return error.TlsHandshakeFailed;
            defer std.crypto.secureZero(u8, &scalar);
            const ourPt = P384.basePoint.mul(scalar, .big) catch return error.TlsHandshakeFailed;
            const sharedPt = peerPt.mul(scalar, .big) catch return error.TlsHandshakeFailed;
            const ss = sharedPt.affineCoordinates().x.toBytes(.big);
            @memcpy(pmsBuf[0..48], &ss);
            pmsLen = 48;
            const sec1 = ourPt.toUncompressedSec1();
            @memcpy(clientPubBuf[0..97], &sec1);
            clientPubLen = 97;
        },
    }
    const pms = pmsBuf[0..pmsLen];

    const ckeMsg = hs.encodeClientKeyExchange(allocator, clientPubBuf[0..clientPubLen]) catch return error.OutOfMemory;
    defer allocator.free(ckeMsg);
    transcript.update(ckeMsg);
    if (keepRaw) rawTranscript.appendSlice(allocator, ckeMsg) catch return error.OutOfMemory;
    try writeHandshakeRecord(socket, ckeMsg);

    // Master secret: Extended Master Secret (RFC 7627) when negotiated, else RFC 5246.
    var master = if (usedEms)
        (if (sh.suite.usesSha384())
            ks.deriveExtendedMasterSecret(sh.suite, pms, &transcript.finish384())
        else
            ks.deriveExtendedMasterSecret(sh.suite, pms, &transcript.finish256()))
    else
        ks.deriveMasterSecret(sh.suite, pms, clientRandom, sh.random);
    defer std.crypto.secureZero(u8, &master);
    keylogMod.emit(io, opts.keyLogFile, opts.keyLogCallback, .CLIENT_RANDOM, clientRandom, &master);

    // 7. Client CertificateVerify (mTLS, RFC 5246 §7.4.8)
    // Note: in TLS 1.2, CertificateVerify signs the raw transcript hash up through CKE.
    if (sentClientCert) {
        var cvMsg: []u8 = undefined;
        var rsaClientKey = rsaMod.parsePrivateKey(allocator, opts.clientKeyPem.?) catch null;
        if (rsaClientKey) |*rk| {
            defer rk.deinit();
            var rsaSigBuf: [rsaMod.max_modulus_len]u8 = undefined;
            const n = rsaMod.signPss(rk, .sha256, rawTranscript.items, io, &rsaSigBuf) catch return error.TlsHandshakeFailed;
            cvMsg = hs.encodeCertificateVerify(allocator, cipher.sigAlgRsaPssRsaeSha256, rsaSigBuf[0..n]) catch return error.OutOfMemory;
        } else if (keyMod.parseEd25519PrivateSeed(allocator, opts.clientKeyPem.?)) |seed| {
            var s = seed;
            defer std.crypto.secureZero(u8, &s);
            const kp = Ed25519.KeyPair.generateDeterministic(s) catch return error.PrivateKeyInvalid;
            const edSig = kp.sign(rawTranscript.items, null) catch return error.TlsHandshakeFailed;
            const edBytes = edSig.toBytes();
            cvMsg = hs.encodeCertificateVerify(allocator, cipher.sigAlgEd25519, &edBytes) catch return error.OutOfMemory;
        } else |_| if (keyMod.parseEcPrivateScalar384(allocator, opts.clientKeyPem.?)) |ecScalar384| {
            var s384 = ecScalar384;
            defer std.crypto.secureZero(u8, &s384);
            const ecPubPt = P384.basePoint.mul(s384, .big) catch return error.PrivateKeyInvalid;
            const ecKp = EcdsaP384.KeyPair{
                .secret_key = EcdsaP384.SecretKey.fromBytes(s384) catch return error.PrivateKeyInvalid,
                .public_key = .{ .p = ecPubPt },
            };
            var noise: [EcdsaP384.noise_length]u8 = undefined;
            io.randomSecure(&noise) catch return error.TlsHandshakeFailed;
            var signer = ecKp.signer(noise) catch return error.TlsHandshakeFailed;
            signer.update(rawTranscript.items);
            const cvSig = signer.finalize() catch return error.TlsHandshakeFailed;
            var sigDerBuf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
            cvMsg = hs.encodeCertificateVerify(allocator, cipher.sigAlgEcdsaP384Sha384, cvSig.toDer(&sigDerBuf)) catch return error.OutOfMemory;
        } else |_| {
            var ecScalar = keyMod.parseEcPrivateScalar(allocator, opts.clientKeyPem.?) catch return error.PrivateKeyInvalid;
            defer std.crypto.secureZero(u8, &ecScalar);
            const ecPubPt = P256.basePoint.mul(ecScalar, .big) catch return error.PrivateKeyInvalid;
            const ecKp = EcdsaP256.KeyPair{
                .secret_key = EcdsaP256.SecretKey.fromBytes(ecScalar) catch return error.PrivateKeyInvalid,
                .public_key = .{ .p = ecPubPt },
            };
            var noise: [EcdsaP256.noise_length]u8 = undefined;
            io.randomSecure(&noise) catch return error.TlsHandshakeFailed;
            var signer = ecKp.signer(noise) catch return error.TlsHandshakeFailed;
            // RFC 5246 §7.4.8: CertificateVerify signs the raw handshake messages
            // (EcdsaP256Sha256 hashes internally — do not pre-hash!).
            signer.update(rawTranscript.items);
            const cvSig = signer.finalize() catch return error.TlsHandshakeFailed;
            var sigDerBuf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
            cvMsg = hs.encodeCertificateVerify(allocator, cipher.sigAlgEcdsaP256Sha256, cvSig.toDer(&sigDerBuf)) catch return error.OutOfMemory;
        }
        defer allocator.free(cvMsg);
        transcript.update(cvMsg);
        try writeHandshakeRecord(socket, cvMsg);
    }

    var keys = ks.deriveKeyBlock(sh.suite, master, clientRandom, sh.random);
    errdefer keys.zero();

    // 8. Send ChangeCipherSpec + encrypted Client Finished
    var ccsBuf: [6]u8 = undefined;
    const ccsWire = rec.encodePlain(.change_cipher_spec, &.{1}, &ccsBuf) catch return error.TlsRecordError;
    socket.writeAll(ccsWire) catch return error.IoError;

    const clientVerify = if (sh.suite.usesSha384())
        ks.computeVerifyData(sh.suite, master, true, &transcript.finish384())
    else
        ks.computeVerifyData(sh.suite, master, true, &transcript.finish256());
    const cFinMsg = hs.encodeFinished(allocator, clientVerify) catch return error.OutOfMemory;
    defer allocator.free(cFinMsg);
    transcript.update(cFinMsg);

    var wireBuf: [rec.maxWireLen]u8 = undefined;
    const cFinWire = rec.seal(.handshake, cFinMsg, 0, keys.clientKeySlice(), keys.clientIvSlice(), sh.suite, &wireBuf) catch |e| return mapRecErr(e);
    socket.writeAll(cFinWire) catch return error.IoError;

    // RFC 5077 §3.3: when ServerHello carries the session_ticket extension,
    // the server sends NewSessionTicket before its ChangeCipherSpec. Capture
    // it and include it in the transcript before verifying Server Finished.
    var issuedTicket: ?ClientSession = null;
    defer if (issuedTicket) |*s| s.zero();
    if (sh.sessionTicket) {
        const nstMsg = try nextHs(allocator, socket, &hsBuf);
        defer allocator.free(nstMsg.raw);
        if (nstMsg.msgType != .new_session_ticket) return error.TlsHandshakeFailed;
        const nst = hs.decodeNewSessionTicket(nstMsg.raw[4..]) catch return error.TlsHandshakeFailed;
        transcript.update(nstMsg.raw);
        if (nst.ticket.len > 0 and nst.ticket.len <= ticketMod.maxTicketLen) {
            var s: ClientSession = .{
                .sessionId = @splat(0),
                .sessionIdLen = 0,
                .masterSecret = master,
                .suite = sh.suite,
                .extendedMasterSecret = usedEms,
            };
            @memcpy(s.ticketBuf[0..nst.ticket.len], nst.ticket);
            s.ticketLen = @intCast(nst.ticket.len);
            s.ticketLifetimeSecs = nst.lifetimeHint;
            s.ticketIssuedMs = @intCast(@max(clockMod.millisNow(io), 0));
            issuedTicket = s;
        }
    }

    // 9. Receive Server ChangeCipherSpec + encrypted Server Finished
    const sCcs = (try readRecord(allocator, socket)) orelse return error.TlsHandshakeFailed;
    defer allocator.free(sCcs.fragment);
    if (sCcs.ct != .change_cipher_spec or sCcs.fragment.len != 1 or sCcs.fragment[0] != 1) {
        return error.TlsHandshakeFailed;
    }

    const sFinRec = (try readRecord(allocator, socket)) orelse return error.TlsHandshakeFailed;
    defer allocator.free(sFinRec.fragment);
    if (sFinRec.ct != .handshake) return error.TlsHandshakeFailed;
    var plainBuf: [rec.maxPlaintext]u8 = undefined;
    const sFinPlain = rec.open(.handshake, sFinRec.fragment, 0, keys.serverKeySlice(), keys.serverIvSlice(), sh.suite, &plainBuf) catch |e| return mapRecErr(e);
    if (sFinPlain.len != 16 or sFinPlain[0] != @backingInt(hs.HandshakeType.finished) or sFinPlain[3] != 12) {
        return error.TlsHandshakeFailed;
    }
    const expectedServerVerify = if (sh.suite.usesSha384())
        ks.computeVerifyData(sh.suite, master, false, &transcript.finish384())
    else
        ks.computeVerifyData(sh.suite, master, false, &transcript.finish256());
    if (!std.crypto.timing_safe.eql([12]u8, sFinPlain[4..16].*, expectedServerVerify)) {
        sendFatalAlert(socket, 51);
        return error.TlsHandshakeFailed;
    }

    const savedSession: ?ClientSession = if (issuedTicket) |s| s else if (!sh.sessionTicket and sh.sessionIdLen > 0) .{
        .sessionId = sh.sessionIdBuf,
        .sessionIdLen = sh.sessionIdLen,
        .masterSecret = master,
        .suite = sh.suite,
        .extendedMasterSecret = usedEms,
    } else null;

    return .{
        .allocator = allocator,
        .io = io,
        .socket = socket,
        .keys = keys,
        .negotiatedAlpn = sh.alpn,
        .negotiatedAlpnRawBuf = sh.alpnRawBuf,
        .negotiatedAlpnRawLen = sh.alpnRawLen,
        .sessionState = savedSession,
        .resumed = false,
        .extendedMasterSecret = usedEms,
        .renegotiationInfo = sh.renegotiationInfo,
        .txSeq = 1,
        .rxSeq = 1,
        .allowTruncation = opts.allowTruncation,
    };
}
