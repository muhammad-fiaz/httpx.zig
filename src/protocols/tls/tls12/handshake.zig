//! TLS 1.2 handshake message encoding, decoding, and dual-hash transcript
//! (RFC 5246 §7.4, RFC 5746 SCSV, RFC 7301 ALPN, RFC 7627 EMS,
//! RFC 8422 ECDHE, RFC 8446 §4.1.3 downgrade sentinel).

const std = @import("std");
const Allocator = std.mem.Allocator;
const alpnMod = @import("../common/alpn.zig");
const certMod = @import("../common/certificate.zig");
const cipher = @import("cipher.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;

/// RFC 5746 TLS_EMPTY_RENEGOTIATION_INFO_SCSV pseudo-cipher suite.
pub const emptyRenegotiationInfoScsv: u16 = 0x00FF;

/// RFC 8446 §4.1.3 downgrade sentinels embedded in ServerHello.random[24..32].
pub const tls12DowngradeSentinel = [8]u8{ 'D', 'O', 'W', 'N', 'G', 'R', 'D', 0x01 };
pub const tls11DowngradeSentinel = [8]u8{ 'D', 'O', 'W', 'N', 'G', 'R', 'D', 0x00 };

/// Returns true when `serverRandom` carries either the TLS 1.2 or TLS 1.1 downgrade sentinel.
pub fn hasDowngradeSentinel(serverRandom: [32]u8) bool {
    return std.mem.eql(u8, serverRandom[24..32], &tls12DowngradeSentinel) or
        std.mem.eql(u8, serverRandom[24..32], &tls11DowngradeSentinel);
}

pub const HandshakeType = enum(u8) {
    hello_request = 0,
    client_hello = 1,
    server_hello = 2,
    new_session_ticket = 4,
    certificate = 11,
    server_key_exchange = 12,
    certificate_request = 13,
    server_hello_done = 14,
    certificate_verify = 15,
    client_key_exchange = 16,
    finished = 20,
    certificate_status = 22,

    pub fn fromWire(b: u8) ?HandshakeType {
        return switch (b) {
            0 => .hello_request,
            1 => .client_hello,
            2 => .server_hello,
            4 => .new_session_ticket,
            11 => .certificate,
            12 => .server_key_exchange,
            13 => .certificate_request,
            14 => .server_hello_done,
            15 => .certificate_verify,
            16 => .client_key_exchange,
            20 => .finished,
            22 => .certificate_status,
            else => null,
        };
    }
};

/// Dual SHA-256 / SHA-384 transcript hash so cipher suite negotiation selects
/// the matching digest without buffering the entire handshake.
pub const Transcript = struct {
    sha256: Sha256 = Sha256.init(.{}),
    sha384: Sha384 = Sha384.init(.{}),

    pub fn update(self: *Transcript, bytes: []const u8) void {
        self.sha256.update(bytes);
        self.sha384.update(bytes);
    }

    pub fn finish256(self: *const Transcript) [32]u8 {
        var c = self.sha256;
        return c.finalResult();
    }

    pub fn finish384(self: *const Transcript) [48]u8 {
        var c = self.sha384;
        return c.finalResult();
    }
};

fn wrapHandshake(allocator: Allocator, msgType: HandshakeType, body: []const u8) ![]u8 {
    if (body.len > 0xFFFFFF) return error.MessageTooLarge;
    const out = try allocator.alloc(u8, 4 + body.len);
    out[0] = @backingInt(msgType);
    out[1] = @intCast((body.len >> 16) & 0xFF);
    out[2] = @intCast((body.len >> 8) & 0xFF);
    out[3] = @intCast(body.len & 0xFF);
    @memcpy(out[4..], body);
    return out;
}

fn appendU16(list: *std.ArrayList(u8), a: Allocator, v: u16) !void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, v, .big);
    try list.appendSlice(a, &b);
}

fn appendExt(exts: *std.ArrayList(u8), a: Allocator, extType: u16, data: []const u8) !void {
    try appendU16(exts, a, extType);
    try appendU16(exts, a, @intCast(data.len));
    try exts.appendSlice(a, data);
}

pub const ClientHello = struct {
    random: [32]u8,
    sessionId: []const u8 = &.{},
    cipherSuites: []const cipher.CipherSuite = &cipher.DEFAULT_SUITES,
    curves: []const cipher.NamedCurve = &cipher.DEFAULT_CURVES,
    serverName: ?[]const u8 = null,
    alpn: []const alpnMod.Protocol = &.{},
    customAlpn: []const []const u8 = &.{},
    extendedMasterSecret: bool = true,
    renegotiationInfo: bool = true,
    /// RFC 5077 ticket to offer, or null to offer no ticket.
    sessionTicket: ?[]const u8 = null,
    /// Includes the RFC 5077 empty session_ticket extension when true.
    ticketSupport: bool = false,
    /// Requests OCSP stapling via `status_request` (0x0005, RFC 6066 §8).
    requestOcspStaple: bool = true,
    /// Requests Certificate Transparency SCTs via `signed_certificate_timestamp` (0x0012).
    requestSct: bool = true,

    pub fn encode(self: *const ClientHello, allocator: Allocator) ![]u8 {
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(allocator);

        // ProtocolVersion TLS 1.2 (0x0303)
        try body.appendSlice(allocator, &.{ 0x03, 0x03 });
        try body.appendSlice(allocator, &self.random);
        if (self.sessionId.len > 32) return error.TlsHandshakeFailed;
        try body.append(allocator, @intCast(self.sessionId.len));
        if (self.sessionId.len > 0) try body.appendSlice(allocator, self.sessionId);

        const extraScsv: usize = if (self.renegotiationInfo) 1 else 0;
        const csTotal = (self.cipherSuites.len + extraScsv) * 2;
        if (csTotal > std.math.maxInt(u16)) return error.TlsHandshakeFailed;
        try appendU16(&body, allocator, @intCast(csTotal));
        for (self.cipherSuites) |s| try appendU16(&body, allocator, @backingInt(s));
        if (self.renegotiationInfo) try appendU16(&body, allocator, emptyRenegotiationInfoScsv);

        // compression_methods: [null]
        try body.appendSlice(allocator, &.{ 0x01, 0x00 });

        var exts: std.ArrayList(u8) = .empty;
        defer exts.deinit(allocator);

        if (self.serverName) |sni| {
            if (sni.len == 0 or sni.len > std.math.maxInt(u16) - 3) return error.TlsHandshakeFailed;
            var sniBuf: std.ArrayList(u8) = .empty;
            defer sniBuf.deinit(allocator);
            try appendU16(&sniBuf, allocator, @intCast(3 + sni.len));
            try sniBuf.append(allocator, 0); // host_name
            try appendU16(&sniBuf, allocator, @intCast(sni.len));
            try sniBuf.appendSlice(allocator, sni);
            try appendExt(&exts, allocator, 0x0000, sniBuf.items);
        }

        // supported_groups (10): configured curves (default x25519, secp256r1, secp384r1)
        {
            const offeredCurves = if (self.curves.len > 0) self.curves else &cipher.DEFAULT_CURVES;
            var sgBuf: std.ArrayList(u8) = .empty;
            defer sgBuf.deinit(allocator);
            try appendU16(&sgBuf, allocator, @intCast(offeredCurves.len * 2));
            for (offeredCurves) |c| try appendU16(&sgBuf, allocator, @backingInt(c));
            try appendExt(&exts, allocator, 0x000A, sgBuf.items);
        }
        // ec_point_formats (11): uncompressed
        try appendExt(&exts, allocator, 0x000B, &.{ 0x01, 0x00 });
        // signature_algorithms (13): ECDSA P-256/P-384, Ed25519, RSA-PSS & RSA-PKCS#1 SHA-256/384/512.
        try appendExt(&exts, allocator, 0x000D, &.{
            0x00, 0x12,
            0x04, 0x03, // ecdsa_secp256r1_sha256
            0x05, 0x03, // ecdsa_secp384r1_sha384
            0x08, 0x07, // ed25519
            0x08, 0x04, // rsa_pss_rsae_sha256
            0x08, 0x05, // rsa_pss_rsae_sha384
            0x08, 0x06, // rsa_pss_rsae_sha512
            0x04, 0x01, // rsa_pkcs1_sha256
            0x05, 0x01, // rsa_pkcs1_sha384
            0x06, 0x01, // rsa_pkcs1_sha512
        });

        if (self.customAlpn.len > 0) {
            const listBytes = try alpnMod.buildCustomList(allocator, self.customAlpn);
            defer allocator.free(listBytes);
            var alpnExt: std.ArrayList(u8) = .empty;
            defer alpnExt.deinit(allocator);
            try appendU16(&alpnExt, allocator, @intCast(listBytes.len));
            try alpnExt.appendSlice(allocator, listBytes);
            try appendExt(&exts, allocator, 0x0010, alpnExt.items);
        } else if (self.alpn.len > 0) {
            const listBytes = try alpnMod.buildList(allocator, self.alpn);
            defer allocator.free(listBytes);
            var alpnExt: std.ArrayList(u8) = .empty;
            defer alpnExt.deinit(allocator);
            try appendU16(&alpnExt, allocator, @intCast(listBytes.len));
            try alpnExt.appendSlice(allocator, listBytes);
            try appendExt(&exts, allocator, 0x0010, alpnExt.items);
        }

        // status_request (5, RFC 6066 §8)
        if (self.requestOcspStaple) try appendExt(&exts, allocator, 0x0005, &.{ 0x01, 0x00, 0x00, 0x00, 0x00 });
        // signed_certificate_timestamp (18, RFC 6962)
        if (self.requestSct) try appendExt(&exts, allocator, 0x0012, &.{});

        // extended_master_secret (23, RFC 7627)
        if (self.extendedMasterSecret) try appendExt(&exts, allocator, 0x0017, &.{});
        // renegotiation_info (0xFF01, RFC 5746)
        if (self.renegotiationInfo) try appendExt(&exts, allocator, 0xFF01, &.{0x00});
        // session_ticket (35, RFC 5077)
        if (self.ticketSupport or self.sessionTicket != null) {
            const ticketBytes = self.sessionTicket orelse &.{};
            if (ticketBytes.len > std.math.maxInt(u16)) return error.TlsHandshakeFailed;
            try appendExt(&exts, allocator, 0x0023, ticketBytes);
        }

        if (exts.items.len > std.math.maxInt(u16)) return error.TlsHandshakeFailed;
        try appendU16(&body, allocator, @intCast(exts.items.len));
        try body.appendSlice(allocator, exts.items);

        return wrapHandshake(allocator, .client_hello, body.items);
    }
};

/// Certificate key type the server can authenticate with, used to filter
/// offered cipher suites during ClientHello decoding.
pub const CertKeyKind = enum { any, ecdsa, rsa };

pub const ParsedClientHello = struct {
    random: [32]u8,
    sessionIdBuf: [32]u8 = @splat(0),
    sessionIdLen: u8 = 0,
    selectedSuite: ?cipher.CipherSuite,
    supportsX25519: bool,
    supportsP256: bool,
    supportsP384: bool = false,
    extendedMasterSecret: bool = false,
    renegotiationInfo: bool = false,
    requestsOcsp: bool = false,
    requestsSct: bool = false,
    sigEcdsaP256Sha256: bool = true,
    sigEcdsaP384Sha384: bool = false,
    sigEd25519: bool = false,
    sigRsaPkcs1Sha256: bool = false,
    sigRsaPkcs1Sha384: bool = false,
    sigRsaPkcs1Sha512: bool = false,
    sigRsaPssRsaeSha256: bool = false,
    sigRsaPssRsaeSha384: bool = false,
    sigRsaPssRsaeSha512: bool = false,
    ticketSupport: bool = false,
    sessionTicket: ?[]u8 = null,
    serverName: ?[]u8,
    alpnList: [][]u8,
    allocator: Allocator,

    pub fn sessionId(self: *const ParsedClientHello) []const u8 {
        return self.sessionIdBuf[0..self.sessionIdLen];
    }

    pub fn deinit(self: *ParsedClientHello) void {
        if (self.sessionTicket) |t| self.allocator.free(t);
        if (self.serverName) |s| self.allocator.free(s);
        for (self.alpnList) |p| self.allocator.free(p);
        self.allocator.free(self.alpnList);
    }
};

pub fn decodeClientHello(allocator: Allocator, body: []const u8) !ParsedClientHello {
    return decodeClientHelloFor(allocator, body, .any);
}

pub fn decodeClientHelloFor(allocator: Allocator, body: []const u8, key_kind: CertKeyKind) !ParsedClientHello {
    if (body.len < 38) return error.TlsHandshakeFailed;
    const ver = std.mem.readInt(u16, body[0..2], .big);
    if (ver < 0x0303) return error.UnsupportedProtocol;
    const random: [32]u8 = body[2..34].*;
    var pos: usize = 34;

    const sidLen = body[pos];
    pos += 1;
    if (sidLen > 32 or pos + sidLen + 2 > body.len) return error.TlsHandshakeFailed;
    var sidBuf: [32]u8 = @splat(0);
    if (sidLen > 0) @memcpy(sidBuf[0..sidLen], body[pos .. pos + sidLen]);
    pos += sidLen;

    const csLen = std.mem.readInt(u16, body[pos..][0..2], .big);
    pos += 2;
    if (csLen % 2 != 0 or pos + csLen + 1 > body.len) return error.TlsHandshakeFailed;
    var selected: ?cipher.CipherSuite = null;
    var sawScsv = false;
    {
        var i: usize = 0;
        while (i < csLen) : (i += 2) {
            const offered = std.mem.readInt(u16, body[pos + i ..][0..2], .big);
            if (offered == emptyRenegotiationInfoScsv) sawScsv = true;
        }
    }
    for (cipher.DEFAULT_SUITES) |ours| {
        if (key_kind == .ecdsa and ours.isRsa()) continue;
        if (key_kind == .rsa and !ours.isRsa()) continue;
        var i: usize = 0;
        while (i < csLen) : (i += 2) {
            const offered = std.mem.readInt(u16, body[pos + i ..][0..2], .big);
            if (offered == @backingInt(ours)) {
                selected = ours;
                break;
            }
        }
        if (selected != null) break;
    }
    pos += csLen;

    const compLen = body[pos];
    pos += 1;
    if (pos + compLen > body.len) return error.TlsHandshakeFailed;
    pos += compLen;

    var serverName: ?[]u8 = null;
    errdefer if (serverName) |s| allocator.free(s);
    var ticketSupport = false;
    var sessionTicket: ?[]u8 = null;
    errdefer if (sessionTicket) |t| allocator.free(t);
    var alpnOut: std.ArrayList([]u8) = .empty;
    errdefer {
        for (alpnOut.items) |p| allocator.free(p);
        alpnOut.deinit(allocator);
    }
    var supportsX25519 = false;
    var supportsP256 = false;
    var supportsP384 = false;
    var ems = false;
    var renego = sawScsv;
    var requestsOcsp = false;
    var requestsSct = false;
    var sawSigAlgs = false;
    var sigEcdsa = false;
    var sigEcdsa384 = false;
    var sigEd25519 = false;
    var sigRsaPkcs1 = false;
    var sigRsaPkcs1384 = false;
    var sigRsaPkcs1512 = false;
    var sigRsaPss = false;
    var sigRsaPss384 = false;
    var sigRsaPss512 = false;

    if (pos + 2 <= body.len) {
        const extTotal = std.mem.readInt(u16, body[pos..][0..2], .big);
        pos += 2;
        if (pos + extTotal != body.len) return error.TlsHandshakeFailed;
        const end = pos + extTotal;
        var seenExts: [16]u16 = undefined;
        var seenCount: usize = 0;
        while (pos + 4 <= end) {
            const et = std.mem.readInt(u16, body[pos..][0..2], .big);
            const el = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
            pos += 4;
            if (pos + el > end) return error.TlsHandshakeFailed;
            // Reject duplicate known extensions (RFC 5246 §7.4.1.4).
            for (seenExts[0..seenCount]) |prev| {
                if (prev == et) return error.TlsHandshakeFailed;
            }
            switch (et) {
                0x0000, 0x0005, 0x000A, 0x000D, 0x0010, 0x0012, 0x0017, 0x0023, 0xFF01 => {
                    if (seenCount < seenExts.len) {
                        seenExts[seenCount] = et;
                        seenCount += 1;
                    }
                },
                else => {},
            }
            const ed = body[pos .. pos + el];
            pos += el;
            switch (et) {
                0x0000 => {
                    if (ed.len < 5) return error.TlsHandshakeFailed;
                    const listLen = std.mem.readInt(u16, ed[0..2], .big);
                    if (listLen + 2 != ed.len or ed[2] != 0) return error.TlsHandshakeFailed;
                    const nLen = std.mem.readInt(u16, ed[3..5], .big);
                    if (5 + nLen != ed.len or nLen == 0) return error.TlsHandshakeFailed;
                    serverName = try allocator.dupe(u8, ed[5 .. 5 + nLen]);
                },
                0x000A => {
                    if (ed.len < 2) return error.TlsHandshakeFailed;
                    const gl = std.mem.readInt(u16, ed[0..2], .big);
                    if (gl % 2 != 0 or 2 + gl != ed.len) return error.TlsHandshakeFailed;
                    var gpos: usize = 2;
                    while (gpos + 2 <= ed.len) : (gpos += 2) {
                        const g = std.mem.readInt(u16, ed[gpos..][0..2], .big);
                        if (g == @backingInt(cipher.NamedCurve.x25519)) supportsX25519 = true;
                        if (g == @backingInt(cipher.NamedCurve.secp256r1)) supportsP256 = true;
                        if (g == @backingInt(cipher.NamedCurve.secp384r1)) supportsP384 = true;
                    }
                },
                0x0005 => {
                    if (ed.len >= 1 and ed[0] == 1) requestsOcsp = true;
                },
                0x0012 => {
                    if (ed.len != 0) return error.TlsHandshakeFailed;
                    requestsSct = true;
                },
                0x0010 => {
                    if (ed.len < 2) return error.TlsHandshakeFailed;
                    const ll = std.mem.readInt(u16, ed[0..2], .big);
                    if (2 + ll != ed.len) return error.TlsHandshakeFailed;
                    const names = alpnMod.parseList(allocator, ed[2 .. 2 + ll]) catch return error.TlsHandshakeFailed;
                    defer allocator.free(names);
                    for (names) |nm| try alpnOut.append(allocator, try allocator.dupe(u8, nm));
                },
                0x0017 => {
                    if (ed.len != 0) return error.TlsHandshakeFailed;
                    ems = true;
                },
                0x000D => {
                    if (ed.len < 2) return error.TlsHandshakeFailed;
                    const sl = std.mem.readInt(u16, ed[0..2], .big);
                    if (sl % 2 != 0 or 2 + sl != ed.len) return error.TlsHandshakeFailed;
                    sawSigAlgs = true;
                    var sp: usize = 2;
                    while (sp + 2 <= ed.len) : (sp += 2) {
                        const alg = std.mem.readInt(u16, ed[sp..][0..2], .big);
                        if (alg == cipher.sigAlgEcdsaP256Sha256) sigEcdsa = true;
                        if (alg == cipher.sigAlgEcdsaP384Sha384) sigEcdsa384 = true;
                        if (alg == cipher.sigAlgEd25519) sigEd25519 = true;
                        if (alg == cipher.sigAlgRsaPkcs1Sha256) sigRsaPkcs1 = true;
                        if (alg == cipher.sigAlgRsaPkcs1Sha384) sigRsaPkcs1384 = true;
                        if (alg == cipher.sigAlgRsaPkcs1Sha512) sigRsaPkcs1512 = true;
                        if (alg == cipher.sigAlgRsaPssRsaeSha256) sigRsaPss = true;
                        if (alg == cipher.sigAlgRsaPssRsaeSha384) sigRsaPss384 = true;
                        if (alg == cipher.sigAlgRsaPssRsaeSha512) sigRsaPss512 = true;
                    }
                },
                0xFF01 => {
                    if (ed.len != 1 or ed[0] != 0) return error.TlsHandshakeFailed;
                    renego = true;
                },
                0x0023 => {
                    if (ed.len > 256) return error.TlsHandshakeFailed;
                    ticketSupport = true;
                    if (ed.len > 0) {
                        sessionTicket = try allocator.dupe(u8, ed);
                    }
                },
                else => {},
            }
        }
        if (pos != end) return error.TlsHandshakeFailed;
    } else if (pos != body.len) {
        return error.TlsHandshakeFailed;
    }

    return .{
        .random = random,
        .sessionIdBuf = sidBuf,
        .sessionIdLen = sidLen,
        .selectedSuite = selected,
        .supportsX25519 = supportsX25519,
        .supportsP256 = supportsP256,
        .supportsP384 = supportsP384,
        .extendedMasterSecret = ems,
        .renegotiationInfo = renego,
        .requestsOcsp = requestsOcsp,
        .requestsSct = requestsSct,
        .sigEcdsaP256Sha256 = if (sawSigAlgs) sigEcdsa else true,
        .sigEcdsaP384Sha384 = sigEcdsa384,
        .sigEd25519 = sigEd25519,
        .sigRsaPkcs1Sha256 = sigRsaPkcs1,
        .sigRsaPkcs1Sha384 = sigRsaPkcs1384,
        .sigRsaPkcs1Sha512 = sigRsaPkcs1512,
        .sigRsaPssRsaeSha256 = sigRsaPss,
        .sigRsaPssRsaeSha384 = sigRsaPss384,
        .sigRsaPssRsaeSha512 = sigRsaPss512,
        .ticketSupport = ticketSupport,
        .sessionTicket = sessionTicket,
        .serverName = serverName,
        .alpnList = try alpnOut.toOwnedSlice(allocator),
        .allocator = allocator,
    };
}

pub const ServerHelloOptions = struct {
    random: [32]u8,
    sessionId: []const u8 = &.{},
    suite: cipher.CipherSuite,
    alpn: ?alpnMod.Protocol = null,
    customAlpn: ?[]const u8 = null,
    extendedMasterSecret: bool = false,
    renegotiationInfo: bool = false,
    sessionTicket: bool = false,
    statusRequest: bool = false,
    sctList: ?[]const u8 = null,
};

pub fn encodeServerHello(allocator: Allocator, opts: ServerHelloOptions) ![]u8 {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);

    try body.appendSlice(allocator, &.{ 0x03, 0x03 });
    try body.appendSlice(allocator, &opts.random);
    if (opts.sessionId.len > 32) return error.TlsHandshakeFailed;
    try body.append(allocator, @intCast(opts.sessionId.len));
    if (opts.sessionId.len > 0) try body.appendSlice(allocator, opts.sessionId);
    try appendU16(&body, allocator, @backingInt(opts.suite));
    try body.append(allocator, 0x00); // compression null

    var exts: std.ArrayList(u8) = .empty;
    defer exts.deinit(allocator);

    const alpnName: ?[]const u8 = opts.customAlpn orelse if (opts.alpn) |p| p.wireName() else null;
    if (alpnName) |name| {
        var alpnExt: std.ArrayList(u8) = .empty;
        defer alpnExt.deinit(allocator);
        try appendU16(&alpnExt, allocator, @intCast(1 + name.len));
        try alpnExt.append(allocator, @intCast(name.len));
        try alpnExt.appendSlice(allocator, name);
        try appendExt(&exts, allocator, 0x0010, alpnExt.items);
    }
    if (opts.extendedMasterSecret) try appendExt(&exts, allocator, 0x0017, &.{});
    if (opts.renegotiationInfo) try appendExt(&exts, allocator, 0xFF01, &.{0x00});
    if (opts.sessionTicket) try appendExt(&exts, allocator, 0x0023, &.{});
    if (opts.statusRequest) try appendExt(&exts, allocator, 0x0005, &.{});
    if (opts.sctList) |sctBytes| try appendExt(&exts, allocator, 0x0012, sctBytes);

    if (exts.items.len > 0) {
        try appendU16(&body, allocator, @intCast(exts.items.len));
        try body.appendSlice(allocator, exts.items);
    }
    return wrapHandshake(allocator, .server_hello, body.items);
}

pub const ParsedServerHello = struct {
    random: [32]u8,
    sessionIdBuf: [32]u8 = @splat(0),
    sessionIdLen: u8 = 0,
    suite: cipher.CipherSuite,
    alpn: ?alpnMod.Protocol,
    alpnRawBuf: [255]u8 = @splat(0),
    alpnRawLen: u8 = 0,
    extendedMasterSecret: bool = false,
    renegotiationInfo: bool = false,
    sessionTicket: bool = false,
    statusRequest: bool = false,
    sctList: ?[]u8 = null,
    allocator: Allocator,

    pub fn sessionId(self: *const ParsedServerHello) []const u8 {
        return self.sessionIdBuf[0..self.sessionIdLen];
    }

    pub fn alpnRaw(self: *const ParsedServerHello) ?[]const u8 {
        return if (self.alpnRawLen > 0) self.alpnRawBuf[0..self.alpnRawLen] else null;
    }

    pub fn deinit(self: *ParsedServerHello) void {
        if (self.sctList) |s| {
            self.allocator.free(s);
            self.sctList = null;
        }
    }
};

pub fn decodeServerHello(allocator: Allocator, body: []const u8) !ParsedServerHello {
    if (body.len < 38) return error.TlsHandshakeFailed;
    const ver = std.mem.readInt(u16, body[0..2], .big);
    if (ver != 0x0303) return error.UnsupportedProtocol;
    const random: [32]u8 = body[2..34].*;
    var pos: usize = 34;

    const sidLen = body[pos];
    pos += 1;
    if (sidLen > 32 or pos + sidLen + 3 > body.len) return error.TlsHandshakeFailed;
    var sidBuf: [32]u8 = @splat(0);
    if (sidLen > 0) @memcpy(sidBuf[0..sidLen], body[pos .. pos + sidLen]);
    pos += sidLen;

    const suite = cipher.CipherSuite.fromWire(std.mem.readInt(u16, body[pos..][0..2], .big)) orelse return error.UnsupportedCipher;
    pos += 2;
    if (body[pos] != 0) return error.TlsHandshakeFailed;
    pos += 1;

    var selectedAlpn: ?alpnMod.Protocol = null;
    var alpnRawBuf: [255]u8 = @splat(0);
    var alpnRawLen: u8 = 0;
    var ems = false;
    var renego = false;
    var sessionTicket = false;
    var statusRequest = false;
    var sctList: ?[]u8 = null;
    errdefer if (sctList) |s| allocator.free(s);

    if (pos + 2 <= body.len) {
        const extTotal = std.mem.readInt(u16, body[pos..][0..2], .big);
        pos += 2;
        if (pos + extTotal != body.len) return error.TlsHandshakeFailed;
        const end = pos + extTotal;
        var seenExts: [16]u16 = undefined;
        var seenCount: usize = 0;
        while (pos + 4 <= end) {
            const et = std.mem.readInt(u16, body[pos..][0..2], .big);
            const el = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
            pos += 4;
            if (pos + el > end) return error.TlsHandshakeFailed;
            for (seenExts[0..seenCount]) |prev| {
                if (prev == et) return error.TlsHandshakeFailed;
            }
            if (seenCount < seenExts.len) {
                seenExts[seenCount] = et;
                seenCount += 1;
            }
            const ed = body[pos .. pos + el];
            pos += el;
            switch (et) {
                0x0010 => {
                    if (ed.len < 2) return error.TlsHandshakeFailed;
                    const ll = std.mem.readInt(u16, ed[0..2], .big);
                    if (2 + ll != ed.len) return error.TlsHandshakeFailed;
                    const names = alpnMod.parseList(allocator, ed[2 .. 2 + ll]) catch return error.TlsHandshakeFailed;
                    defer allocator.free(names);
                    // RFC 7301 §3.1: ServerHello ALPN must contain exactly one protocol name.
                    if (names.len != 1) return error.TlsHandshakeFailed;
                    selectedAlpn = alpnMod.Protocol.fromWire(names[0]);
                    const copyLen = @min(names[0].len, alpnRawBuf.len);
                    @memcpy(alpnRawBuf[0..copyLen], names[0][0..copyLen]);
                    alpnRawLen = @intCast(copyLen);
                },
                0x0017 => {
                    if (ed.len != 0) return error.TlsHandshakeFailed;
                    ems = true;
                },
                0xFF01 => {
                    if (ed.len != 1 or ed[0] != 0) return error.TlsHandshakeFailed;
                    renego = true;
                },
                0x0023 => {
                    if (ed.len != 0) return error.TlsHandshakeFailed;
                    sessionTicket = true;
                },
                0x0005 => {
                    if (ed.len != 0) return error.TlsHandshakeFailed;
                    statusRequest = true;
                },
                0x0012 => {
                    sctList = try allocator.dupe(u8, ed);
                },
                else => {},
            }
        }
        if (pos != end) return error.TlsHandshakeFailed;
    } else if (pos != body.len) {
        return error.TlsHandshakeFailed;
    }
    return .{
        .random = random,
        .sessionIdBuf = sidBuf,
        .sessionIdLen = sidLen,
        .suite = suite,
        .alpn = selectedAlpn,
        .alpnRawBuf = alpnRawBuf,
        .alpnRawLen = alpnRawLen,
        .extendedMasterSecret = ems,
        .renegotiationInfo = renego,
        .sessionTicket = sessionTicket,
        .statusRequest = statusRequest,
        .sctList = sctList,
        .allocator = allocator,
    };
}

/// Encodes TLS 1.2 CertificateStatus (type 22, RFC 6066 §8) carrying an OCSP DER response.
pub fn encodeCertificateStatus(allocator: Allocator, ocspDer: []const u8) ![]u8 {
    var body = try allocator.alloc(u8, 4 + ocspDer.len);
    defer allocator.free(body);
    body[0] = 1; // status_type = ocsp
    body[1] = @intCast((ocspDer.len >> 16) & 0xFF);
    body[2] = @intCast((ocspDer.len >> 8) & 0xFF);
    body[3] = @intCast(ocspDer.len & 0xFF);
    @memcpy(body[4..], ocspDer);
    return wrapHandshake(allocator, .certificate_status, body);
}

/// Decodes TLS 1.2 CertificateStatus body (without 4-byte handshake header), returning borrowed OCSP DER.
pub fn decodeCertificateStatus(body: []const u8) ![]const u8 {
    if (body.len < 4 or body[0] != 1) return error.TlsHandshakeFailed;
    const rLen: usize = (@as(usize, body[1]) << 16) | (@as(usize, body[2]) << 8) | body[3];
    if (4 + rLen != body.len) return error.TlsHandshakeFailed;
    return body[4..];
}

pub fn encodeCertificate(allocator: Allocator, ders: []const []const u8) ![]u8 {
    var listLen: usize = 0;
    for (ders) |d| listLen += 3 + d.len;
    var body = try allocator.alloc(u8, 3 + listLen);
    defer allocator.free(body);
    body[0] = @intCast((listLen >> 16) & 0xFF);
    body[1] = @intCast((listLen >> 8) & 0xFF);
    body[2] = @intCast(listLen & 0xFF);
    var pos: usize = 3;
    for (ders) |d| {
        body[pos] = @intCast((d.len >> 16) & 0xFF);
        body[pos + 1] = @intCast((d.len >> 8) & 0xFF);
        body[pos + 2] = @intCast(d.len & 0xFF);
        pos += 3;
        @memcpy(body[pos..][0..d.len], d);
        pos += d.len;
    }
    return wrapHandshake(allocator, .certificate, body);
}

pub fn decodeCertificate(allocator: Allocator, body: []const u8) ![][]u8 {
    if (body.len < 3) return error.TlsHandshakeFailed;
    const listLen = (@as(usize, body[0]) << 16) | (@as(usize, body[1]) << 8) | body[2];
    if (3 + listLen != body.len) return error.TlsHandshakeFailed;
    var ders: std.ArrayList([]u8) = .empty;
    errdefer {
        for (ders.items) |d| allocator.free(d);
        ders.deinit(allocator);
    }
    var pos: usize = 3;
    const maxChainCount: usize = 16;
    while (pos < body.len) {
        if (ders.items.len >= maxChainCount) return error.TlsHandshakeFailed;
        if (pos + 3 > body.len) return error.TlsHandshakeFailed;
        const cLen = (@as(usize, body[pos]) << 16) | (@as(usize, body[pos + 1]) << 8) | body[pos + 2];
        pos += 3;
        if (pos + cLen > body.len or !certMod.checkDerStructure(body[pos .. pos + cLen])) {
            return error.TlsHandshakeFailed;
        }
        try ders.append(allocator, try allocator.dupe(u8, body[pos .. pos + cLen]));
        pos += cLen;
    }
    return ders.toOwnedSlice(allocator);
}

pub fn encodeServerKeyExchange(
    allocator: Allocator,
    curve: cipher.NamedCurve,
    pubKey: []const u8,
    sigAlg: u16,
    signature: []const u8,
) ![]u8 {
    if (pubKey.len > 255 or signature.len > std.math.maxInt(u16)) return error.TlsHandshakeFailed;
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    try body.append(allocator, 3); // named_curve
    try appendU16(&body, allocator, @backingInt(curve));
    try body.append(allocator, @intCast(pubKey.len));
    try body.appendSlice(allocator, pubKey);
    try appendU16(&body, allocator, sigAlg);
    try appendU16(&body, allocator, @intCast(signature.len));
    try body.appendSlice(allocator, signature);
    return wrapHandshake(allocator, .server_key_exchange, body.items);
}

pub const ParsedServerKeyExchange = struct {
    curve: cipher.NamedCurve,
    params: []const u8,
    pubKey: []const u8,
    sigAlg: u16,
    signature: []const u8,
};

pub fn decodeServerKeyExchange(body: []const u8) !ParsedServerKeyExchange {
    if (body.len < 5 or body[0] != 3) return error.TlsHandshakeFailed;
    const curve = cipher.NamedCurve.fromWire(std.mem.readInt(u16, body[1..3], .big)) orelse return error.TlsHandshakeFailed;
    const pkLen = body[3];
    if (4 + pkLen + 4 > body.len) return error.TlsHandshakeFailed;
    const params = body[0 .. 4 + pkLen];
    const pubKey = body[4 .. 4 + pkLen];
    const sigAlg = std.mem.readInt(u16, body[4 + pkLen ..][0..2], .big);
    const sigLen = std.mem.readInt(u16, body[6 + pkLen ..][0..2], .big);
    if (8 + pkLen + sigLen != body.len) return error.TlsHandshakeFailed;
    return .{
        .curve = curve,
        .params = params,
        .pubKey = pubKey,
        .sigAlg = sigAlg,
        .signature = body[8 + pkLen ..],
    };
}

/// Encodes TLS 1.2 CertificateRequest (type 13, RFC 5246 §7.4.4) advertising
/// RSA and ECDSA client certificate types and signature algorithms.
pub fn encodeCertificateRequest(allocator: Allocator) ![]u8 {
    // cert_types: [2, 1 (rsa_sign), 64 (ecdsa_sign)]
    // sig_algs:   length 6: ecdsa_secp256r1_sha256, rsa_pkcs1_sha256, rsa_pss_rsae_sha256
    // cert_auths: empty list
    return wrapHandshake(allocator, .certificate_request, &.{ 2, 1, 64, 0, 6, 0x04, 0x03, 0x04, 0x01, 0x08, 0x04, 0, 0 });
}

pub fn encodeCertificateVerify(allocator: Allocator, sigAlg: u16, signature: []const u8) ![]u8 {
    if (signature.len > std.math.maxInt(u16)) return error.TlsHandshakeFailed;
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    try appendU16(&body, allocator, sigAlg);
    try appendU16(&body, allocator, @intCast(signature.len));
    try body.appendSlice(allocator, signature);
    return wrapHandshake(allocator, .certificate_verify, body.items);
}

pub const ParsedCertificateVerify = struct {
    sigAlg: u16,
    signature: []const u8,
};

pub fn decodeCertificateVerify(body: []const u8) !ParsedCertificateVerify {
    if (body.len < 4) return error.TlsHandshakeFailed;
    const sigAlg = std.mem.readInt(u16, body[0..2], .big);
    const sigLen = std.mem.readInt(u16, body[2..4], .big);
    if (4 + sigLen != body.len) return error.TlsHandshakeFailed;
    return .{ .sigAlg = sigAlg, .signature = body[4..] };
}

pub fn encodeServerHelloDone(allocator: Allocator) ![]u8 {
    return wrapHandshake(allocator, .server_hello_done, &.{});
}

pub fn encodeClientKeyExchange(allocator: Allocator, pubKey: []const u8) ![]u8 {
    if (pubKey.len > 255) return error.TlsHandshakeFailed;
    var body = try allocator.alloc(u8, 1 + pubKey.len);
    defer allocator.free(body);
    body[0] = @intCast(pubKey.len);
    @memcpy(body[1..], pubKey);
    return wrapHandshake(allocator, .client_key_exchange, body);
}

pub fn decodeClientKeyExchange(body: []const u8) ![]const u8 {
    if (body.len < 2) return error.TlsHandshakeFailed;
    const len = body[0];
    if (1 + len != body.len) return error.TlsHandshakeFailed;
    return body[1..];
}

pub fn encodeFinished(allocator: Allocator, verifyData: [12]u8) ![]u8 {
    return wrapHandshake(allocator, .finished, &verifyData);
}

pub const NewSessionTicket = struct {
    lifetimeHint: u32,
    ticket: []const u8,
};

pub fn encodeNewSessionTicket(allocator: Allocator, lifetimeHint: u32, ticket: []const u8) ![]u8 {
    if (ticket.len > std.math.maxInt(u16)) return error.MessageTooLarge;
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    var lifeBuf: [4]u8 = undefined;
    std.mem.writeInt(u32, &lifeBuf, lifetimeHint, .big);
    try body.appendSlice(allocator, &lifeBuf);
    try appendU16(&body, allocator, @intCast(ticket.len));
    try body.appendSlice(allocator, ticket);
    return wrapHandshake(allocator, .new_session_ticket, body.items);
}

pub fn decodeNewSessionTicket(body: []const u8) !NewSessionTicket {
    if (body.len < 6) return error.TlsHandshakeFailed;
    const lifetimeHint = std.mem.readInt(u32, body[0..4], .big);
    const tlen = std.mem.readInt(u16, body[4..6], .big);
    if (6 + tlen != body.len) return error.TlsHandshakeFailed;
    return .{ .lifetimeHint = lifetimeHint, .ticket = body[6..] };
}

test "TLS 1.2 ClientHello/ServerHello roundtrip with EMS, SCSV, session ID, and downgrade sentinel" {
    const a = std.testing.allocator;
    const cr: [32]u8 = @splat(0x42);
    const sid = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const ch = try (ClientHello{
        .random = cr,
        .sessionId = &sid,
        .serverName = "example.com",
        .alpn = &.{ .h2, .@"http/1.1" },
        .extendedMasterSecret = true,
        .renegotiationInfo = true,
    }).encode(a);
    defer a.free(ch);
    var parsed = try decodeClientHello(a, ch[4..]);
    defer parsed.deinit();
    try std.testing.expectEqualSlices(u8, &sid, parsed.sessionId());
    try std.testing.expect(parsed.extendedMasterSecret);
    try std.testing.expect(parsed.renegotiationInfo);
    try std.testing.expectEqualStrings("example.com", parsed.serverName.?);

    var sr: [32]u8 = @splat(0x99);
    @memcpy(sr[24..32], &tls12DowngradeSentinel);
    try std.testing.expect(hasDowngradeSentinel(sr));
    const sh = try encodeServerHello(a, .{
        .random = sr,
        .sessionId = &sid,
        .suite = .ecdhe_ecdsa_aes_256_gcm_sha384,
        .alpn = .@"http/1.1",
        .extendedMasterSecret = true,
        .renegotiationInfo = true,
    });
    defer a.free(sh);
    const psh = try decodeServerHello(a, sh[4..]);
    try std.testing.expectEqualSlices(u8, &sid, psh.sessionId());
    try std.testing.expect(psh.extendedMasterSecret);
    try std.testing.expect(psh.renegotiationInfo);
    try std.testing.expect(hasDowngradeSentinel(psh.random));
}

test "TLS 1.2 handshake rejects duplicate extensions and multi-entry ServerHello ALPN" {
    const a = std.testing.allocator;
    // ServerHello with duplicate extended_master_secret extensions (0x0017).
    var shDup: [38 + 2 + 8]u8 = @splat(0);
    shDup[0] = 0x03;
    shDup[1] = 0x03;
    shDup[35] = 0xc0;
    shDup[36] = 0x2b;
    shDup[39] = 8;
    shDup[41] = 0x17;
    shDup[45] = 0x17;
    try std.testing.expectError(error.TlsHandshakeFailed, decodeServerHello(a, &shDup));

    // ServerHello ALPN containing two protocol entries ("h2", "h1").
    var shAlpn: [38 + 2 + 12]u8 = @splat(0);
    shAlpn[0] = 0x03;
    shAlpn[1] = 0x03;
    shAlpn[35] = 0xc0;
    shAlpn[36] = 0x2b;
    shAlpn[39] = 12;
    shAlpn[41] = 0x10;
    shAlpn[43] = 8;
    shAlpn[45] = 6;
    shAlpn[46] = 2;
    shAlpn[47] = 'h';
    shAlpn[48] = '2';
    shAlpn[49] = 2;
    shAlpn[50] = 'h';
    shAlpn[51] = '1';
    try std.testing.expectError(error.TlsHandshakeFailed, decodeServerHello(a, &shAlpn));
}
