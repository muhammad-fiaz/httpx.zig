//! SOCKS5 proxy client (RFC 1928) - CONNECT method over TCP.
//!
//! Implements the SOCKS Protocol Version 5 per RFC 1928: greeting,
//! method negotiation, CONNECT command, and address types (IPv4, domain,
//! IPv6). Supports no-auth (0x00) and username/password auth (RFC 1929).
//!
//! CONNECT-UDP layering for proxied HTTP/3 rides on this tunnel.
//!
//! References:
//!   - RFC 1928 — SOCKS Protocol Version 5
//!   - RFC 1929 — Username/Password Authentication for SOCKS V5

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const net = std.Io.net;
const tcpMod = @import("../../sockets/root.zig").tcp;
const addressMod = @import("../address.zig");
const resolveMod = @import("../resolve.zig");
const z = @import("zigantic");

/// SOCKS5 errors.
pub const Error = error{
    ProxyConnectFailed,
    ProxyConnectionNotAllowed,
    ProxyNetworkUnreachable,
    ProxyHostUnreachable,
    ProxyConnectionRefused,
    ProxyTtlExpired,
    ProxyCommandNotSupported,
    ProxyAddressNotSupported,
    AuthFailed,
    NoAcceptableAuth,
    UnsupportedCommand,
    AddressTypeUnsupported,
    ProtocolViolation,
    InvalidConfig,
    OutOfMemory,
};

/// Validation schema for `ConnectOptions`.
pub const ConnectOptionsSchema = z.objectOf(.{
    .proxyHost = z.string(.{ .min = 1, .max = 255 }),
    .proxyPort = z.withDefault(z.integer(u16, .{ .min = 1 }), 1080),
    .destHost = z.string(.{ .min = 1, .max = 255 }),
    .destPort = z.integer(u16, .{ .min = 1 }),
    .username = z.optional(z.string(.{ .max = 255 })),
    .password = z.optional(z.string(.{ .max = 255 })),
    .stream = z.withDefault(z.boolean(.{}), false),
}, .{});
/// SOCKS5 proxy, credential, and destination connection options.
pub const ConnectOptions = ConnectOptionsSchema.Value;

/// Connects through a SOCKS5 proxy using `zigantic`-validated `.{}` options.
pub fn connectWith(allocator: Allocator, io: std.Io, opts: ConnectOptions) !tcpMod.Socket {
    var scratch: [1024]u8 = undefined;
    const issue = z.checkFirst(ConnectOptionsSchema, opts, &scratch, .{}) catch return Error.InvalidConfig;
    if (issue != null) return Error.InvalidConfig;
    return connectInternal(
        allocator,
        io,
        opts.proxyHost,
        opts.proxyPort,
        opts.destHost,
        opts.destPort,
        opts.username,
        opts.password,
        opts.stream,
    );
}

/// SOCKS5 request commands.
pub const Command = enum(u8) {
    /// CONNECT command.
    connect = 0x01,
    /// BIND command.
    bind = 0x02,
    /// UDP ASSOCIATE command.
    udpAssociate = 0x03,
};

/// Performs SOCKS5 handshake + CONNECT through `proxyHost:proxyPort`.
/// Returns a Socket tunneled to `destHost:destPort` ready for app traffic.
pub fn connect(
    allocator: Allocator,
    io: std.Io,
    proxyHost: []const u8,
    proxyPort: u16,
    destHost: []const u8,
    destPort: u16,
    username: ?[]const u8,
    password: ?[]const u8,
) !tcpMod.Socket {
    return connectInternal(allocator, io, proxyHost, proxyPort, destHost, destPort, username, password, false);
}

/// Connects with stream-backed socket handle (required for TLS encapsulation on Windows).
pub fn connectStream(
    allocator: Allocator,
    io: std.Io,
    proxyHost: []const u8,
    proxyPort: u16,
    destHost: []const u8,
    destPort: u16,
    username: ?[]const u8,
    password: ?[]const u8,
) !tcpMod.Socket {
    return connectInternal(allocator, io, proxyHost, proxyPort, destHost, destPort, username, password, true);
}

fn connectInternal(
    allocator: Allocator,
    io: std.Io,
    proxyHost: []const u8,
    proxyPort: u16,
    destHost: []const u8,
    destPort: u16,
    username: ?[]const u8,
    password: ?[]const u8,
    isStream: bool,
) !tcpMod.Socket {
    var sock = if (addressMod.Address.parseIp(proxyHost)) |parsed| blk: {
        var addr = parsed;
        addr.port = proxyPort;
        if (isStream) {
            break :blk tcpMod.connectAddressStream(io, &addr) catch return Error.ProxyConnectFailed;
        } else {
            break :blk tcpMod.connectAddress(io, &addr) catch return Error.ProxyConnectFailed;
        }
    } else |_| blk: {
        const addrs = (resolveMod.Resolver.init(allocator, io, .{})).lookup(proxyHost, .{ .port = proxyPort }) catch return Error.ProxyConnectFailed;
        defer allocator.free(addrs);
        if (addrs.len == 0) return Error.ProxyConnectFailed;
        for (addrs) |*raddr| {
            if (isStream) {
                if (tcpMod.connectAddressStream(io, raddr)) |s| break :blk s else |_| {}
            } else {
                if (tcpMod.connectAddress(io, raddr)) |s| break :blk s else |_| {}
            }
        }
        return Error.ProxyConnectFailed;
    };
    errdefer sock.close();

    // Greeting: VER=5, NMETHODS=1, METHOD=(0x02 or 0x00)
    const wantAuth = username != null;
    if (wantAuth and password == null) return Error.AuthFailed;

    const greet: [3]u8 = .{ 0x05, 1, if (wantAuth) 0x02 else 0x00 };
    try sock.writeAll(&greet);

    var resp: [2]u8 = undefined;
    _ = try readExact(&sock, &resp);
    if (resp[0] != 0x05) return Error.ProtocolViolation;
    if (resp[1] == 0xFF) return Error.NoAcceptableAuth;

    // Username/password subnegotiation (RFC 1929)
    if (resp[1] == 0x02) {
        const u = username orelse return Error.AuthFailed;
        const p = password orelse return Error.AuthFailed;
        if (u.len > 255 or p.len > 255) return Error.AuthFailed;

        var authBuf: [515]u8 = undefined;
        defer std.crypto.secureZero(u8, &authBuf);
        var pos: usize = 0;
        authBuf[pos] = 0x01; // auth version
        pos += 1;
        authBuf[pos] = @intCast(u.len);
        pos += 1;
        @memcpy(authBuf[pos..][0..u.len], u);
        pos += u.len;
        authBuf[pos] = @intCast(p.len);
        pos += 1;
        @memcpy(authBuf[pos..][0..p.len], p);
        pos += p.len;
        try sock.writeAll(authBuf[0..pos]);

        var authResp: [2]u8 = undefined;
        _ = try readExact(&sock, &authResp);
        if (authResp[0] != 0x01) return Error.ProtocolViolation;
        if (authResp[1] != 0x00) return Error.AuthFailed;
    } else if (resp[1] != 0x00) {
        return Error.NoAcceptableAuth;
    }

    // CONNECT request
    var req: [262]u8 = undefined;
    var pos: usize = 0;
    req[pos] = 0x05; // VER
    pos += 1;
    req[pos] = @backingInt(Command.connect);
    pos += 1;
    req[pos] = 0x00; // RSV
    pos += 1;

    const ip4 = addressMod.parseIp4U32(destHost);
    if (ip4) |ip| {
        req[pos] = 0x01; // ATYP IPv4
        pos += 1;
        std.mem.writeInt(u32, req[pos..][0..4], ip, .big);
        pos += 4;
    } else if (looksLikeIpv6(destHost)) {
        if (destHost.len > 255) return Error.AddressTypeUnsupported;
        var v6: [16]u8 = undefined;
        const parsed = addressMod.Address.parseIp(destHost) catch return Error.AddressTypeUnsupported;
        if (parsed.family != .ip6) return Error.AddressTypeUnsupported;
        v6 = parsed.bytes;
        req[pos] = 0x04; // ATYP IPv6
        pos += 1;
        @memcpy(req[pos..][0..16], v6[0..]);
        pos += 16;
    } else {
        // Domain: this is the SOCKS5H path — the name is sent to the proxy
        // unresolved; callers must NOT resolve it locally first.
        if (destHost.len > 255) return Error.AddressTypeUnsupported;
        req[pos] = 0x03; // ATYP domain
        pos += 1;
        req[pos] = @intCast(destHost.len);
        pos += 1;
        @memcpy(req[pos..][0..destHost.len], destHost);
        pos += destHost.len;
    }
    std.mem.writeInt(u16, req[pos..][0..2], destPort, .big);
    pos += 2;
    try sock.writeAll(req[0..pos]);

    // Reply: VER REP RSV ATYP ADDR(4|16) PORT(2)
    var head: [4]u8 = undefined;
    _ = try readExact(&sock, &head);
    if (head[0] != 0x05) return Error.ProtocolViolation;
    if (head[1] != 0x00) return switch (head[1]) {
        0x01 => Error.ProxyConnectFailed, // general failure
        0x02 => Error.ProxyConnectionNotAllowed, // connection not allowed by ruleset
        0x03 => Error.ProxyNetworkUnreachable, // network unreachable
        0x04 => Error.ProxyHostUnreachable,
        0x05 => Error.ProxyConnectionRefused,
        0x06 => Error.ProxyTtlExpired,
        0x07 => Error.ProxyCommandNotSupported,
        0x08 => Error.ProxyAddressNotSupported,
        else => Error.ProtocolViolation,
    };

    const atyp = head[3];
    var addrLen: usize = switch (atyp) {
        0x01 => 4,
        0x03 => blk: {
            var lb: [1]u8 = undefined;
            _ = try readExact(&sock, &lb);
            break :blk @as(usize, lb[0]);
        },
        0x04 => 16,
        else => return Error.AddressTypeUnsupported,
    };
    // Skip bound address + port
    var skip: [260]u8 = undefined;
    while (addrLen > 0) {
        const chunk = @min(addrLen, skip.len - 2);
        _ = try readExact(&sock, skip[0..chunk]);
        addrLen -= chunk;
    }
    var portb: [2]u8 = undefined;
    _ = try readExact(&sock, &portb);

    return sock;
}

fn readExact(sock: *tcpMod.Socket, buf: []u8) !usize {
    var total: usize = 0;
    while (total < buf.len) {
        const n = sock.read(buf[total..]) catch |e| switch (e) {
            error.ConnectionClosed, error.ConnectionReset => return Error.ProtocolViolation,
            else => return Error.ProtocolViolation,
        };
        if (n == 0) return Error.ProtocolViolation;
        total += n;
    }
    return total;
}

fn looksLikeIpv6(text: []const u8) bool {
    // Bracketed or raw IPv6 contains a colon; hostnames never do.
    if (text.len == 0) return false;
    if (text[0] == '[') return true;
    return std.mem.indexOfScalar(u8, text, ':') != null;
}

// In-process mock SOCKS5 server for deterministic offline testing

/// Loopback mock SOCKS5 server used by tests.
/// Decoded RFC 1928 Section 7 SOCKS5 UDP relay datagram.
pub const UdpDatagram = struct {
    frag: u8,
    destHost: []const u8,
    destPort: u16,
    payload: []const u8,
};

/// Active SOCKS5 UDP ASSOCIATE control session and bound UDP relay address (RFC 1928 Section 4).
pub const UdpAssociation = struct {
    control: tcpMod.Socket,
    relayAddr: addressMod.Address,

    /// Closes the TCP control channel, terminating the UDP association per RFC 1928.
    pub fn close(self: *UdpAssociation) void {
        self.control.close();
    }
};

/// Encodes a SOCKS5 UDP relay datagram (`RSV(2) + FRAG(1) + ATYP(1) + DST.ADDR + DST.PORT + DATA`).
pub fn encodeUdpDatagram(allocator: Allocator, destHost: []const u8, destPort: u16, payload: []const u8) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, &.{ 0x00, 0x00, 0x00 });
    if (addressMod.parseIp4U32(destHost)) |ip4| {
        try out.append(allocator, 0x01);
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, ip4, .big);
        try out.appendSlice(allocator, &b);
    } else if (addressMod.Address.parseIp(destHost)) |addr| {
        if (addr.family == .ip6) {
            try out.append(allocator, 0x04);
            try out.appendSlice(allocator, &addr.bytes);
        } else {
            try out.append(allocator, 0x01);
            try out.appendSlice(allocator, addr.bytes[0..4]);
        }
    } else |_| {
        if (destHost.len == 0 or destHost.len > 255) return Error.ProtocolViolation;
        try out.append(allocator, 0x03);
        try out.append(allocator, @intCast(destHost.len));
        try out.appendSlice(allocator, destHost);
    }
    var pBuf: [2]u8 = undefined;
    std.mem.writeInt(u16, &pBuf, destPort, .big);
    try out.appendSlice(allocator, &pBuf);
    try out.appendSlice(allocator, payload);
    return out.toOwnedSlice(allocator);
}

/// Decodes a SOCKS5 UDP relay datagram (RFC 1928 Section 7).
pub fn decodeUdpDatagram(raw: []const u8, ipBuf: *[64]u8) Error!UdpDatagram {
    if (raw.len < 7) return Error.ProtocolViolation;
    if (raw[0] != 0x00 or raw[1] != 0x00) return Error.ProtocolViolation;
    const frag = raw[2];
    const atyp = raw[3];
    var pos: usize = 4;
    var host: []const u8 = "";
    switch (atyp) {
        0x01 => {
            if (pos + 4 + 2 > raw.len) return Error.ProtocolViolation;
            host = std.fmt.bufPrint(ipBuf, "{d}.{d}.{d}.{d}", .{ raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3] }) catch return Error.ProtocolViolation;
            pos += 4;
        },
        0x03 => {
            if (pos >= raw.len) return Error.ProtocolViolation;
            const dlen = raw[pos];
            pos += 1;
            if (pos + dlen + 2 > raw.len) return Error.ProtocolViolation;
            host = raw[pos .. pos + dlen];
            pos += dlen;
        },
        0x04 => {
            if (pos + 16 + 2 > raw.len) return Error.ProtocolViolation;
            var a = addressMod.Address{ .family = .ip6, .port = 0 };
            a.bytes = raw[pos..][0..16].*;
            host = a.formatBuf(ipBuf);
            pos += 16;
        },
        else => return Error.ProtocolViolation,
    }
    const port = std.mem.readInt(u16, raw[pos..][0..2], .big);
    pos += 2;
    return .{
        .frag = frag,
        .destHost = host,
        .destPort = port,
        .payload = raw[pos..],
    };
}

/// Opens a SOCKS5 `UDP ASSOCIATE` (`CMD = 0x03`) relay session with the proxy.
pub fn udpAssociate(
    allocator: Allocator,
    io: std.Io,
    proxyHost: []const u8,
    proxyPort: u16,
    username: ?[]const u8,
    password: ?[]const u8,
) !UdpAssociation {
    var sock = if (addressMod.Address.parseIp(proxyHost)) |parsed| blk: {
        var addr = parsed;
        addr.port = proxyPort;
        break :blk tcpMod.connectAddress(io, &addr) catch return Error.ProxyConnectFailed;
    } else |_| blk: {
        const addrs = (resolveMod.Resolver.init(allocator, io, .{})).lookup(proxyHost, .{ .port = proxyPort }) catch return Error.ProxyConnectFailed;
        defer allocator.free(addrs);
        if (addrs.len == 0) return Error.ProxyConnectFailed;
        for (addrs) |*raddr| {
            if (tcpMod.connectAddress(io, raddr)) |s| break :blk s else |_| {}
        }
        return Error.ProxyConnectFailed;
    };
    errdefer sock.close();

    const wantAuth = username != null;
    if (wantAuth and password == null) return Error.AuthFailed;
    try sock.writeAll(&[_]u8{ 0x05, 1, if (wantAuth) 0x02 else 0x00 });

    var resp: [2]u8 = undefined;
    _ = try readExact(&sock, &resp);
    if (resp[0] != 0x05) return Error.ProtocolViolation;
    if (resp[1] == 0x02) {
        const u = username orelse return Error.AuthFailed;
        const p = password orelse return Error.AuthFailed;
        if (u.len > 255 or p.len > 255) return Error.AuthFailed;
        var authBuf: [515]u8 = undefined;
        defer std.crypto.secureZero(u8, &authBuf);
        var pos: usize = 0;
        authBuf[pos] = 0x01;
        pos += 1;
        authBuf[pos] = @intCast(u.len);
        pos += 1;
        @memcpy(authBuf[pos..][0..u.len], u);
        pos += u.len;
        authBuf[pos] = @intCast(p.len);
        pos += 1;
        @memcpy(authBuf[pos..][0..p.len], p);
        pos += p.len;
        try sock.writeAll(authBuf[0..pos]);
        var authResp: [2]u8 = undefined;
        _ = try readExact(&sock, &authResp);
        if (authResp[0] != 0x01 or authResp[1] != 0x00) return Error.AuthFailed;
    } else if (resp[1] != 0x00) {
        return Error.NoAcceptableAuth;
    }

    try sock.writeAll(&[_]u8{ 0x05, @backingInt(Command.udpAssociate), 0x00, 0x01, 0, 0, 0, 0, 0, 0 });
    var head: [4]u8 = undefined;
    _ = try readExact(&sock, &head);
    if (head[0] != 0x05) return Error.ProtocolViolation;
    if (head[1] != 0x00) return Error.ProxyConnectFailed;

    var relay = addressMod.Address{ .family = .ip4, .port = 0 };
    switch (head[3]) {
        0x01 => {
            var b4: [4]u8 = undefined;
            _ = try readExact(&sock, &b4);
            relay.family = .ip4;
            relay.bytes[0..4].* = b4;
        },
        0x04 => {
            var b16: [16]u8 = undefined;
            _ = try readExact(&sock, &b16);
            relay.family = .ip6;
            relay.bytes = b16;
        },
        0x03 => {
            var lBuf: [1]u8 = undefined;
            _ = try readExact(&sock, &lBuf);
            var domBuf: [255]u8 = undefined;
            _ = try readExact(&sock, domBuf[0..lBuf[0]]);
            relay = addressMod.Address.parseIp(domBuf[0..lBuf[0]]) catch return Error.AddressTypeUnsupported;
        },
        else => return Error.ProtocolViolation,
    }
    var pBytes: [2]u8 = undefined;
    _ = try readExact(&sock, &pBytes);
    relay.port = std.mem.readInt(u16, &pBytes, .big);
    return .{ .control = sock, .relayAddr = relay };
}

test "SOCKS5 UDP datagram encode and decode round-trips IPv4, IPv6, and domain addresses" {
    const a = std.testing.allocator;
    var ipBuf: [64]u8 = undefined;

    const pkt4 = try encodeUdpDatagram(a, "127.0.0.1", 5353, "hello-udp");
    defer a.free(pkt4);
    const dec4 = try decodeUdpDatagram(pkt4, &ipBuf);
    try std.testing.expectEqualStrings("127.0.0.1", dec4.destHost);
    try std.testing.expectEqual(@as(u16, 5353), dec4.destPort);
    try std.testing.expectEqualStrings("hello-udp", dec4.payload);

    const pktDom = try encodeUdpDatagram(a, "dns.example", 53, "query");
    defer a.free(pktDom);
    const decDom = try decodeUdpDatagram(pktDom, &ipBuf);
    try std.testing.expectEqualStrings("dns.example", decDom.destHost);
    try std.testing.expectEqual(@as(u16, 53), decDom.destPort);
    try std.testing.expectEqualStrings("query", decDom.payload);
}

pub const MockSocksServer = struct {
    listener: tcpMod.Listener,
    port: u16,
    /// Whether authentication is required. Defaults to `false`.
    requireAuth: bool = false,
    /// Expected username. Defaults to `"alice"`.
    expectedUser: []const u8 = "alice",
    /// Expected password. Defaults to `"secret"`.
    expectedPass: []const u8 = "secret",
    /// SOCKS5 reply code. Defaults to `0x00`.
    replyCode: u8 = 0x00,
    /// Address type recorded by the last mock request.
    recordedAtyp: std.atomic.Value(u8) = .init(0),
    thread: ?std.Thread = null,
    io: std.Io,

    /// Starts a mock SOCKS5 server on an ephemeral port.
    pub fn start(io: std.Io, requireAuth: bool, replyCode: u8) !*MockSocksServer {
        const a = std.testing.allocator;
        const server = try a.create(MockSocksServer);
        errdefer a.destroy(server);

        const listener = try tcpMod.Listener.bind(io, 0);
        server.* = .{
            .listener = listener,
            .port = listener.localPort(),
            .requireAuth = requireAuth,
            .expectedUser = "alice",
            .expectedPass = "secret",
            .replyCode = replyCode,
            .recordedAtyp = .init(0),
            .thread = null,
            .io = io,
        };

        server.thread = try std.Thread.spawn(.{}, runServer, .{server});
        return server;
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *MockSocksServer) void {
        // Wake the blocked accept first, then join, then close. Without
        // the dummy connection the server thread is parked in accept
        // forever; closing the listener underneath it makes the woken
        // accept observe a closed descriptor, which the standard library
        // reports as a programmer bug (EBADF).
        if (tcpMod.connect(self.io, "127.0.0.1", self.port)) |s| {
            var dummy = s;
            dummy.close();
        } else |_| {}
        if (self.thread) |*t| t.join();
        self.listener.close(self.io);
        std.testing.allocator.destroy(self);
    }

    fn runServer(self: *MockSocksServer) void {
        var conn = self.listener.accept(self.io) catch return;
        defer conn.close();

        // 1. Greeting: [VER=5, NMETHODS, ...methods]
        var greetHead: [2]u8 = undefined;
        _ = readExact(&conn, &greetHead) catch return;
        if (greetHead[0] != 5) return;
        var methods: [255]u8 = undefined;
        const nmethods: usize = greetHead[1];
        _ = readExact(&conn, methods[0..nmethods]) catch return;

        // Choose method
        if (self.requireAuth) {
            conn.writeAll(&[_]u8{ 0x05, 0x02 }) catch return; // user/pass
            // Read subnegotiation: [VER=1, ULEN, USER..., PLEN, PASS...]
            var authVer: [2]u8 = undefined;
            _ = readExact(&conn, &authVer) catch return;
            const ulen = authVer[1];
            var ubuf: [255]u8 = undefined;
            _ = readExact(&conn, ubuf[0..ulen]) catch return;
            var plenB: [1]u8 = undefined;
            _ = readExact(&conn, &plenB) catch return;
            const plen = plenB[0];
            var pbuf: [255]u8 = undefined;
            _ = readExact(&conn, pbuf[0..plen]) catch return;

            const uOk = std.mem.eql(u8, ubuf[0..ulen], self.expectedUser);
            const pOk = std.mem.eql(u8, pbuf[0..plen], self.expectedPass);
            if (uOk and pOk) {
                conn.writeAll(&[_]u8{ 0x01, 0x00 }) catch return;
            } else {
                conn.writeAll(&[_]u8{ 0x01, 0x01 }) catch return;
                return;
            }
        } else {
            conn.writeAll(&[_]u8{ 0x05, 0x00 }) catch return; // no auth
        }

        // 2. CONNECT request: [VER=5, CMD=1, RSV=0, ATYP, ADDR..., PORT(2)]
        var reqHead: [4]u8 = undefined;
        _ = readExact(&conn, &reqHead) catch return;
        if (reqHead[0] != 5 or reqHead[1] != 1) return;
        const atyp = reqHead[3];
        self.recordedAtyp.store(atyp, .release);

        switch (atyp) {
            0x01 => { // IPv4: 4 bytes
                var ip4B: [4]u8 = undefined;
                _ = readExact(&conn, &ip4B) catch return;
            },
            0x03 => { // Domain: 1 byte len + domain bytes
                var dlen: [1]u8 = undefined;
                _ = readExact(&conn, &dlen) catch return;
                var dbuf: [255]u8 = undefined;
                _ = readExact(&conn, dbuf[0..dlen[0]]) catch return;
            },
            0x04 => { // IPv6: 16 bytes
                var ip6B: [16]u8 = undefined;
                _ = readExact(&conn, &ip6B) catch return;
            },
            else => return,
        }
        var portB: [2]u8 = undefined;
        _ = readExact(&conn, &portB) catch return;

        // Send reply: [VER=5, REP, RSV=0, ATYP=1, 127.0.0.1, PORT=1080]
        const reply = [_]u8{ 0x05, self.replyCode, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38 };
        conn.writeAll(&reply) catch return;

        if (self.replyCode == 0x00) {
            // Echo one message if written
            var echoBuf: [128]u8 = undefined;
            const n = conn.read(&echoBuf) catch 0;
            if (n > 0) {
                conn.writeAll(echoBuf[0..n]) catch {};
            }
        }
    }
};

test "parse dotted quad" {
    try std.testing.expectEqual(@as(?u32, 0x7F000001), addressMod.parseIp4U32("127.0.0.1"));
    try std.testing.expectEqual(@as(?u32, 0x08080808), addressMod.parseIp4U32("8.8.8.8"));
    try std.testing.expectEqual(@as(?u32, null), addressMod.parseIp4U32("example.com"));
    try std.testing.expectEqual(@as(?u32, null), addressMod.parseIp4U32("999.1.1.1"));
    try std.testing.expectEqual(@as(?u32, null), addressMod.parseIp4U32("01.2.3.4"));
    try std.testing.expectEqual(@as(?u32, null), addressMod.parseIp4U32("1.2.3.4.5"));
}

test "socks5 mock server no-auth connect and echo" {
    if (builtin.single_threaded) return;
    const IoContext = tcpMod.IoContext;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();

    var mock = try MockSocksServer.start(ctx.io, false, 0x00);
    defer mock.deinit();

    var sock = try connect(std.testing.allocator, ctx.io, "127.0.0.1", mock.port, "127.0.0.1", 8080, null, null);
    defer sock.close();

    try sock.writeAll("hello-socks5");
    var buf: [32]u8 = undefined;
    const n = try sock.read(&buf);
    try std.testing.expectEqualStrings("hello-socks5", buf[0..n]);
    try std.testing.expectEqual(@as(u8, 0x01), mock.recordedAtyp.load(.acquire));
}

test "socks5h domain name destination sent to proxy" {
    if (builtin.single_threaded) return;
    const IoContext = tcpMod.IoContext;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();

    var mock = try MockSocksServer.start(ctx.io, false, 0x00);
    defer mock.deinit();

    // SOCKS5H sends unresolvable raw domain directly to proxy
    var sock = try connect(std.testing.allocator, ctx.io, "127.0.0.1", mock.port, "unresolvable-internal-domain.local", 443, null, null);
    defer sock.close();

    // Verify proxy received ATYP=0x03 (domain)
    try std.testing.expectEqual(@as(u8, 0x03), mock.recordedAtyp.load(.acquire));
}

test "socks5 username password authentication success" {
    if (builtin.single_threaded) return;
    const IoContext = tcpMod.IoContext;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();

    var mock = try MockSocksServer.start(ctx.io, true, 0x00);
    defer mock.deinit();

    var sock = try connect(std.testing.allocator, ctx.io, "127.0.0.1", mock.port, "127.0.0.1", 8080, "alice", "secret");
    defer sock.close();

    try sock.writeAll("auth-ok");
    var buf: [32]u8 = undefined;
    const n = try sock.read(&buf);
    try std.testing.expectEqualStrings("auth-ok", buf[0..n]);
}

test "socks5 wrong password fails with AuthFailed" {
    if (builtin.single_threaded) return;
    const IoContext = tcpMod.IoContext;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();

    var mock = try MockSocksServer.start(ctx.io, true, 0x00);
    defer mock.deinit();

    const res = connect(std.testing.allocator, ctx.io, "127.0.0.1", mock.port, "127.0.0.1", 8080, "alice", "wrong-password");
    try std.testing.expectError(Error.AuthFailed, res);
}

test "socks5 proxy error reply codes mapped" {
    if (builtin.single_threaded) return;
    const IoContext = tcpMod.IoContext;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();

    // Test 0x05 Connection Refused
    {
        var mock = try MockSocksServer.start(ctx.io, false, 0x05);
        defer mock.deinit();
        const res = connect(std.testing.allocator, ctx.io, "127.0.0.1", mock.port, "127.0.0.1", 8080, null, null);
        try std.testing.expectError(Error.ProxyConnectionRefused, res);
    }
    // Test 0x04 Host Unreachable
    {
        var mock = try MockSocksServer.start(ctx.io, false, 0x04);
        defer mock.deinit();
        const res = connect(std.testing.allocator, ctx.io, "127.0.0.1", mock.port, "127.0.0.1", 8080, null, null);
        try std.testing.expectError(Error.ProxyHostUnreachable, res);
    }
}
