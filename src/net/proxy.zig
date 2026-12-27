//! Proxy abstraction shared by every protocol layer.
//!
//! One place maps a URL scheme to a dial strategy so HTTP, WebSocket,
//! FTP, and QUIC callers never re-implement proxy selection:
//!
//!   (none)        -> .direct            resolve locally, connect directly
//!   http://proxy  -> .httpConnect       CONNECT tunnel via HTTP proxy
//!   socks5://...  -> .socks5 { remoteDns = false }  local DNS, then proxy
//!   socks5h://... -> .socks5 { remoteDns = true }   proxy resolves DNS
//!
//! SOCKS5H contract: `DialStrategy` carries the hostname UNRESOLVED and
//! `remoteDns` tells socks5.connect to send ATYP=domain. Callers must
//! not consult the local resolver when `needsLocalDns()` is false.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const parseMod = @import("../common/root.zig").parse;
const tcpMod = @import("../sockets/root.zig").tcp;
const addressMod = @import("address.zig");
const resolveMod = @import("resolve.zig");
const tlsClientMod = @import("../protocols/tls/client.zig");
const tlsTransport = @import("../protocols/tls/common/transport.zig");
const z = @import("zigantic");

/// Dial strategy for a proxy connection.
pub const ProxyKind = enum {
    /// Connects directly without a proxy.
    direct,
    /// Uses an HTTP CONNECT proxy.
    httpConnect,
    /// Uses an HTTPS (TLS-wrapped) CONNECT proxy.
    httpsConnect,
    /// Uses a SOCKS5 proxy.
    socks5,
    /// Uses a SOCKS4 proxy.
    socks4,
};

const DialStrategySchema = z.objectOf(.{
    .kind = z.enumType(ProxyKind, .{}),
    .proxyHost = z.withDefault(z.string(.{}), ""),
    .proxyPort = z.withDefault(z.integer(u16, .{}), 0),
    .username = z.optional(z.string(.{})),
    .password = z.optional(z.string(.{})),
    .remoteDns = z.withDefault(z.boolean(.{}), false),
}, .{});
/// Dial strategy, re-exported from the DialStrategySchema value type.
///
/// kind == .direct means no proxy: proxyHost is empty and proxyPort is 0.
pub const DialStrategy = DialStrategySchema.Value;

/// Parsed proxy URL.
const ProxyUrlSchema = z.objectOf(.{
    .kind = z.enumType(ProxyKind, .{}),
    .host = z.string(.{ .min = 1 }),
    .port = z.integer(u16, .{}),
    .username = z.optional(z.string(.{})),
    .password = z.optional(z.string(.{})),
    .remoteDns = z.withDefault(z.boolean(.{}), false),
}, .{});
/// Parsed proxy URL, re-exported from the ProxyUrlSchema value type.
pub const ProxyUrl = ProxyUrlSchema.Value;

/// True when the CALLER must not resolve destHost locally
/// (SOCKS5H / SOCKS4a semantics).
pub fn needsLocalDns(strategy: DialStrategy) bool {
    return switch (strategy.kind) {
        .direct => true,
        .httpConnect, .httpsConnect => true, // CONNECT target may be host:port; proxy resolves
        .socks5, .socks4 => !strategy.remoteDns,
    };
}

/// True when the destination host string is forwarded to a proxy that
/// performs name resolution.
pub fn proxiesDns(strategy: DialStrategy) bool {
    return (strategy.kind == .socks5 or strategy.kind == .socks4) and strategy.remoteDns;
}

/// Parses a proxy URL of the forms:
///   socks5h://[user:pass@]host:port
///   socks5://[user:pass@]host:port
///   socks4a://[user@]host:port (remote DNS via hostname extension)
///   socks4://[user@]host:port (IPv4 literals only)
///   http://[user:pass@]host:port (userinfo becomes Proxy-Authorization on CONNECT)
/// Returns null when the text is not a recognized proxy URL.
pub fn parseProxyUrl(url: []const u8) ?ProxyUrl {
    if (url.len == 0) return null;
    for (url) |c| {
        if (c <= 0x20 or c == 0x7F) return null;
    }

    var kind: ProxyKind = undefined;
    var remote: bool = false;
    var rest: []const u8 = url;

    if (std.mem.startsWith(u8, url, "socks5h://")) {
        kind = .socks5;
        remote = true;
        rest = url["socks5h://".len..];
    } else if (std.mem.startsWith(u8, url, "socks5://")) {
        kind = .socks5;
        rest = url["socks5://".len..];
    } else if (std.mem.startsWith(u8, url, "socks4a://")) {
        kind = .socks4;
        remote = true;
        rest = url["socks4a://".len..];
    } else if (std.mem.startsWith(u8, url, "socks4://")) {
        kind = .socks4;
        rest = url["socks4://".len..];
    } else if (std.mem.startsWith(u8, url, "https://")) {
        kind = .httpsConnect;
        rest = url["https://".len..];
    } else if (std.mem.startsWith(u8, url, "http://")) {
        kind = .httpConnect;
        rest = url["http://".len..];
    } else {
        return null;
    }

    // userinfo@host:port
    var username: ?[]const u8 = null;
    var password: ?[]const u8 = null;
    if (std.mem.lastIndexOfScalar(u8, rest, '@')) |at| {
        const creds = rest[0..at];
        rest = rest[at + 1 ..];
        if (std.mem.indexOfScalar(u8, creds, ':')) |c| {
            username = creds[0..c];
            password = creds[c + 1 ..];
        } else {
            username = creds;
        }
    }

    const defaultPort: u16 = switch (kind) {
        .httpConnect => 80,
        .httpsConnect => 443,
        else => 1080,
    };
    const auth = parseMod.parseAuthority(rest) orelse return null;
    if (auth.host.len == 0) return null;

    return .{
        .kind = kind,
        .host = auth.host,
        .port = auth.port orelse defaultPort,
        .username = username,
        .password = password,
        .remoteDns = remote,
    };
}

/// Chooses the dial strategy for an optional proxy URL.
pub fn selectStrategy(proxyUrl: ?[]const u8) DialStrategy {
    if (proxyUrl) |u| {
        if (parseProxyUrl(u)) |p| {
            return .{
                .kind = p.kind,
                .proxyHost = p.host,
                .proxyPort = p.port,
                .username = p.username,
                .password = p.password,
                .remoteDns = p.remoteDns,
            };
        }
    }
    return .{ .kind = .direct };
}

/// Checks whether `host` matches a comma-separated `NO_PROXY` list.
/// Supports `*`, exact hostnames (case-insensitive), suffix matches
/// (`.example.com` or `example.com`), and optional `:port` qualifiers.
pub fn shouldBypassProxy(host: []const u8, port: u16, noProxy: ?[]const u8) bool {
    const list = noProxy orelse return false;
    var it = std.mem.tokenizeScalar(u8, list, ',');
    while (it.next()) |raw| {
        var pat = std.mem.trim(u8, raw, " \t");
        if (pat.len == 0) continue;
        if (std.mem.eql(u8, pat, "*")) return true;

        if (std.mem.lastIndexOfScalar(u8, pat, ':')) |colon| {
            // Avoid splitting bare IPv6 literals without brackets.
            if (std.mem.indexOfScalar(u8, pat, ':') == colon) {
                const patPort = std.fmt.parseInt(u16, pat[colon + 1 ..], 10) catch 0;
                if (patPort == 0 or patPort != port) continue;
                pat = pat[0..colon];
            }
        }
        if (pat.len == 0) continue;
        if (std.ascii.eqlIgnoreCase(host, pat)) return true;

        const suffix = if (pat[0] == '.') pat else pat;
        if (pat[0] == '.') {
            if (host.len > suffix.len and std.ascii.endsWithIgnoreCase(host, suffix)) return true;
        } else if (host.len > suffix.len + 1 and
            host[host.len - suffix.len - 1] == '.' and
            std.ascii.endsWithIgnoreCase(host, suffix))
        {
            return true;
        }
    }
    return false;
}

/// Schema for environment variables supplying proxy settings (RFC / curl conventions).
pub const EnvConfigSchema = z.objectOf(.{
    .httpProxy = z.optional(z.string(.{})),
    .httpsProxy = z.optional(z.string(.{})),
    .allProxy = z.optional(z.string(.{})),
    .noProxy = z.optional(z.string(.{})),
}, .{});
/// Environment variables supplying proxy settings (RFC / curl conventions).
pub const EnvConfig = EnvConfigSchema.Value;

/// Selects a proxy `DialStrategy` from `EnvConfig` for `scheme://host:port`,
/// honoring `NO_PROXY` bypass rules before selecting `HTTPS_PROXY`,
/// `HTTP_PROXY`, or `ALL_PROXY`.
pub fn selectStrategyFromEnv(env: EnvConfig, scheme: []const u8, host: []const u8, port: u16) DialStrategy {
    if (shouldBypassProxy(host, port, env.noProxy)) return .{ .kind = .direct };
    const isHttps = std.ascii.eqlIgnoreCase(scheme, "https") or std.ascii.eqlIgnoreCase(scheme, "wss");
    const chosen: ?[]const u8 = if (isHttps)
        env.httpsProxy orelse env.allProxy
    else
        env.httpProxy orelse env.allProxy;
    return selectStrategy(chosen);
}

/// Ordered multi-hop proxy chain (`hop[0] -> hop[1] -> ... -> destination`).
pub const ProxyChain = struct {
    allocator: std.mem.Allocator,
    hops: []ProxyUrl,

    /// Parses a slice of proxy URLs into an owned `ProxyChain`.
    /// Returns `error.InvalidProxyUrl` if any entry is malformed or the list is empty.
    pub fn parse(allocator: std.mem.Allocator, urls: []const []const u8) (std.mem.Allocator.Error || error{InvalidProxyUrl})!ProxyChain {
        if (urls.len == 0) return error.InvalidProxyUrl;
        const hops = try allocator.alloc(ProxyUrl, urls.len);
        errdefer allocator.free(hops);
        for (urls, 0..) |u, i| {
            hops[i] = parseProxyUrl(u) orelse return error.InvalidProxyUrl;
        }
        return .{ .allocator = allocator, .hops = hops };
    }

    /// Releases the hop slice.
    pub fn deinit(self: *ProxyChain) void {
        self.allocator.free(self.hops);
    }
};

/// Errors reported while dialing single-hop HTTPS proxies or multi-hop proxy chains.
pub const TunnelError = error{
    ConnectFailed,
    WriteFailed,
    ReadFailed,
    ProxyAuthRequired,
    ProtocolViolation,
    TlsHandshakeFailed,
    OutOfMemory,
};

/// Active local-loopback bridge pumping decrypted bytes to/from a TLS-wrapped `https://` proxy.
/// Joined deterministically via `deinit` so no threads or allocations outlive the request.
pub const TlsTunnel = struct {
    allocator: Allocator,
    outerSock: tcpMod.Socket,
    relaySock: tcpMod.Socket,
    tlsConn: tlsClientMod.Client.Connection,
    upThread: ?std.Thread = null,
    downThread: ?std.Thread = null,
    stopping: std.atomic.Value(bool) = .init(false),

    fn pumpClientToProxy(self: *TlsTunnel) void {
        var buf: [8192]u8 = undefined;
        while (!self.stopping.load(.acquire)) {
            const n = self.relaySock.read(&buf) catch break;
            if (n == 0) break;
            self.tlsConn.writeAll(buf[0..n]) catch break;
        }
        self.stopping.store(true, .release);
        self.outerSock.shutdownRead();
    }

    fn pumpProxyToClient(self: *TlsTunnel) void {
        var buf: [8192]u8 = undefined;
        while (!self.stopping.load(.acquire)) {
            const n = self.tlsConn.read(&buf) catch break;
            if (n == 0) break;
            self.relaySock.writeAll(buf[0..n]) catch break;
        }
        self.stopping.store(true, .release);
        self.relaySock.shutdownWriteOnly();
    }

    /// Stops and joins both pump threads, tears down the TLS proxy connection, and frees `self`.
    pub fn deinit(self: *TlsTunnel) void {
        self.stopping.store(true, .release);
        self.relaySock.close();
        self.outerSock.close();
        if (self.upThread) |t| t.join();
        if (self.downThread) |t| t.join();
        self.tlsConn.deinit();
        self.allocator.destroy(self);
    }
};

fn readExactSock(sock: *const tcpMod.Socket, out: []u8) TunnelError!void {
    var have: usize = 0;
    while (have < out.len) {
        const n = sock.read(out[have..]) catch return TunnelError.ReadFailed;
        if (n == 0) return TunnelError.ConnectFailed;
        have += n;
    }
}

fn formatConnectRequest(
    allocator: Allocator,
    targetHost: []const u8,
    targetPort: u16,
    username: ?[]const u8,
    password: ?[]const u8,
) TunnelError![]u8 {
    if (targetHost.len == 0) return TunnelError.ConnectFailed;
    for (targetHost) |c| {
        if (c <= 0x20 or c >= 0x7F) return TunnelError.ConnectFailed;
    }
    var authHeader: ?[]u8 = null;
    defer if (authHeader) |h| {
        std.crypto.secureZero(u8, h);
        allocator.free(h);
    };
    if (username) |user| {
        if (std.mem.indexOfScalar(u8, user, ':') != null) return TunnelError.ProtocolViolation;
        const pass = password orelse "";
        const creds = std.fmt.allocPrint(allocator, "{s}:{s}", .{ user, pass }) catch return TunnelError.OutOfMemory;
        defer {
            std.crypto.secureZero(u8, creds);
            allocator.free(creds);
        }
        const encLen = std.base64.standard.Encoder.calcSize(creds.len);
        const enc = allocator.alloc(u8, encLen) catch return TunnelError.OutOfMemory;
        defer {
            std.crypto.secureZero(u8, enc);
            allocator.free(enc);
        }
        _ = std.base64.standard.Encoder.encode(enc, creds);
        authHeader = std.fmt.allocPrint(allocator, "Proxy-Authorization: Basic {s}\r\n", .{enc}) catch return TunnelError.OutOfMemory;
    }
    const needBrackets = std.mem.indexOfScalar(u8, targetHost, ':') != null and targetHost[0] != '[';
    if (authHeader) |ah| {
        return (if (needBrackets)
            std.fmt.allocPrint(allocator, "CONNECT [{s}]:{d} HTTP/1.1\r\nHost: [{s}]:{d}\r\n{s}\r\n", .{ targetHost, targetPort, targetHost, targetPort, ah })
        else
            std.fmt.allocPrint(allocator, "CONNECT {s}:{d} HTTP/1.1\r\nHost: {s}:{d}\r\n{s}\r\n", .{ targetHost, targetPort, targetHost, targetPort, ah })) catch return TunnelError.OutOfMemory;
    }
    return (if (needBrackets)
        std.fmt.allocPrint(allocator, "CONNECT [{s}]:{d} HTTP/1.1\r\nHost: [{s}]:{d}\r\n\r\n", .{ targetHost, targetPort, targetHost, targetPort })
    else
        std.fmt.allocPrint(allocator, "CONNECT {s}:{d} HTTP/1.1\r\nHost: {s}:{d}\r\n\r\n", .{ targetHost, targetPort, targetHost, targetPort })) catch return TunnelError.OutOfMemory;
}

/// Runs an HTTP `CONNECT` handshake over an already-open socket `sock`.
pub fn tunnelHttpConnectOnSocket(
    allocator: Allocator,
    sock: *const tcpMod.Socket,
    targetHost: []const u8,
    targetPort: u16,
    username: ?[]const u8,
    password: ?[]const u8,
) TunnelError!void {
    const reqBytes = try formatConnectRequest(allocator, targetHost, targetPort, username, password);
    defer allocator.free(reqBytes);
    sock.writeAll(reqBytes) catch return TunnelError.WriteFailed;

    var resp: [4096]u8 = undefined;
    var readLen: usize = 0;
    var headEnd: usize = 0;
    while (readLen < resp.len) {
        const n = sock.read(resp[readLen..]) catch return TunnelError.ReadFailed;
        if (n == 0) return TunnelError.ConnectFailed;
        readLen += n;
        if (std.mem.indexOf(u8, resp[0..readLen], "\r\n\r\n")) |idx| {
            headEnd = idx + 4;
            break;
        }
    }
    if (headEnd < 16 or !std.mem.startsWith(u8, resp[0..headEnd], "HTTP/1.")) return TunnelError.ConnectFailed;
    const afterStatus = resp[12];
    if (afterStatus != ' ' and afterStatus != '\r') return TunnelError.ConnectFailed;
    if (std.mem.eql(u8, resp[9..12], "407")) return TunnelError.ProxyAuthRequired;
    if (!std.mem.eql(u8, resp[9..12], "200")) return TunnelError.ConnectFailed;
}

/// Runs a SOCKS5 `CONNECT` handshake over an already-open socket `sock`.
pub fn tunnelSocks5OnSocket(
    allocator: Allocator,
    io: std.Io,
    sock: *const tcpMod.Socket,
    targetHost: []const u8,
    targetPort: u16,
    username: ?[]const u8,
    password: ?[]const u8,
    remoteDns: bool,
) TunnelError!void {
    const wantAuth = username != null;
    if (wantAuth and password == null) return TunnelError.ProxyAuthRequired;
    sock.writeAll(&[_]u8{ 0x05, 1, if (wantAuth) 0x02 else 0x00 }) catch return TunnelError.WriteFailed;

    var greetResp: [2]u8 = undefined;
    try readExactSock(sock, &greetResp);
    if (greetResp[0] != 0x05 or greetResp[1] == 0xFF) return TunnelError.ProxyAuthRequired;
    if (greetResp[1] == 0x02) {
        const u = username orelse return TunnelError.ProxyAuthRequired;
        const p = password orelse return TunnelError.ProxyAuthRequired;
        if (u.len > 255 or p.len > 255) return TunnelError.ProtocolViolation;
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
        sock.writeAll(authBuf[0..pos]) catch return TunnelError.WriteFailed;
        var authResp: [2]u8 = undefined;
        try readExactSock(sock, &authResp);
        if (authResp[0] != 0x01 or authResp[1] != 0x00) return TunnelError.ProxyAuthRequired;
    }

    var hostStr = targetHost;
    var ipStrBuf: [64]u8 = undefined;
    if (!remoteDns) {
        if (addressMod.Address.parseIp(targetHost)) |_| {} else |_| {
            const addrs = (resolveMod.Resolver.init(allocator, io, .{})).lookup(targetHost, .{ .port = targetPort }) catch return TunnelError.ConnectFailed;
            defer allocator.free(addrs);
            if (addrs.len == 0) return TunnelError.ConnectFailed;
            hostStr = addrs[0].formatBuf(&ipStrBuf);
        }
    }

    var req: [264]u8 = undefined;
    var pos: usize = 0;
    req[0] = 0x05;
    req[1] = 0x01;
    req[2] = 0x00;
    pos = 3;
    if (addressMod.Address.parseIp(hostStr)) |addr| {
        if (addr.family == .ip4) {
            req[pos] = 0x01;
            pos += 1;
            @memcpy(req[pos..][0..4], addr.bytes[0..4]);
            pos += 4;
        } else {
            req[pos] = 0x04;
            pos += 1;
            @memcpy(req[pos..][0..16], &addr.bytes);
            pos += 16;
        }
    } else |_| {
        if (hostStr.len == 0 or hostStr.len > 255) return TunnelError.ProtocolViolation;
        req[pos] = 0x03;
        pos += 1;
        req[pos] = @intCast(hostStr.len);
        pos += 1;
        @memcpy(req[pos..][0..hostStr.len], hostStr);
        pos += hostStr.len;
    }
    std.mem.writeInt(u16, req[pos..][0..2], targetPort, .big);
    pos += 2;
    sock.writeAll(req[0..pos]) catch return TunnelError.WriteFailed;

    var repHead: [4]u8 = undefined;
    try readExactSock(sock, &repHead);
    if (repHead[0] != 0x05 or repHead[1] != 0x00) return TunnelError.ConnectFailed;
    switch (repHead[3]) {
        0x01 => {
            var skip: [6]u8 = undefined;
            try readExactSock(sock, &skip);
        },
        0x04 => {
            var skip: [18]u8 = undefined;
            try readExactSock(sock, &skip);
        },
        0x03 => {
            var lb: [1]u8 = undefined;
            try readExactSock(sock, &lb);
            var skip: [257]u8 = undefined;
            try readExactSock(sock, skip[0 .. @as(usize, lb[0]) + 2]);
        },
        else => return TunnelError.ProtocolViolation,
    }
}

/// Runs a SOCKS4 / SOCKS4a `CONNECT` handshake over an already-open socket `sock`.
pub fn tunnelSocks4OnSocket(
    allocator: Allocator,
    io: std.Io,
    sock: *const tcpMod.Socket,
    targetHost: []const u8,
    targetPort: u16,
    username: ?[]const u8,
    remoteDns: bool,
) TunnelError!void {
    const user = username orelse "";
    if (std.mem.indexOfScalar(u8, user, 0) != null or std.mem.indexOfScalar(u8, targetHost, 0) != null) {
        return TunnelError.ProtocolViolation;
    }
    var out = std.ArrayList(u8).empty;
    defer out.deinit(allocator);
    out.appendSlice(allocator, &.{ 0x04, 0x01 }) catch return TunnelError.OutOfMemory;
    var pBuf: [2]u8 = undefined;
    std.mem.writeInt(u16, &pBuf, targetPort, .big);
    out.appendSlice(allocator, &pBuf) catch return TunnelError.OutOfMemory;

    if (addressMod.Address.parseIp(targetHost)) |addr| {
        if (addr.family != .ip4) return TunnelError.ConnectFailed;
        out.appendSlice(allocator, addr.bytes[0..4]) catch return TunnelError.OutOfMemory;
        out.appendSlice(allocator, user) catch return TunnelError.OutOfMemory;
        out.append(allocator, 0x00) catch return TunnelError.OutOfMemory;
    } else |_| {
        if (remoteDns) {
            out.appendSlice(allocator, &.{ 0, 0, 0, 1 }) catch return TunnelError.OutOfMemory;
            out.appendSlice(allocator, user) catch return TunnelError.OutOfMemory;
            out.append(allocator, 0x00) catch return TunnelError.OutOfMemory;
            out.appendSlice(allocator, targetHost) catch return TunnelError.OutOfMemory;
            out.append(allocator, 0x00) catch return TunnelError.OutOfMemory;
        } else {
            const addrs = (resolveMod.Resolver.init(allocator, io, .{ .family = .ipv4 })).lookup(targetHost, .{ .port = targetPort }) catch return TunnelError.ConnectFailed;
            defer allocator.free(addrs);
            if (addrs.len == 0) return TunnelError.ConnectFailed;
            out.appendSlice(allocator, addrs[0].bytes[0..4]) catch return TunnelError.OutOfMemory;
            out.appendSlice(allocator, user) catch return TunnelError.OutOfMemory;
            out.append(allocator, 0x00) catch return TunnelError.OutOfMemory;
        }
    }

    sock.writeAll(out.items) catch return TunnelError.WriteFailed;
    var reply: [8]u8 = undefined;
    try readExactSock(sock, &reply);
    if (reply[0] != 0x00 or reply[1] != 0x5A) return TunnelError.ConnectFailed;
}

/// Wraps `outerSock` in a native TLS handshake to `proxyHost`, performs an encrypted
/// HTTP `CONNECT targetHost:targetPort`, and returns a local loopback `tcp.Socket`
/// paired with the active `*TlsTunnel` pump.
pub fn openTlsProxyTunnel(
    allocator: Allocator,
    io: std.Io,
    outerSock: tcpMod.Socket,
    proxyHost: []const u8,
    proxyVerify: tlsTransport.VerifyMode,
    proxyCaPem: ?[]const u8,
    targetHost: []const u8,
    targetPort: u16,
    username: ?[]const u8,
    password: ?[]const u8,
    useStreamClientSocket: bool,
) TunnelError!struct { sock: tcpMod.Socket, tunnel: *TlsTunnel } {
    if (builtin.single_threaded) {
        var s = outerSock;
        s.close();
        return TunnelError.ConnectFailed;
    }

    var tlsOwner = tlsClientMod.Client.init(allocator, io, .{
        .verify = proxyVerify,
        .caPem = proxyCaPem,
        .alpn = &.{},
    }) catch {
        var s = outerSock;
        s.close();
        return TunnelError.TlsHandshakeFailed;
    };
    defer tlsOwner.deinit();

    const box = allocator.create(TlsTunnel) catch {
        var s = outerSock;
        s.close();
        return TunnelError.OutOfMemory;
    };
    box.* = .{
        .allocator = allocator,
        .outerSock = outerSock,
        .relaySock = undefined,
        .tlsConn = undefined,
    };

    box.tlsConn = tlsOwner.connect(&box.outerSock, proxyHost, .{}) catch {
        box.outerSock.close();
        allocator.destroy(box);
        return TunnelError.TlsHandshakeFailed;
    };

    const reqBytes = formatConnectRequest(allocator, targetHost, targetPort, username, password) catch |err| {
        box.tlsConn.deinit();
        box.outerSock.close();
        allocator.destroy(box);
        return err;
    };
    defer allocator.free(reqBytes);

    box.tlsConn.writeAll(reqBytes) catch {
        box.tlsConn.deinit();
        box.outerSock.close();
        allocator.destroy(box);
        return TunnelError.WriteFailed;
    };

    var resp: [4096]u8 = undefined;
    var readLen: usize = 0;
    var headEnd: usize = 0;
    while (readLen < resp.len) {
        const n = box.tlsConn.read(resp[readLen..]) catch {
            box.tlsConn.deinit();
            box.outerSock.close();
            allocator.destroy(box);
            return TunnelError.ReadFailed;
        };
        if (n == 0) {
            box.tlsConn.deinit();
            box.outerSock.close();
            allocator.destroy(box);
            return TunnelError.ConnectFailed;
        }
        readLen += n;
        if (std.mem.indexOf(u8, resp[0..readLen], "\r\n\r\n")) |idx| {
            headEnd = idx + 4;
            break;
        }
    }
    const statusOk = headEnd >= 16 and
        std.mem.startsWith(u8, resp[0..headEnd], "HTTP/1.") and
        (resp[12] == ' ' or resp[12] == '\r') and
        std.mem.eql(u8, resp[9..12], "200");
    if (!statusOk) {
        const is407 = headEnd >= 16 and
            std.mem.startsWith(u8, resp[0..headEnd], "HTTP/1.") and
            (resp[12] == ' ' or resp[12] == '\r') and
            std.mem.eql(u8, resp[9..12], "407");
        box.tlsConn.deinit();
        box.outerSock.close();
        allocator.destroy(box);
        return if (is407) TunnelError.ProxyAuthRequired else TunnelError.ConnectFailed;
    }

    var bridgeAddr = addressMod.Address.loopback4(0);
    var listener = tcpMod.Listener.bindAddress(io, &bridgeAddr) catch {
        box.tlsConn.deinit();
        box.outerSock.close();
        allocator.destroy(box);
        return TunnelError.ConnectFailed;
    };
    var connectAddr = addressMod.Address.loopback4(listener.localPort());
    var clientSock = (if (useStreamClientSocket)
        tcpMod.connectAddressStream(io, &connectAddr)
    else
        tcpMod.connectAddress(io, &connectAddr)) catch {
        listener.close(io);
        box.tlsConn.deinit();
        box.outerSock.close();
        allocator.destroy(box);
        return TunnelError.ConnectFailed;
    };
    box.relaySock = listener.accept(io) catch {
        clientSock.close();
        listener.close(io);
        box.tlsConn.deinit();
        box.outerSock.close();
        allocator.destroy(box);
        return TunnelError.ConnectFailed;
    };
    listener.close(io);

    box.upThread = std.Thread.spawn(.{}, TlsTunnel.pumpClientToProxy, .{box}) catch {
        clientSock.close();
        box.deinit();
        return TunnelError.ConnectFailed;
    };
    box.downThread = std.Thread.spawn(.{}, TlsTunnel.pumpProxyToClient, .{box}) catch {
        clientSock.close();
        box.deinit();
        return TunnelError.ConnectFailed;
    };

    return .{ .sock = clientSock, .tunnel = box };
}

fn dialTcpHost(allocator: Allocator, io: std.Io, host: []const u8, port: u16, useStream: bool) TunnelError!tcpMod.Socket {
    if (addressMod.Address.parseIp(host)) |parsed| {
        var addr = parsed;
        addr.port = port;
        return (if (useStream) tcpMod.connectAddressStream(io, &addr) else tcpMod.connectAddress(io, &addr)) catch TunnelError.ConnectFailed;
    } else |_| {}
    const addrs = (resolveMod.Resolver.init(allocator, io, .{})).lookup(host, .{ .port = port }) catch return TunnelError.ConnectFailed;
    defer allocator.free(addrs);
    if (addrs.len == 0) return TunnelError.ConnectFailed;
    for (addrs) |*a| {
        if (useStream) {
            if (tcpMod.connectAddressStream(io, a)) |s| return s else |_| {}
        } else {
            if (tcpMod.connectAddress(io, a)) |s| return s else |_| {}
        }
    }
    return TunnelError.ConnectFailed;
}

/// Dials an ordered multi-hop `ProxyChain` (`hop[0] -> hop[1] -> ... -> destHost:destPort`),
/// supporting `http://`, `https://`, `socks4/4a://`, and `socks5/5h://` hops in any order.
/// Any TLS-wrapped proxy bridges spawned along the chain are appended to `tunnels`.
pub fn dialChain(
    allocator: Allocator,
    io: std.Io,
    hops: []const ProxyUrl,
    destHost: []const u8,
    destPort: u16,
    finalNeedsStream: bool,
    proxyVerify: tlsTransport.VerifyMode,
    proxyCaPem: ?[]const u8,
    tunnels: *std.ArrayList(*TlsTunnel),
) TunnelError!tcpMod.Socket {
    if (hops.len == 0) return TunnelError.ProtocolViolation;
    const firstNeedsStream = hops[0].kind == .httpsConnect or (hops.len == 1 and finalNeedsStream);
    var sock = try dialTcpHost(allocator, io, hops[0].host, hops[0].port, firstNeedsStream);
    errdefer sock.close();

    for (hops, 0..) |hop, i| {
        const isLast = (i + 1 == hops.len);
        const nextHost = if (isLast) destHost else hops[i + 1].host;
        const nextPort = if (isLast) destPort else hops[i + 1].port;
        const nextNeedsStream = if (isLast) finalNeedsStream else (hops[i + 1].kind == .httpsConnect);

        switch (hop.kind) {
            .httpConnect => try tunnelHttpConnectOnSocket(allocator, &sock, nextHost, nextPort, hop.username, hop.password),
            .socks5 => try tunnelSocks5OnSocket(allocator, io, &sock, nextHost, nextPort, hop.username, hop.password, hop.remoteDns),
            .socks4 => try tunnelSocks4OnSocket(allocator, io, &sock, nextHost, nextPort, hop.username, hop.remoteDns),
            .httpsConnect => {
                // Ownership of `sock` transfers into `openTlsProxyTunnel`.
                const res = try openTlsProxyTunnel(
                    allocator,
                    io,
                    sock,
                    hop.host,
                    proxyVerify,
                    proxyCaPem,
                    nextHost,
                    nextPort,
                    hop.username,
                    hop.password,
                    nextNeedsStream,
                );
                tunnels.append(allocator, res.tunnel) catch {
                    var cs = res.sock;
                    cs.close();
                    res.tunnel.deinit();
                    return TunnelError.OutOfMemory;
                };
                sock = res.sock;
            },
            .direct => {},
        }
    }
    return sock;
}

// Tests

test "parseProxyUrl supports https:// proxies and ProxyChain parses multi-hop chains" {
    try std.testing.expect(parseProxyUrl("http://proxy.local\r\nX-Injected: 1:8080") == null);
    try std.testing.expect(parseProxyUrl("http://user\r\n:pass@proxy.local:8080") == null);
    const p = parseProxyUrl("https://alice:secret@proxy.example.com").?;
    try std.testing.expectEqual(ProxyKind.httpsConnect, p.kind);
    try std.testing.expectEqualStrings("proxy.example.com", p.host);
    try std.testing.expectEqual(@as(u16, 443), p.port);
    try std.testing.expectEqualStrings("alice", p.username.?);
    try std.testing.expectEqualStrings("secret", p.password.?);

    var chain = try ProxyChain.parse(std.testing.allocator, &.{
        "https://edge.example:8443",
        "socks5h://exit.example:1080",
    });
    defer chain.deinit();
    try std.testing.expectEqual(@as(usize, 2), chain.hops.len);
    try std.testing.expectEqual(ProxyKind.httpsConnect, chain.hops[0].kind);
    try std.testing.expectEqual(ProxyKind.socks5, chain.hops[1].kind);
    try std.testing.expect(chain.hops[1].remoteDns);
}

test "shouldBypassProxy and selectStrategyFromEnv honor NO_PROXY rules" {
    try std.testing.expect(shouldBypassProxy("localhost", 80, "localhost,127.0.0.1,.internal"));
    try std.testing.expect(shouldBypassProxy("api.internal", 443, "localhost,.internal"));
    try std.testing.expect(shouldBypassProxy("sub.example.com", 80, "example.com"));
    try std.testing.expect(!shouldBypassProxy("notexample.com", 80, "example.com"));
    try std.testing.expect(shouldBypassProxy("svc.local", 8080, "svc.local:8080"));
    try std.testing.expect(!shouldBypassProxy("svc.local", 9090, "svc.local:8080"));
    try std.testing.expect(shouldBypassProxy("anything.test", 443, "*"));

    const env: EnvConfig = .{
        .httpProxy = "http://proxy.corp:3128",
        .httpsProxy = "socks5h://sproxy.corp:1080",
        .noProxy = "localhost,.internal",
    };
    const bypass = selectStrategyFromEnv(env, "https", "db.internal", 443);
    try std.testing.expectEqual(ProxyKind.direct, bypass.kind);

    const httpsStrat = selectStrategyFromEnv(env, "https", "example.com", 443);
    try std.testing.expectEqual(ProxyKind.socks5, httpsStrat.kind);
    try std.testing.expect(httpsStrat.remoteDns);

    const httpStrat = selectStrategyFromEnv(env, "http", "example.com", 80);
    try std.testing.expectEqual(ProxyKind.httpConnect, httpStrat.kind);
}

test "parse socks5h url carries remote-dns flag" {
    const p = parseProxyUrl("socks5h://u:p@proxy.corp:1080").?;
    try std.testing.expectEqual(ProxyKind.socks5, p.kind);
    try std.testing.expect(p.remoteDns);
    try std.testing.expectEqualStrings("proxy.corp", p.host);
    try std.testing.expectEqual(@as(u16, 1080), p.port);
    try std.testing.expectEqualStrings("u", p.username.?);
    try std.testing.expectEqualStrings("p", p.password.?);
}

test "parse socks5 vs http defaults" {
    const s5 = parseProxyUrl("socks5://[::1]:9050").?;
    try std.testing.expect(!s5.remoteDns);
    try std.testing.expectEqualStrings("::1", s5.host); // brackets stripped

    const hp = parseProxyUrl("http://10.0.0.2:3128").?;
    try std.testing.expectEqual(ProxyKind.httpConnect, hp.kind);
    try std.testing.expectEqual(@as(u16, 3128), hp.port);

    try std.testing.expect(parseProxyUrl("ftp://x") == null);
    try std.testing.expect(parseProxyUrl("") == null);
    try std.testing.expect(parseProxyUrl("socks5://") == null); // no host
}

test "strategy dns delegation rules" {
    // Direct always resolves locally.
    var st = selectStrategy(null);
    try std.testing.expect(needsLocalDns(st));
    try std.testing.expect(!proxiesDns(st));

    // SOCKS5 (non-h): local DNS first, then proxy connects to the IP.
    st = selectStrategy("socks5://p:1080");
    try std.testing.expect(needsLocalDns(st));
    try std.testing.expect(!proxiesDns(st));

    // SOCKS5H: NO local DNS; hostname goes to the proxy verbatim.
    st = selectStrategy("socks5h://p:1080");
    try std.testing.expect(!needsLocalDns(st));
    try std.testing.expect(proxiesDns(st));

    // HTTP CONNECT: destination may be a name; proxy resolves it.
    st = selectStrategy("http://p:3128");
    try std.testing.expect(st.kind == .httpConnect);
}

test "parse socks4 and socks4a urls" {
    const s4 = parseProxyUrl("socks4://bob@10.0.0.2:1080").?;
    try std.testing.expectEqual(ProxyKind.socks4, s4.kind);
    try std.testing.expect(!s4.remoteDns);
    try std.testing.expectEqualStrings("10.0.0.2", s4.host);
    try std.testing.expectEqual(@as(u16, 1080), s4.port);
    try std.testing.expectEqualStrings("bob", s4.username.?);

    const s4a = parseProxyUrl("socks4a://10.0.0.2").?;
    try std.testing.expectEqual(ProxyKind.socks4, s4a.kind);
    try std.testing.expect(s4a.remoteDns);
    try std.testing.expectEqual(@as(u16, 1080), s4a.port);

    var st = selectStrategy("socks4://p:1080");
    try std.testing.expect(st.kind == .socks4);
    try std.testing.expect(needsLocalDns(st));
    try std.testing.expect(!proxiesDns(st));

    st = selectStrategy("socks4a://p:1080");
    try std.testing.expect(st.kind == .socks4);
    try std.testing.expect(!needsLocalDns(st));
    try std.testing.expect(proxiesDns(st));
}
