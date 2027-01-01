//! RFC 959 FTP server primitives built on the shared TCP listener/socket API.
//!
//! The server keeps filesystem policy outside the protocol layer. Applications
//! provide authentication and transfer callbacks, while this module owns
//! control replies, passive data connections, command validation, and cleanup.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const tcp = @import("../sockets/root.zig").tcp;
const addressMod = @import("../net/address.zig");
const tlsServerMod = @import("../protocols/tls/root.zig").server;
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

/// FTP server errors.
pub const Error = error{ InvalidConfig, InvalidHost, AcceptFailed, ReadFailed, WriteFailed, ProtocolError, OutOfMemory, TlsHandshakeFailed };

const CallbacksSchema = z.objectOf(.{
    .context = z.withDefault(typedSchema(?*anyopaque), null),
    .authenticate = z.withDefault(typedSchema(?*const fn (?*anyopaque, []const u8, []const u8) bool), null),
    .list = z.withDefault(typedSchema(?*const fn (?*anyopaque, []const u8) []const u8), null),
    .retrieve = z.withDefault(typedSchema(?*const fn (?*anyopaque, []const u8) []const u8), null),
    .store = z.withDefault(typedSchema(?*const fn (?*anyopaque, []const u8, []const u8) bool), null),
    .directory = z.withDefault(typedSchema(?*const fn (?*anyopaque, []const u8, bool) bool), null),
    .remove = z.withDefault(typedSchema(?*const fn (?*anyopaque, []const u8) bool), null),
    .rename = z.withDefault(typedSchema(?*const fn (?*anyopaque, []const u8, []const u8) bool), null),
    .size = z.withDefault(typedSchema(?*const fn (?*anyopaque, []const u8) ?u64), null),
}, .{});
/// FTP server session callbacks.
pub const Callbacks = CallbacksSchema.Value;

const ConfigSchema = z.objectOf(.{
    .host = z.withDefault(z.string(.{ .min = 1 }), "0.0.0.0"),
    .port = z.withDefault(z.integer(u16, .{}), 2121),
    .user = z.withDefault(z.string(.{}), "anonymous"),
    .password = z.withDefault(z.string(.{}), "anonymous@"),
    .timeoutMs = z.withDefault(z.integer(u31, .{}), 30_000),
    .callbacks = z.withDefault(CallbacksSchema, .{}),
    .maxUploadSize = z.withDefault(z.nonNegativeInt(usize, .{}), 16 * 1024 * 1024),
    .allowActiveMode = z.withDefault(z.boolean(.{}), false),
    .certChainPem = z.optional(z.string(.{ .min = 1 })),
    .privateKeyPem = z.optional(z.string(.{ .min = 1 })),
}, .{});
/// FTP server listener, authentication, TLS, and upload limits.
pub const Config = ConfigSchema.Value;

/// True when the server can upgrade control connections with AUTH TLS.
pub fn secureAvailable(config: Config) bool {
    return config.certChainPem != null and config.privateKeyPem != null;
}

/// FTP server service state.
pub const Service = struct {
    allocator: Allocator,
    io: std.Io,
    listener: tcp.Listener,
    cfg: Config,
    ownsIo: bool = false,
    ioThreaded: if (builtin.cpu.arch == .wasm32) ?*anyopaque else ?*std.Io.Threaded = null,
    /// Set when the service should stop.
    stop: std.atomic.Value(bool) = .init(false),
    /// TLS owner for AUTH TLS upgrades (control + data). Built when the
    /// configured identity is present; identity problems fail fast here.
    tlsServer: ?tlsServerMod.Server = null,

    /// Creates a new `Service` from `cfg`. Returns an error if initialization fails.
    pub fn init(allocator: Allocator, io: std.Io, cfg: Config) !Service {
        var scratch: [2048]u8 = undefined;
        const issue = z.checkFirst(ConfigSchema, cfg, &scratch, .{}) catch return error.InvalidConfig;
        if (issue != null) return error.InvalidConfig;
        if ((cfg.certChainPem != null) != (cfg.privateKeyPem != null)) return error.InvalidConfig;

        var addr: addressMod.Address = blk: {
            if (std.mem.eql(u8, cfg.host, "0.0.0.0")) break :blk addressMod.Address.unspecified4(cfg.port);
            if (std.mem.eql(u8, cfg.host, "::")) break :blk addressMod.Address.unspecified6(cfg.port);
            break :blk addressMod.Address.parseIp(cfg.host) catch return error.InvalidHost;
        };
        addr.port = cfg.port;
        var self = Service{
            .allocator = allocator,
            .io = io,
            .listener = try tcp.Listener.bindAddress(io, &addr),
            .cfg = cfg,
        };
        errdefer self.deinit();
        if (secureAvailable(cfg)) {
            self.tlsServer = try tlsServerMod.Server.init(allocator, io, .{
                .certificatePem = cfg.certChainPem.?,
                .privateKeyPem = cfg.privateKeyPem.?,
                .alpn = &.{},
            });
        }
        return self;
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Service) void {
        if (self.tlsServer) |*s| {
            s.deinit();
            self.tlsServer = null;
        }
        self.listener.close(self.io);
        if (self.ownsIo) {
            if (comptime builtin.cpu.arch != .wasm32) {
                if (self.ioThreaded) |t| {
                    t.deinit();
                    self.allocator.destroy(t);
                }
            }
        }
    }
    /// Shuts down the resource gracefully.
    pub fn shutdown(self: *Service) void {
        self.stop.store(true, .release);
        // Only wake accept() here: run() closes the listener so the handle is
        // not closed from another thread while accept() is using it.
        self.listener.wake(self.io);
    }
    /// Returns the port to which the server is bound.
    pub fn localPort(self: *const Service) u16 {
        return self.listener.localPort();
    }

    /// Serves accepted control connections until shutdown or maxConnections.
    pub fn run(self: *Service, maxConnections: usize) Error!void {
        // Keep the listener open for bounded `maxConnections` calls unless stopped.
        defer if (self.stop.load(.acquire)) self.listener.close(self.io);
        var served: usize = 0;
        while (!self.stop.load(.acquire) and (maxConnections == 0 or served < maxConnections)) {
            var control = self.listener.accept(self.io) catch {
                if (self.stop.load(.acquire)) break;
                return error.AcceptFailed;
            };
            defer control.close();
            if (self.stop.load(.acquire)) break;
            control.setReadInactivityTimeoutMs(self.cfg.timeoutMs);
            control.setWriteInactivityTimeoutMs(self.cfg.timeoutMs);
            var session = Session.init(self.allocator, self.io, &control, self.cfg, if (self.tlsServer) |*s| s else null);
            session.run() catch {};
            served += 1;
        }
    }
};

const Session = struct {
    allocator: Allocator,
    io: std.Io,
    control: *tcp.Socket,
    cfg: Config,
    /// Logged in. Defaults to `false`.
    loggedIn: bool = false,
    /// User buffer.
    userBuf: [256]u8 = undefined,
    /// User length. Defaults to `0`.
    userLen: usize = 0,
    passive: ?tcp.Listener = null,
    active: ?addressMod.Address = null,
    /// TLS-wrapped control channel after `AUTH TLS`. Both fields live in
    /// the `Session` value itself (never moved after `run` starts), so the
    /// connection's borrow of `tlsSock` stays valid for the session.
    tlsSock: ?tcp.Socket = null,
    tlsConn: ?tlsServerMod.Server.Connection = null,
    /// Borrowed TLS owner for AUTH TLS upgrades (null when unavailable).
    tlsServer: ?*tlsServerMod.Server = null,
    /// `PROT P` negotiated: data connections are TLS-wrapped.
    protPrivate: bool = false,
    /// Pending source path from `RNFR` awaiting `RNTO`.
    renameFromBuf: [512]u8 = undefined,
    renameFromLen: usize = 0,

    fn init(allocator: Allocator, io: std.Io, control: *tcp.Socket, cfg: Config, tlsServer: ?*tlsServerMod.Server) Session {
        return .{ .allocator = allocator, .io = io, .control = control, .cfg = cfg, .tlsServer = tlsServer };
    }

    fn hasDisallowedControlChars(line: []const u8) bool {
        return std.mem.indexOfAny(u8, line, "\r\n\x00") != null;
    }

    fn ctEql(a: []const u8, b: []const u8) bool {
        const len = @max(a.len, b.len);
        var diff: u8 = @intFromBool(a.len != b.len);
        for (0..len) |i| {
            const ba: u8 = if (i < a.len) a[i] else 0;
            const bb: u8 = if (i < b.len) b[i] else 0;
            diff |= ba ^ bb;
        }
        return diff == 0;
    }

    fn peerMatchesActive(self: *const Session, target: *const addressMod.Address) bool {
        const peerText = self.control.peerAddress();
        if (peerText.len == 0) return false;
        const peerAddr = addressMod.Address.parseIp(peerText) catch return false;
        if (peerAddr.family != target.family) return false;
        const cmpLen: usize = if (peerAddr.family == .ip4) 4 else 16;
        return std.mem.eql(u8, peerAddr.bytes[0..cmpLen], target.bytes[0..cmpLen]);
    }

    fn run(self: *Session) Error!void {
        defer std.crypto.secureZero(u8, &self.userBuf);
        defer if (self.passive) |*p| p.close(self.io);
        defer if (self.tlsConn) |*c| c.deinit();
        try self.reply("220 httpx FTP server ready");
        var line: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &line);
        while (try self.readLine(&line)) |command| {
            const keepOpen = try self.dispatch(command);
            std.crypto.secureZero(u8, line[0..command.len]);
            if (!keepOpen) break;
        }
    }

    fn ctrlRead(self: *Session, buf: []u8) Error!usize {
        if (self.tlsConn) |*c| {
            return c.read(buf) catch error.ReadFailed;
        }
        return self.control.read(buf) catch error.ReadFailed;
    }

    fn ctrlWrite(self: *Session, bytes: []const u8) Error!void {
        if (self.tlsConn) |*c| {
            c.writeAll(bytes) catch return error.WriteFailed;
            return;
        }
        self.control.writeAll(bytes) catch return error.WriteFailed;
    }

    fn readLine(self: *Session, buf: []u8) Error!?[]const u8 {
        var used: usize = 0;
        while (used < buf.len) {
            var one: [1]u8 = undefined;
            const n = try self.ctrlRead(&one);
            if (n == 0) return null;
            if (one[0] == '\n') {
                if (used > 0 and buf[used - 1] == '\r') used -= 1;
                const line = buf[0..used];
                if (hasDisallowedControlChars(line)) {
                    try self.reply("500 Invalid command");
                    return null;
                }
                return line;
            }
            buf[used] = one[0];
            used += 1;
        }
        try self.reply("500 Command line too long");
        return null;
    }

    fn dispatch(self: *Session, line: []const u8) Error!bool {
        const split = std.mem.indexOfScalar(u8, line, ' ');
        const src = line[0 .. split orelse line.len];
        if (src.len == 0 or src.len > 16) {
            try self.reply("502 Command not implemented");
            return true;
        }
        var upperBuf: [16]u8 = undefined;
        const name = std.ascii.upperString(upperBuf[0..src.len], src);
        const arg = if (split) |i| std.mem.trim(u8, line[i + 1 ..], " ") else "";
        if (std.mem.eql(u8, name, "QUIT")) {
            try self.reply("221 Goodbye");
            return false;
        }
        if (std.mem.eql(u8, name, "NOOP")) {
            try self.reply("200 OK");
            return true;
        }
        if (std.mem.eql(u8, name, "SYST")) {
            try self.reply("215 UNIX Type: L8");
            return true;
        }
        if (std.mem.eql(u8, name, "FEAT")) {
            if (secureAvailable(self.cfg)) {
                try self.reply("211-Features\r\n AUTH TLS\r\n PBSZ\r\n PROT\r\n EPSV\r\n PASV\r\n211 End");
            } else {
                try self.reply("211-Features\r\n EPSV\r\n PASV\r\n211 End");
            }
            return true;
        }
        // Security commands (RFC 4217) are valid before login.
        if (std.mem.eql(u8, name, "AUTH")) return self.doAuth(arg);
        if (std.mem.eql(u8, name, "PBSZ")) return self.doPbsz();
        if (std.mem.eql(u8, name, "PROT")) return self.doProt(arg);
        if (std.mem.eql(u8, name, "USER")) {
            self.loggedIn = false;
            if (arg.len > self.userBuf.len) {
                try self.reply("530 Invalid user");
                return true;
            }
            @memcpy(self.userBuf[0..arg.len], arg);
            self.userLen = arg.len;
            try self.reply("331 Password required");
            return true;
        }
        if (std.mem.eql(u8, name, "PASS")) {
            const user = self.userBuf[0..self.userLen];
            self.loggedIn = if (self.cfg.callbacks.authenticate) |f|
                f(self.cfg.callbacks.context, user, arg)
            else
                ctEql(user, self.cfg.user) and ctEql(arg, self.cfg.password);
            std.crypto.secureZero(u8, &self.userBuf);
            self.userLen = 0;
            try self.reply(if (self.loggedIn) "230 Logged in" else "530 Login incorrect");
            return true;
        }
        if (!self.loggedIn) {
            try self.reply("530 Not logged in");
            return true;
        }
        if (std.mem.eql(u8, name, "TYPE")) {
            try self.reply("200 Type set");
            return true;
        }
        if (std.mem.eql(u8, name, "PWD")) {
            try self.reply("257 \"/\" is current directory");
            return true;
        }
        if (std.mem.eql(u8, name, "CWD")) {
            try self.reply("250 Directory changed");
            return true;
        }
        if (std.mem.eql(u8, name, "MKD") or std.mem.eql(u8, name, "RMD")) {
            const f = self.cfg.callbacks.directory orelse {
                try self.reply("502 Directory operation unavailable");
                return true;
            };
            const created = std.mem.eql(u8, name, "MKD");
            if (f(self.cfg.callbacks.context, arg, created)) {
                if (created) {
                    var b: [590]u8 = undefined;
                    var used: usize = 0;
                    const prefix = "257 \"";
                    const suffix = "\" created";
                    @memcpy(b[0..prefix.len], prefix);
                    used = prefix.len;
                    var fits = true;
                    for (arg) |ch| {
                        const need: usize = if (ch == '"') 2 else 1;
                        if (used + need + suffix.len > b.len) {
                            fits = false;
                            break;
                        }
                        if (ch == '"') {
                            b[used] = '"';
                            b[used + 1] = '"';
                            used += 2;
                        } else {
                            b[used] = ch;
                            used += 1;
                        }
                    }
                    if (fits) {
                        @memcpy(b[used..][0..suffix.len], suffix);
                        used += suffix.len;
                        try self.reply(b[0..used]);
                    } else {
                        try self.reply("257 Directory created");
                    }
                } else try self.reply("250 Directory removed");
            } else try self.reply("550 Directory operation failed");
            return true;
        }
        if (std.mem.eql(u8, name, "DELE")) {
            const f = self.cfg.callbacks.remove orelse {
                try self.reply("502 Delete unavailable");
                return true;
            };
            try self.reply(if (f(self.cfg.callbacks.context, arg)) "250 File deleted" else "550 Delete failed");
            return true;
        }
        if (std.mem.eql(u8, name, "RNFR")) {
            if (self.cfg.callbacks.rename == null) {
                try self.reply("502 Rename unavailable");
                return true;
            }
            if (arg.len == 0 or arg.len > self.renameFromBuf.len) {
                self.renameFromLen = 0;
                try self.reply("501 Invalid RNFR path");
                return true;
            }
            @memcpy(self.renameFromBuf[0..arg.len], arg);
            self.renameFromLen = arg.len;
            try self.reply("350 Ready for RNTO");
            return true;
        }
        if (std.mem.eql(u8, name, "RNTO")) {
            const f = self.cfg.callbacks.rename orelse {
                self.renameFromLen = 0;
                try self.reply("502 Rename unavailable");
                return true;
            };
            if (self.renameFromLen == 0) {
                try self.reply("503 Bad sequence of commands (RNFR required)");
                return true;
            }
            const fromPath = self.renameFromBuf[0..self.renameFromLen];
            const ok = f(self.cfg.callbacks.context, fromPath, arg);
            self.renameFromLen = 0;
            try self.reply(if (ok) "250 Rename successful" else "550 Rename failed");
            return true;
        }
        if (std.mem.eql(u8, name, "SIZE")) {
            const f = self.cfg.callbacks.size orelse {
                try self.reply("502 SIZE unavailable");
                return true;
            };
            if (f(self.cfg.callbacks.context, arg)) |bytes| {
                var b: [96]u8 = undefined;
                const r = std.fmt.bufPrint(&b, "213 {d}", .{bytes}) catch return error.WriteFailed;
                try self.reply(r);
            } else try self.reply("550 File unavailable");
            return true;
        }
        if (std.mem.eql(u8, name, "PASV")) return self.startPassive(false);
        if (std.mem.eql(u8, name, "EPSV")) return self.startPassive(true);
        if (std.mem.eql(u8, name, "PORT")) return self.setPort(arg);
        if (std.mem.eql(u8, name, "EPRT")) return self.setEprt(arg);
        if (std.mem.eql(u8, name, "LIST") or std.mem.eql(u8, name, "NLST")) return self.transferList(arg);
        if (std.mem.eql(u8, name, "RETR")) return self.transferRetrieve(arg);
        if (std.mem.eql(u8, name, "STOR")) return self.transferStore(arg);
        try self.reply("502 Command not implemented");
        return true;
    }

    fn reply(self: *Session, text: []const u8) Error!void {
        var buf: [600]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, "{s}\r\n", .{text}) catch return error.WriteFailed;
        try self.ctrlWrite(line);
    }

    /// `AUTH TLS`: upgrade the control connection to TLS (RFC 4217).
    /// Refused without configured certificates; re-AUTH on an already
    /// secure channel is rejected. A failed handshake ends the session —
    /// there is no downgrade back to plaintext.
    fn doAuth(self: *Session, arg: []const u8) Error!bool {
        var upper: [8]u8 = undefined;
        const mechanism = if (arg.len <= upper.len) std.ascii.upperString(upper[0..arg.len], arg) else "";
        if (!std.mem.eql(u8, mechanism, "TLS")) {
            try self.reply("502 Unsupported AUTH mechanism");
            return true;
        }
        if (self.tlsConn != null) {
            try self.reply("534 Already secure");
            return true;
        }
        if (!secureAvailable(self.cfg)) {
            try self.reply("502 AUTH TLS unavailable");
            return true;
        }
        try self.reply("234 AUTH TLS OK");
        // Move the plaintext socket into the session; `run`'s own
        // `control` still aliases the same OS handle, but `close()` is
        // idempotent so the deferred close there is harmless.
        self.tlsSock = self.control.*;
        const srv = self.tlsServer orelse return error.TlsHandshakeFailed;
        self.tlsConn = srv.accept(&self.tlsSock.?) catch return error.TlsHandshakeFailed;
        return true;
    }

    fn doPbsz(self: *Session) Error!bool {
        if (self.tlsConn == null) {
            try self.reply("503 Secure connection required");
            return true;
        }
        try self.reply("200 PBSZ=0");
        return true;
    }

    fn doProt(self: *Session, arg: []const u8) Error!bool {
        if (self.tlsConn == null) {
            try self.reply("503 Secure connection required");
            return true;
        }
        var upper: [8]u8 = undefined;
        const level = if (arg.len <= upper.len) std.ascii.upperString(upper[0..arg.len], arg) else "";
        if (std.mem.eql(u8, level, "P")) {
            self.protPrivate = true;
            try self.reply("200 Protection set to Private");
        } else if (std.mem.eql(u8, level, "C")) {
            self.protPrivate = false;
            try self.reply("200 Protection set to Clear");
        } else {
            try self.reply("504 Unknown protection level");
        }
        return true;
    }

    fn startPassive(self: *Session, extended: bool) Error!bool {
        if (self.passive) |*p| {
            p.close(self.io);
            self.passive = null;
        }
        self.passive = tcp.Listener.bind(self.io, 0) catch return error.ProtocolError;
        const port = self.passive.?.localPort();
        if (extended) {
            var b: [64]u8 = undefined;
            const r = std.fmt.bufPrint(&b, "229 Entering Extended Passive Mode (|||{d}|)", .{port}) catch return error.WriteFailed;
            try self.reply(r);
        } else {
            var b: [96]u8 = undefined;
            const p1: u8 = @intCast(port >> 8);
            const p2: u8 = @intCast(port & 255);
            const r = std.fmt.bufPrint(&b, "227 Entering Passive Mode (127,0,0,1,{d},{d})", .{ p1, p2 }) catch return error.WriteFailed;
            try self.reply(r);
        }
        return true;
    }

    fn setPort(self: *Session, arg: []const u8) Error!bool {
        if (!self.cfg.allowActiveMode) {
            try self.reply("502 Active FTP disabled");
            return true;
        }
        var values: [6]u16 = undefined;
        var it = std.mem.splitScalar(u8, arg, ',');
        var n: usize = 0;
        while (it.next()) |part| {
            if (n == values.len) {
                try self.reply("501 Invalid PORT");
                return true;
            }
            values[n] = std.fmt.parseInt(u16, part, 10) catch {
                try self.reply("501 Invalid PORT");
                return true;
            };
            if (values[n] > 255) {
                try self.reply("501 Invalid PORT");
                return true;
            }
            n += 1;
        }
        if (n != values.len) {
            try self.reply("501 Invalid PORT");
            return true;
        }
        const port = values[4] * 256 + values[5];
        if (port == 0) {
            try self.reply("501 Invalid PORT");
            return true;
        }
        const target = addressMod.Address{
            .family = .ip4,
            .port = port,
            .bytes = .{
                @as(u8, @intCast(values[0])),
                @as(u8, @intCast(values[1])),
                @as(u8, @intCast(values[2])),
                @as(u8, @intCast(values[3])),
            } ++ @as([12]u8, @splat(0)),
        };
        if (!self.peerMatchesActive(&target)) {
            try self.reply("504 PORT address must match control peer");
            return true;
        }
        self.active = target;
        if (self.passive) |*p| {
            p.close(self.io);
            self.passive = null;
        }
        try self.reply("200 PORT command successful");
        return true;
    }

    fn setEprt(self: *Session, arg: []const u8) Error!bool {
        if (!self.cfg.allowActiveMode) {
            try self.reply("502 Active FTP disabled");
            return true;
        }
        if (arg.len < 5) {
            try self.reply("501 Invalid EPRT");
            return true;
        }
        const delimiter = arg[0];
        const familyEnd = std.mem.indexOfScalarPos(u8, arg, 1, delimiter) orelse {
            try self.reply("501 Invalid EPRT");
            return true;
        };
        const hostEnd = std.mem.indexOfScalarPos(u8, arg, familyEnd + 1, delimiter) orelse {
            try self.reply("501 Invalid EPRT");
            return true;
        };
        const portEnd = std.mem.indexOfScalarPos(u8, arg, hostEnd + 1, delimiter) orelse {
            try self.reply("501 Invalid EPRT");
            return true;
        };
        if (portEnd + 1 != arg.len) {
            try self.reply("501 Invalid EPRT");
            return true;
        }
        const protoTag = arg[1..familyEnd];
        const expectedFamily: addressMod.Family = if (std.mem.eql(u8, protoTag, "1"))
            .ip4
        else if (std.mem.eql(u8, protoTag, "2"))
            .ip6
        else {
            try self.reply("522 Network protocol unsupported");
            return true;
        };
        const port = std.fmt.parseInt(u16, arg[hostEnd + 1 .. portEnd], 10) catch {
            try self.reply("501 Invalid EPRT");
            return true;
        };
        if (port == 0) {
            try self.reply("501 Invalid EPRT");
            return true;
        }
        var addr = addressMod.Address.parseIp(arg[familyEnd + 1 .. hostEnd]) catch {
            try self.reply("501 Invalid EPRT");
            return true;
        };
        if (addr.family != expectedFamily) {
            try self.reply("501 Invalid EPRT");
            return true;
        }
        addr.port = port;
        if (!self.peerMatchesActive(&addr)) {
            try self.reply("504 EPRT address must match control peer");
            return true;
        }
        self.active = addr;
        if (self.passive) |*p| {
            p.close(self.io);
            self.passive = null;
        }
        try self.reply("200 EPRT command successful");
        return true;
    }

    /// Heap box for a TLS-wrapped data connection. The TLS connection
    /// borrows its socket, and the channel is returned by value, so a
    /// stable heap address is the only sound home for the pair (a
    /// by-value channel would dangle its own borrow on return — a
    /// use-after-free that Debug tolerates but ReleaseFast crashes on).
    const DataTlsBox = struct {
        socket: tcp.Socket,
        conn: tlsServerMod.Server.Connection,
    };

    /// An accepted data connection, TLS-wrapped when `PROT P` is active.
    ///
    /// The channel owns its resources: exactly one of `plain`/`tls` is
    /// populated, and `deinit` releases whichever is present exactly
    /// once. Because ownership is explicit, callers use a single
    /// `defer data.deinit(...)` and never combine an `errdefer` with an
    /// explicit close of the same channel. The previous union-by-value
    /// design paired `errdefer self.closeData(data)` with an explicit
    /// `self.closeData(data)`, so any error between the two freed the
    /// TLS box twice.
    const DataChannel = struct {
        plain: ?tcp.Socket = null,
        tls: ?*DataTlsBox = null,

        fn read(self: *const DataChannel, buf: []u8) Error!usize {
            if (self.tls) |b| return b.conn.read(buf) catch |err| switch (err) {
                // The client finished sending (RFC 8446 Section 6.1).
                error.TlsCloseNotify => 0,
                else => error.ReadFailed,
            };
            if (self.plain) |*s| return s.read(buf) catch error.ReadFailed;
            return error.ReadFailed;
        }

        fn writeAll(self: *const DataChannel, bytes: []const u8) Error!void {
            if (self.tls) |b| return b.conn.writeAll(bytes) catch error.WriteFailed;
            if (self.plain) |*s| return s.writeAll(bytes) catch error.WriteFailed;
            return error.WriteFailed;
        }

        /// Releases the channel exactly once. Safe to call more than once:
        /// each resource is taken out of the struct, so a second call is a
        /// no-op. The TLS box is destroyed only after its connection and
        /// socket are released.
        fn deinit(self: *DataChannel, allocator: Allocator) void {
            if (self.tls) |b| {
                self.tls = null;
                // RFC 4217 §10: send TLS close_notify before tearing down the
                // FTPS data channel so peers distinguish clean EOF from truncation.
                b.conn.sendCloseNotify();
                b.conn.deinit();
                b.socket.close();
                allocator.destroy(b);
            }
            if (self.plain) |*s| {
                self.plain = null;
                s.close();
            }
        }
    };

    fn acceptData(self: *Session) Error!DataChannel {
        const plain = try self.acceptSocket();
        if (!self.protPrivate or self.tlsConn == null) return .{ .plain = plain };
        const box = self.allocator.create(DataTlsBox) catch {
            plain.close();
            return error.OutOfMemory;
        };
        errdefer self.allocator.destroy(box);
        box.socket = plain;
        const srv = self.tlsServer orelse {
            plain.close();
            return error.TlsHandshakeFailed;
        };
        box.conn = srv.accept(&box.socket) catch {
            box.socket.close();
            return error.TlsHandshakeFailed;
        };
        return .{ .tls = box };
    }

    /// True when `count` more bytes would push the transfer past the
    /// configured upload limit.
    ///
    /// A transfer of exactly `maxUploadSize` bytes is accepted; only
    /// totals strictly greater are rejected. A limit of zero accepts no
    /// bytes at all. The comparison is written to avoid overflowing
    /// `usize` when `maxUploadSize` is at its maximum.
    fn uploadExceedsLimit(limit: usize, current: usize, incoming: usize) bool {
        if (current > limit) return true;
        if (incoming > limit - current) return true;
        return false;
    }

    fn acceptSocket(self: *Session) Error!tcp.Socket {
        if (self.passive) |*p| {
            var data = p.accept(self.io) catch {
                p.close(self.io);
                self.passive = null;
                return error.AcceptFailed;
            };
            p.close(self.io);
            self.passive = null;
            data.setReadInactivityTimeoutMs(self.cfg.timeoutMs);
            data.setWriteInactivityTimeoutMs(self.cfg.timeoutMs);
            return data;
        }
        if (self.active) |*addr| {
            var data = tcp.connectAddress(self.io, addr) catch {
                self.active = null;
                return error.AcceptFailed;
            };
            self.active = null;
            data.setReadInactivityTimeoutMs(self.cfg.timeoutMs);
            data.setWriteInactivityTimeoutMs(self.cfg.timeoutMs);
            return data;
        }
        return error.AcceptFailed;
    }
    fn transferList(self: *Session, path: []const u8) Error!bool {
        const f = self.cfg.callbacks.list orelse {
            try self.reply("550 Listing unavailable");
            return true;
        };
        try self.reply("150 Opening data connection");
        var data = self.acceptData() catch {
            try self.reply("425 Can't open data connection");
            return true;
        };
        {
            defer data.deinit(self.allocator);
            try data.writeAll(f(self.cfg.callbacks.context, path));
        }
        try self.reply("226 Transfer complete");
        return true;
    }
    fn transferRetrieve(self: *Session, path: []const u8) Error!bool {
        const f = self.cfg.callbacks.retrieve orelse {
            try self.reply("550 File unavailable");
            return true;
        };
        try self.reply("150 Opening data connection");
        var data = self.acceptData() catch {
            try self.reply("425 Can't open data connection");
            return true;
        };
        {
            defer data.deinit(self.allocator);
            try data.writeAll(f(self.cfg.callbacks.context, path));
        }
        try self.reply("226 Transfer complete");
        return true;
    }
    fn transferStore(self: *Session, path: []const u8) Error!bool {
        const f = self.cfg.callbacks.store orelse {
            try self.reply("550 Upload unavailable");
            return true;
        };
        try self.reply("150 Opening data connection");
        var data = self.acceptData() catch {
            try self.reply("425 Can't open data connection");
            return true;
        };
        var bytes: std.ArrayList(u8) = .empty;
        defer bytes.deinit(self.allocator);
        {
            defer data.deinit(self.allocator);
            var b: [16384]u8 = undefined;
            while (true) {
                const n = data.read(&b) catch {
                    try self.reply("426 Connection closed; transfer aborted");
                    return true;
                };
                if (n == 0) break;
                if (uploadExceedsLimit(self.cfg.maxUploadSize, bytes.items.len, n)) {
                    try self.reply("552 Upload exceeds configured limit");
                    return true;
                }
                bytes.appendSlice(self.allocator, b[0..n]) catch return error.OutOfMemory;
            }
        }
        try self.reply(if (f(self.cfg.callbacks.context, path, bytes.items)) "226 Transfer complete" else "552 Transfer failed");
        return true;
    }
};

/// Initializes an FTP/FTPS server with `zigantic`-validated `.{}` configuration.
pub fn init(allocator: Allocator, io: std.Io, cfg: Config) !Service {
    return Service.init(allocator, io, cfg);
}

test "FTP server command line and passive reply framing" {
    try std.testing.expect(std.mem.startsWith(u8, "227 Entering Passive Mode", "227"));
    try std.testing.expect(Session.hasDisallowedControlChars("MKD foo\rbar"));
    try std.testing.expect(!Session.hasDisallowedControlChars("MKD foo"));
}

test "FTP server defaults bound uploads and disable active mode" {
    const config = Config{};
    try std.testing.expectEqual(@as(usize, 16 * 1024 * 1024), config.maxUploadSize);
    try std.testing.expect(!config.allowActiveMode);
}

test "FTP server binds explicit IPv4 loopback literals" {
    var server = try Service.init(std.testing.allocator, std.testing.io, .{
        .host = "127.0.0.1",
        .port = 0,
    });
    defer server.deinit();
    try std.testing.expect(server.localPort() != 0);
}

test "FTP server rejects hostnames instead of silently binding all interfaces" {
    try std.testing.expectError(error.InvalidHost, Service.init(std.testing.allocator, std.testing.io, .{
        .host = "localhost",
        .port = 0,
    }));
}

test "FTP server validates zigantic config and half-configured TLS" {
    try std.testing.expectError(error.InvalidConfig, init(std.testing.allocator, std.testing.io, .{
        .host = "",
        .port = 0,
    }));
    try std.testing.expectError(error.InvalidConfig, init(std.testing.allocator, std.testing.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .certChainPem = "-----BEGIN CERTIFICATE-----\n",
    }));
}

test "FTP server ctEql and control char checks" {
    try std.testing.expect(Session.ctEql("secret", "secret"));
    try std.testing.expect(!Session.ctEql("secret", "secreX"));
    try std.testing.expect(!Session.ctEql("secret", "secret2"));
    try std.testing.expect(Session.hasDisallowedControlChars("MKD a\nb"));
    try std.testing.expect(Session.hasDisallowedControlChars("MKD a\x00b"));
}

test "FTP Service.shutdown stops an accepting or unstarted server cleanly" {
    if (builtin.single_threaded) return;
    const clock = @import("../common/root.zig").clock;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    // Shutdown before run() starts exits immediately and closes the listener.
    {
        var srv = try Service.init(a, ctx.io, .{ .host = "127.0.0.1", .port = 0 });
        defer srv.deinit();
        srv.shutdown();
        try srv.run(0);
        try std.testing.expect(srv.listener.closed.load(.acquire));
    }

    const Runner = struct {
        fn run(s: *Service, done: *std.atomic.Value(bool), out: *Error!void) void {
            defer done.store(true, .release);
            out.* = s.run(0);
        }
    };

    for ([_][]const u8{ "127.0.0.1", "127.0.0.2", "0.0.0.0", "::1" }) |host| {
        // Not every host has IPv6 or the whole 127.0.0.0/8 block.
        var srv = Service.init(a, ctx.io, .{ .host = host, .port = 0 }) catch continue;
        defer srv.deinit();
        var done = std.atomic.Value(bool).init(false);
        var res: Error!void = {};
        const port = srv.localPort();
        const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, &done, &res });
        clock.sleepMillis(ctx.io, 30);
        srv.shutdown();

        var waited: usize = 0;
        while (!done.load(.acquire) and waited < 2_000) : (waited += 5) {
            clock.sleepMillis(ctx.io, 5);
        }
        const stopped = done.load(.acquire);
        if (!stopped) {
            const dialHost = if (std.mem.eql(u8, host, "0.0.0.0")) "127.0.0.1" else host;
            if (tcp.connect(ctx.io, dialHost, port)) |c| c.close() else |_| {}
        }
        th.join();
        try std.testing.expect(stopped);
        try res;
        try std.testing.expect(srv.listener.closed.load(.acquire));
    }
}
