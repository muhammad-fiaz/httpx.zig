//! FTP / FTPS client over the shared TCP socket layer.
//!
//! Implemented: control connection with multiline reply parsing (RFC 959),
//! USER/PASS login (incl. anonymous), TYPE I, CWD, PWD, MKD, RMD, DELE,
//! SIZE, FEAT, QUIT, passive data connections (EPSV preferred, PASV
//! fallback), LIST/NLST listings, RETR download and STOR upload streamed
//! through caller callbacks.
//!
//! FTPS: `Options.secure = true` performs explicit FTPS (RFC 4217): the
//! control connection is upgraded with `AUTH TLS`, protected with
//! `PBSZ 0` / `PROT P` (or `PROT C` for control-only protection when
//! `protPrivate = false`), and every data connection is TLS-wrapped the
//! same way. A server that refuses `AUTH TLS` fails the connection
//! loudly — this client never falls back to plaintext.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const tcp = @import("../sockets/root.zig").tcp;
const addressMod = @import("../net/address.zig");
const netResolve = @import("../net/root.zig").resolve;
const tlsClientMod = @import("../protocols/tls/root.zig").client;
const tlsTransport = @import("../protocols/tls/root.zig").transport;
const clock = @import("../common/root.zig").clock;
const downloadMod = @import("downloads.zig");
const DownloadError = downloadMod.DownloadError;
const DownloadResult = downloadMod.DownloadResult;
const FileOps = downloadMod.FileOps;
const Hasher = downloadMod.Hasher;
const ProgressTracker = downloadMod.ProgressTracker;
const ProgressMode = downloadMod.ProgressMode;
const ExistingFilePolicy = downloadMod.ExistingFilePolicy;
const VerifyOptions = downloadMod.VerifyOptions;
const resolveDestination = downloadMod.resolveDestination;
const z = @import("zigantic");

const cHostMax = 256;

const OptionsSchema = z.objectOf(.{
    .host = z.withDefault(z.string(.{ .min = 1, .max = cHostMax }), "127.0.0.1"),
    .port = z.withDefault(z.integer(u16, .{ .min = 1 }), 21),
    .user = z.withDefault(z.string(.{ .max = 255 }), "anonymous"),
    .password = z.withDefault(z.string(.{ .max = 255 }), "anonymous@"),
    .secure = z.withDefault(z.boolean(.{}), false),
    .implicitTls = z.withDefault(z.boolean(.{}), false),
    .activeMode = z.withDefault(z.boolean(.{}), false),
    .activeIp = z.withDefault(z.string(.{ .min = 7, .max = 15 }), "127.0.0.1"),
    .tlsVerify = z.withDefault(z.enumType(tlsTransport.VerifyMode, .{}), .caBundle),
    .tlsCaPem = z.optional(z.string(.{ .min = 1 })),
    .protPrivate = z.withDefault(z.boolean(.{}), true),
    .timeoutMs = z.withDefault(z.integer(u31, .{}), 30_000),
    .autoLogin = z.withDefault(z.boolean(.{}), false),
}, .{});
/// FTP client connection and TLS options.
pub const Options = OptionsSchema.Value;

/// Parsed FTP control-channel reply.
pub const Reply = struct {
    code: u16,
    text: []const u8,
};

/// Server-certificate verification policy for FTPS connections.
pub const TlsVerifyMode = tlsTransport.VerifyMode;

/// FTP client errors.
pub const FtpError = error{
    InvalidConfig,
    ConnectFailed,
    TlsHandshakeFailed,
    CertificateUntrusted,
    CertificateHostMismatch,
    CertificateExpired,
    ProtocolError,
    MalformedReply,
    MalformedPasv,
    OutOfMemory,
    ReadFailed,
    WriteFailed,
    UnexpectedEof,
    ReplyTooLarge,
    Cancelled,
    Unsupported,
};

/// Canonical error set for the FTP module.
pub const Error = FtpError;

/// Maps the native TLS client error set onto FTP errors. Certificate
/// problems keep their precise identity; everything else during the
/// handshake becomes `TlsHandshakeFailed`, while I/O failures outside
/// the handshake surface as read/write errors via the caller's context.
fn mapTlsHandshakeErr(err: anyerror) FtpError {
    return switch (err) {
        error.CertificateUntrusted => FtpError.CertificateUntrusted,
        error.CertificateHostMismatch => FtpError.CertificateHostMismatch,
        error.CertificateExpired => FtpError.CertificateExpired,
        error.OutOfMemory => FtpError.OutOfMemory,
        else => FtpError.TlsHandshakeFailed,
    };
}

const maxReplyBytes: usize = 1024 * 1024;
const maxCommandBytes: usize = 510;

fn validCommandLine(line: []const u8) bool {
    return line.len <= maxCommandBytes and std.mem.indexOfAny(u8, line, "\r\n\x00") == null;
}

/// Parses one full reply starting at `buf[pos]`; multiline-aware.
/// Returns the reply plus bytes consumed, or null when more input is needed.
fn parseReplyAt(buf: []const u8, pos: usize) ?struct { reply: Reply, consumed: usize } {
    if (pos > buf.len) return null;
    const firstEnd = std.mem.indexOfPos(u8, buf, pos, "\r\n") orelse return null;
    const firstLine = buf[pos..firstEnd];
    if (firstLine.len < 3) return null;
    const code = std.fmt.parseInt(u16, firstLine[0..3], 10) catch return null;

    if (firstLine.len == 3 or firstLine[3] == ' ') {
        return .{ .reply = .{ .code = code, .text = firstLine }, .consumed = firstEnd + 2 - pos };
    }
    if (firstLine[3] != '-') return null;

    var marker: [4]u8 = undefined;
    _ = std.fmt.bufPrint(&marker, "{d}", .{code}) catch return null;
    marker[3] = ' ';

    var scan = firstEnd + 2;
    while (std.mem.indexOfPos(u8, buf, scan, "\r\n")) |eol| {
        const line = buf[scan..eol];
        if (line.len >= 4 and std.mem.eql(u8, line[0..4], &marker)) {
            return .{
                .reply = .{ .code = code, .text = buf[pos .. eol + 2] },
                .consumed = eol + 2 - pos,
            };
        }
        scan = eol + 2;
    }
    return null;
}

/// "227 ... (h1,h2,h3,h4,p1,p2)" -> IPv4 + port.
fn parsePasv(replyText: []const u8) ?struct { ip: [4]u8, port: u16 } {
    const open = std.mem.indexOfScalar(u8, replyText, '(') orelse return null;
    const closeRel = std.mem.indexOfScalar(u8, replyText[open..], ')') orelse return null;
    const inner = replyText[open + 1 ..][0 .. closeRel - 1];

    var nums: [6]u16 = undefined;
    var it = std.mem.splitScalar(u8, inner, ',');
    var i: usize = 0;
    while (it.next()) |s| {
        if (i >= 6) return null;
        nums[i] = std.fmt.parseInt(u16, s, 10) catch return null;
        if (nums[i] > 255) return null;
        i += 1;
    }
    if (i != 6) return null;
    const port = @as(u16, nums[4]) * 256 + nums[5];
    if (port == 0) return null;
    return .{
        .ip = .{ @intCast(nums[0]), @intCast(nums[1]), @intCast(nums[2]), @intCast(nums[3]) },
        .port = port,
    };
}

/// Formats an RFC 959 `PORT h1,h2,h3,h4,p1,p2` command for Active FTP.
pub fn formatPortCommand(buf: []u8, ipText: []const u8, port: u16) FtpError![]const u8 {
    const addr = addressMod.Address.parseIp(ipText) catch return FtpError.InvalidConfig;
    if (addr.family != .ip4 or port == 0) return FtpError.InvalidConfig;
    return std.fmt.bufPrint(buf, "PORT {d},{d},{d},{d},{d},{d}", .{
        addr.bytes[0],
        addr.bytes[1],
        addr.bytes[2],
        addr.bytes[3],
        port >> 8,
        port & 0xFF,
    }) catch return FtpError.InvalidConfig;
}

/// "229 ... (|||port|)" -> port. Uses the LAST digit run inside the parens,
/// which is the port per the EPSV reply format.
fn parseEpsv(replyText: []const u8) ?u16 {
    const open = std.mem.lastIndexOfScalar(u8, replyText, '(') orelse return null;
    const close = std.mem.indexOfScalarPos(u8, replyText, open, ')') orelse return null;
    const inner = replyText[open + 1 .. close];

    var last: ?[]const u8 = null;
    var i: usize = 0;
    while (i < inner.len) {
        if (std.ascii.isDigit(inner[i])) {
            const start = i;
            while (i < inner.len and std.ascii.isDigit(inner[i])) i += 1;
            last = inner[start..i];
        } else {
            i += 1;
        }
    }
    const digits = last orelse return null;
    const port = std.fmt.parseInt(u16, digits, 10) catch return null;
    if (port == 0) return null;
    return port;
}

/// Heap box for a TLS-wrapped control channel. The box exists because
/// the TLS connection borrows its socket (`conn.socket: *tcp.Socket`)
/// while `Connection` is returned by value — a stable heap address is the
/// only way to keep that pointer valid across moves of the `Connection`
/// struct.
const CtrlTls = struct {
    socket: tcp.Socket,
    conn: tlsClientMod.Client.Connection,
};

/// Heap box for a TLS-wrapped data connection, for the same borrow
/// reason as `CtrlTls`. One box per transfer; destroyed on close.
const DataTls = struct {
    socket: tcp.Socket,
    conn: tlsClientMod.Client.Connection,
};

/// A data connection: plaintext, or TLS-wrapped when `PROT P` was
/// negotiated on a secure control channel.
const DataConn = union(enum) {
    plain: tcp.Socket,
    tls: *DataTls,

    fn read(self: DataConn, buf: []u8) FtpError!usize {
        return switch (self) {
            .plain => |s| s.read(buf) catch return FtpError.ReadFailed,
            .tls => |b| b.conn.read(buf) catch |err| switch (err) {
                error.OutOfMemory => return FtpError.OutOfMemory,
                else => return FtpError.ReadFailed,
            },
        };
    }

    fn writeAll(self: DataConn, bytes: []const u8) FtpError!void {
        switch (self) {
            .plain => |s| s.writeAll(bytes) catch return FtpError.WriteFailed,
            .tls => |b| b.conn.writeAll(bytes) catch |err| switch (err) {
                error.OutOfMemory => return FtpError.OutOfMemory,
                else => return FtpError.WriteFailed,
            },
        }
    }
};

/// FTP control connection with optional TLS upgrade.
pub const Connection = struct {
    allocator: Allocator,
    ctrl: tcp.Socket,
    /// Non-null once `AUTH TLS` upgraded the control channel; the
    /// plaintext `ctrl` value was moved into the box and must not be
    /// closed twice (see `deinit`).
    ctrlTls: ?*CtrlTls = null,
    /// True when `PROT P` was negotiated: data connections are TLS.
    protPrivate: bool = false,
    /// True when Active FTP (`PORT`) mode is used instead of `EPSV`/`PASV`.
    activeMode: bool = false,
    /// Local IPv4 address advertised in Active FTP `PORT` commands.
    activeIp: [15]u8 = @splat(0),
    activeIpLen: usize = 0,
    /// Trust policy for FTPS control/data handshakes (from `Options`,
    /// meaningful only when `secure` was requested).
    tlsVerify: tlsTransport.VerifyMode = .caBundle,
    tlsCaPem: ?[]const u8 = null,
    /// TLS owner for FTPS handshakes (control + data). Built when
    /// `secure` was requested; trust is parsed once here.
    tlsClient: ?tlsClientMod.Client = null,
    /// Owned copy of the host name.
    hostCopy: [256]u8,
    hostLen: usize,
    io: std.Io,
    /// Timeout in milliseconds. Defaults to `30_000`.
    timeoutMs: u31 = 30_000,
    ownsIo: bool = false,
    ioThreaded: if (builtin.cpu.arch == .wasm32) ?*anyopaque else ?*std.Io.Threaded = null,
    /// Buffered control-channel reply data.
    readBuf: std.ArrayList(u8) = .empty,
    /// Buffer holding the last reported working directory.
    lastPwdBuf: [512]u8 = undefined,
    /// Length of the last working directory. Defaults to `0`.
    lastPwdLen: usize = 0,
    /// Buffer containing the most recent directory listing.
    lastListing: std.ArrayList(u8) = .empty,

    /// Connect to an FTP server. The client owns an internal `std.Io.Threaded` runtime.
    pub fn connect(allocator: Allocator, opts: Options) FtpError!Connection {
        if (comptime builtin.cpu.arch == .wasm32) return FtpError.Unsupported;
        const threaded = try allocator.create(std.Io.Threaded);
        errdefer allocator.destroy(threaded);
        threaded.* = .init(allocator, .{});
        errdefer threaded.deinit();
        const io = threaded.io();
        var c = try Connection.init(allocator, io, opts);
        c.ownsIo = true;
        if (comptime builtin.cpu.arch != .wasm32) c.ioThreaded = threaded;
        return c;
    }

    /// Initialize an FTP client connected using the provided allocator and IO engine.
    pub fn init(allocator: Allocator, io: std.Io, opts: Options) FtpError!Connection {
        var scratch: [4096]u8 = undefined;
        const issue = z.checkFirst(OptionsSchema, opts, &scratch, .{}) catch
            return FtpError.InvalidConfig;
        if (issue != null) return FtpError.InvalidConfig;

        // Connect by attempting IP literal parsing first, then falling back to hostname resolution
        var sock: ?tcp.Socket = null;
        if (addressMod.Address.parseIp(opts.host)) |addr| {
            var a = addr;
            a.port = opts.port;
            sock = tcp.connectAddress(io, &a) catch null;
        } else |_| {
            const resolver = netResolve.Resolver.init(allocator, io, .{});
            if (resolver.lookup(opts.host, .{ .port = opts.port })) |addrs| {
                defer allocator.free(addrs);
                for (addrs) |*addr| {
                    if (tcp.connectAddress(io, addr)) |s| {
                        sock = s;
                        break;
                    } else |_| {}
                }
            } else |_| {}
        }

        var s = sock orelse return FtpError.ConnectFailed;
        if (opts.timeoutMs > 0) {
            s.setReadInactivityTimeoutMs(opts.timeoutMs);
            s.setWriteInactivityTimeoutMs(opts.timeoutMs);
        }

        var c = Connection{
            .allocator = allocator,
            .ctrl = s,
            .hostCopy = undefined,
            .hostLen = @min(opts.host.len, cHostMax),
            .io = io,
            .timeoutMs = opts.timeoutMs,
            .activeMode = opts.activeMode,
        };
        const ipLen = @min(opts.activeIp.len, c.activeIp.len);
        @memcpy(c.activeIp[0..ipLen], opts.activeIp[0..ipLen]);
        c.activeIpLen = ipLen;
        @memcpy(c.hostCopy[0..c.hostLen], opts.host[0..c.hostLen]);
        errdefer c.deinit();

        const useTls = opts.secure or opts.implicitTls;
        if (useTls) {
            c.tlsClient = tlsClientMod.Client.init(allocator, io, .{
                .verify = opts.tlsVerify,
                .caPem = opts.tlsCaPem,
                .alpn = &.{},
            }) catch |err| switch (err) {
                error.OutOfMemory => return FtpError.OutOfMemory,
                error.InvalidCertificate => return FtpError.CertificateUntrusted,
                else => return FtpError.TlsHandshakeFailed,
            };
        }

        if (opts.implicitTls) {
            c.tlsVerify = opts.tlsVerify;
            c.tlsCaPem = opts.tlsCaPem;
            try c.wrapControlTls(opts);
        }

        const greeting = try c.readReply();
        defer allocator.free(greeting.text);
        if (greeting.code != 220) {
            return FtpError.ProtocolError;
        }
        if (opts.implicitTls) {
            const pbsz = try c.command("PBSZ 0");
            defer allocator.free(pbsz.text);
            if (pbsz.code != 200) return FtpError.ProtocolError;
            const protCmd: []const u8 = if (opts.protPrivate) "PROT P" else "PROT C";
            const prot = try c.command(protCmd);
            defer allocator.free(prot.text);
            if (prot.code != 200) return FtpError.ProtocolError;
            c.protPrivate = opts.protPrivate;
        } else if (opts.secure) {
            c.tlsVerify = opts.tlsVerify;
            c.tlsCaPem = opts.tlsCaPem;
            try c.upgradeTls(opts);
        }
        if (opts.autoLogin) {
            try c.login(opts.user, opts.password);
        }
        return c;
    }

    /// Wraps the live control socket in TLS without sending `AUTH TLS` (Implicit FTPS).
    fn wrapControlTls(self: *Connection, opts: Options) FtpError!void {
        _ = opts;
        const box = self.allocator.create(CtrlTls) catch return FtpError.OutOfMemory;
        box.socket = self.ctrl;
        self.ctrl.closeFlag.store(true, .release);

        const owner = &(self.tlsClient orelse {
            box.socket.close();
            self.allocator.destroy(box);
            return FtpError.ProtocolError;
        });
        box.conn = owner.connect(&box.socket, self.hostCopy[0..self.hostLen], .{}) catch |err| {
            box.socket.close();
            self.allocator.destroy(box);
            return mapTlsHandshakeErr(err);
        };
        self.ctrlTls = box;
    }

    /// Explicit FTPS upgrade (RFC 4217) on the live control connection:
    /// `AUTH TLS` (234, fail closed otherwise) -> TLS handshake with no
    /// ALPN (FTP is not HTTP) -> `PBSZ 0` -> `PROT P/C`. Never proceeds in
    /// plaintext once `secure` was requested.
    fn upgradeTls(self: *Connection, opts: Options) FtpError!void {
        const auth = try self.command("AUTH TLS");
        defer self.allocator.free(auth.text);
        if (auth.code != 234) return FtpError.ProtocolError;

        const box = self.allocator.create(CtrlTls) catch return FtpError.OutOfMemory;
        box.socket = self.ctrl;
        self.ctrl.closeFlag.store(true, .release);

        const owner = &(self.tlsClient orelse {
            box.socket.close();
            self.allocator.destroy(box);
            return FtpError.ProtocolError;
        });
        box.conn = owner.connect(&box.socket, self.hostCopy[0..self.hostLen], .{}) catch |err| {
            // Ownership moved into the box; outer errdefer's `ctrl.close()` is a no-op.
            box.socket.close();
            self.allocator.destroy(box);
            return mapTlsHandshakeErr(err);
        };
        self.ctrlTls = box;
        // Any later failure must unwind the TLS box; the outer errdefer
        // then releases the (already closed) plaintext resources.
        errdefer {
            if (self.ctrlTls) |b| {
                b.conn.deinit();
                self.allocator.destroy(b);
                self.ctrlTls = null;
            }
        }

        const pbsz = try self.expectCode("PBSZ 0", 200, 200);
        self.allocator.free(pbsz.text);
        const prot = if (opts.protPrivate) "PROT P" else "PROT C";
        const pr = try self.expectCode(prot, 200, 200);
        self.allocator.free(pr.text);
        self.protPrivate = opts.protPrivate;
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Connection) void {
        if (self.tlsClient) |*owner| {
            owner.deinit();
            self.tlsClient = null;
        }
        if (self.ctrlTls) |box| {
            // The plaintext `ctrl` value was moved into the box on
            // upgrade; the connection teardown closes it exactly once.
            box.conn.deinit();
            self.allocator.destroy(box);
            self.ctrlTls = null;
        } else {
            self.ctrl.close();
        }
        self.readBuf.deinit(self.allocator);
        self.lastListing.deinit(self.allocator);
        if (self.ownsIo) {
            if (comptime builtin.cpu.arch != .wasm32) {
                if (self.ioThreaded) |t| {
                    t.deinit();
                    self.allocator.destroy(t);
                }
            }
        }
    }

    fn ctrlWrite(self: *Connection, bytes: []const u8) FtpError!void {
        if (self.ctrlTls) |box| {
            box.conn.writeAll(bytes) catch |err| switch (err) {
                error.OutOfMemory => return FtpError.OutOfMemory,
                else => return FtpError.WriteFailed,
            };
            return;
        }
        self.ctrl.writeAll(bytes) catch return FtpError.WriteFailed;
    }

    fn ctrlRead(self: *Connection, buf: []u8) FtpError!usize {
        if (self.ctrlTls) |box| {
            return box.conn.read(buf) catch |err| switch (err) {
                error.OutOfMemory => return FtpError.OutOfMemory,
                else => return FtpError.ReadFailed,
            };
        }
        return self.ctrl.read(buf) catch return FtpError.ReadFailed;
    }

    fn sendLine(self: *Connection, line: []const u8) FtpError!void {
        // FTP commands are line-delimited; reject CR/LF so arguments cannot
        // inject a second command into the control connection (RFC 959).
        if (!validCommandLine(line)) return FtpError.ProtocolError;
        try self.ctrlWrite(line);
        try self.ctrlWrite("\r\n");
    }

    /// Reads one complete reply into owned memory (caller frees `text`).
    fn readReply(self: *Connection) FtpError!Reply {
        var buf: [1024]u8 = undefined;
        var pos: usize = 0;

        while (true) {
            if (parseReplyAt(self.readBuf.items, pos)) |parsed| {
                const consumed = parsed.consumed;
                const text = self.allocator.dupe(u8, parsed.reply.text) catch return FtpError.OutOfMemory;
                const code = parsed.reply.code;
                // Shift remaining unconsumed bytes
                const remaining = self.readBuf.items.len - (pos + consumed);
                if (remaining > 0) {
                    std.mem.copyForwards(u8, self.readBuf.items[0..remaining], self.readBuf.items[pos + consumed ..]);
                    self.readBuf.items.len = remaining;
                } else {
                    self.readBuf.items.len = 0;
                }
                return .{ .code = code, .text = text };
            }

            pos = if (self.readBuf.items.len > 4) self.readBuf.items.len - 4 else 0;
            const n = try self.ctrlRead(buf[0..]);
            if (n == 0) return FtpError.UnexpectedEof;
            self.readBuf.appendSlice(self.allocator, buf[0..n]) catch return FtpError.OutOfMemory;
            if (self.readBuf.items.len > maxReplyBytes) return FtpError.ReplyTooLarge;
        }
    }

    fn command(self: *Connection, cmd: []const u8) FtpError!Reply {
        try self.sendLine(cmd);
        return self.readReply();
    }

    fn expectCode(self: *Connection, cmd: []const u8, codeLo: u16, codeHi: u16) FtpError!Reply {
        const r = try self.command(cmd);
        if (r.code < codeLo or r.code > codeHi) {
            self.allocator.free(r.text);
            return FtpError.ProtocolError;
        }
        return r;
    }

    /// Authenticates with `user` and `password` over the control connection.
    pub fn login(self: *Connection, user: []const u8, password: []const u8) FtpError!void {
        var buf: [512]u8 = undefined;
        const userCmd = std.fmt.bufPrint(&buf, "USER {s}", .{user}) catch return FtpError.WriteFailed;
        const r1 = try self.command(userCmd);
        defer self.allocator.free(r1.text);
        switch (r1.code) {
            230 => {},
            331 => {
                var pbuf: [512]u8 = undefined;
                defer std.crypto.secureZero(u8, &pbuf);
                const passCmd = std.fmt.bufPrint(&pbuf, "PASS {s}", .{password}) catch return FtpError.WriteFailed;
                const r2 = try self.expectCode(passCmd, 200, 299);
                self.allocator.free(r2.text);
            },
            else => {
                return FtpError.ProtocolError;
            },
        }
        const t = try self.expectCode("TYPE I", 200, 299);
        self.allocator.free(t.text);
    }

    /// Sends QUIT and closes the FTP control connection.
    pub fn quit(self: *Connection) void {
        _ = self.sendLine("QUIT") catch {};
    }

    /// Queries current working directory (RFC 959 PWD).
    /// The returned slice is managed internally by the Connection and remains valid
    /// until the next call to `pwd()` or `client.deinit()`.
    /// Caller does NOT need to free it.
    pub fn pwd(self: *Connection) FtpError![]const u8 {
        const r = try self.expectCode("PWD", 257, 257);
        defer self.allocator.free(r.text);
        var dir: []const u8 = "";
        // Reply format: 257 "/path/name" ...
        if (std.mem.indexOfScalar(u8, r.text, '"')) |firstQuote| {
            if (std.mem.indexOfScalarPos(u8, r.text, firstQuote + 1, '"')) |secondQuote| {
                dir = r.text[firstQuote + 1 .. secondQuote];
            } else {
                dir = std.mem.trim(u8, r.text[3..], " \r\n");
            }
        } else {
            // Fallback: trim code and return text
            dir = std.mem.trim(u8, r.text[3..], " \r\n");
        }
        if (dir.len > self.lastPwdBuf.len) return FtpError.ProtocolError;
        @memcpy(self.lastPwdBuf[0..dir.len], dir);
        self.lastPwdLen = dir.len;
        return self.lastPwdBuf[0..self.lastPwdLen];
    }

    /// Queries current working directory and returns an owned allocation.
    /// Caller owns the returned slice and must free it with `self.allocator.free(slice)`.
    pub fn pwdAlloc(self: *Connection) FtpError![]u8 {
        const p = try self.pwd();
        return self.allocator.dupe(u8, p) catch FtpError.OutOfMemory;
    }

    /// Changes the remote working directory to `path`.
    pub fn cwd(self: *Connection, path: []const u8) FtpError!void {
        var buf: [1024]u8 = undefined;
        const cmd = std.fmt.bufPrint(&buf, "CWD {s}", .{path}) catch return FtpError.WriteFailed;
        const r = try self.expectCode(cmd, 250, 250);
        self.allocator.free(r.text);
    }

    /// Creates the remote directory at `path`.
    pub fn mkd(self: *Connection, path: []const u8) FtpError!void {
        var buf: [1024]u8 = undefined;
        const cmd = std.fmt.bufPrint(&buf, "MKD {s}", .{path}) catch return FtpError.WriteFailed;
        const r = try self.expectCode(cmd, 257, 257);
        self.allocator.free(r.text);
    }

    /// Deletes the remote file at `path`.
    pub fn dele(self: *Connection, path: []const u8) FtpError!void {
        var buf: [1024]u8 = undefined;
        const cmd = std.fmt.bufPrint(&buf, "DELE {s}", .{path}) catch return FtpError.WriteFailed;
        const r = try self.expectCode(cmd, 250, 250);
        self.allocator.free(r.text);
    }

    /// Renames `from` to `to` using FTP `RNFR` followed by `RNTO` (RFC 959).
    pub fn rename(self: *Connection, from: []const u8, to: []const u8) FtpError!void {
        var buf: [1024]u8 = undefined;
        const rnfr = std.fmt.bufPrint(&buf, "RNFR {s}", .{from}) catch return FtpError.WriteFailed;
        const r1 = try self.expectCode(rnfr, 350, 350);
        self.allocator.free(r1.text);
        const rnto = std.fmt.bufPrint(&buf, "RNTO {s}", .{to}) catch return FtpError.WriteFailed;
        const r2 = try self.expectCode(rnto, 250, 250);
        self.allocator.free(r2.text);
    }

    /// Returns the size.
    pub fn size(self: *Connection, path: []const u8) FtpError!u64 {
        var buf: [1024]u8 = undefined;
        const cmd = std.fmt.bufPrint(&buf, "SIZE {s}", .{path}) catch return FtpError.WriteFailed;
        const r = try self.expectCode(cmd, 213, 213);
        defer self.allocator.free(r.text);
        const lineEnd = std.mem.indexOf(u8, r.text, "\r\n") orelse r.text.len;
        return std.fmt.parseInt(u64, std.mem.trim(u8, r.text[3..lineEnd], " "), 10) catch FtpError.MalformedReply;
    }

    /// Closes a data connection, freeing the TLS box when present.
    /// For TLS data the socket close ends the transfer; the final 226
    /// reply is then read on the (already secured) control connection.
    fn dataClose(self: *Connection, dc: DataConn) void {
        switch (dc) {
            .plain => |s| s.close(),
            .tls => |box| {
                box.conn.deinit();
                self.allocator.destroy(box);
            },
        }
    }

    /// Opens the TCP leg of a passive data connection. The TLS upgrade
    /// (if any) happens later via `wrapData`, only after the server has
    /// accepted the transfer command: handshaking first would deadlock,
    /// because the server only accepts the data connection once the
    /// transfer command arrives on the control channel.
    fn openDataTcp(self: *Connection) FtpError!tcp.Socket {
        if (self.activeMode) {
            var listener = tcp.Listener.bind(self.io, 0) catch return FtpError.ConnectFailed;
            defer listener.close(self.io);
            var portBuf: [64]u8 = undefined;
            const ipStr = if (self.activeIpLen > 0) self.activeIp[0..self.activeIpLen] else "127.0.0.1";
            const portCmd = try formatPortCommand(&portBuf, ipStr, listener.localPort());
            const reply = try self.expectCode(portCmd, 200, 200);
            self.allocator.free(reply.text);
            var sock = listener.accept(self.io) catch return FtpError.ConnectFailed;
            if (self.timeoutMs > 0) {
                sock.setReadInactivityTimeoutMs(self.timeoutMs);
                sock.setWriteInactivityTimeoutMs(self.timeoutMs);
            }
            return sock;
        }

        const epsv = self.command("EPSV") catch return FtpError.ProtocolError;
        if (epsv.code == 229) {
            defer self.allocator.free(epsv.text);
            if (parseEpsv(epsv.text)) |port|
                return self.dataTo(port);
            return FtpError.MalformedPasv;
        }
        self.allocator.free(epsv.text);

        const pasv = try self.expectCode("PASV", 227, 227);
        defer self.allocator.free(pasv.text);
        const p = parsePasv(pasv.text) orelse return FtpError.MalformedPasv;
        // Connect to the control host rather than the untrusted PASV IP to
        // prevent FTP bounce / SSRF redirection to arbitrary addresses.
        return self.dataTo(p.port);
    }

    /// TLS-wraps a connected data socket when `PROT P` was negotiated.
    /// FTP data protection reuses the control channel's trust policy and
    /// host identity (RFC 4217 Section 10): same SNI/hostname.
    /// Always takes ownership of `plain` (marking the caller's copy closed).
    fn wrapData(self: *Connection, plain: *tcp.Socket) FtpError!DataConn {
        if (self.ctrlTls == null or !self.protPrivate) {
            const out = plain.*;
            plain.closeFlag.store(true, .release);
            return .{ .plain = out };
        }

        const owner = &(self.tlsClient orelse {
            plain.close();
            return FtpError.ProtocolError;
        });
        const box = self.allocator.create(DataTls) catch {
            plain.close();
            return FtpError.OutOfMemory;
        };
        errdefer self.allocator.destroy(box);
        box.socket = plain.*;
        plain.closeFlag.store(true, .release);
        box.conn = owner.connect(&box.socket, self.hostCopy[0..self.hostLen], .{}) catch |err| {
            box.socket.close();
            return mapTlsHandshakeErr(err);
        };
        return .{ .tls = box };
    }

    fn dataTo(self: *Connection, port: u16) FtpError!tcp.Socket {
        const host = self.hostCopy[0..self.hostLen];
        if (addressMod.Address.parseIp(host)) |addr| {
            var a = addr;
            a.port = port;
            var sock = tcp.connectAddress(self.ctrl.io, &a) catch return FtpError.ConnectFailed;
            if (self.timeoutMs > 0) {
                sock.setReadInactivityTimeoutMs(self.timeoutMs);
                sock.setWriteInactivityTimeoutMs(self.timeoutMs);
            }
            return sock;
        } else |_| {
            const resolver = netResolve.Resolver.init(self.allocator, self.ctrl.io, .{});
            if (resolver.lookup(host, .{ .port = port })) |addrs| {
                defer self.allocator.free(addrs);
                for (addrs) |*addr| {
                    if (tcp.connectAddress(self.ctrl.io, addr)) |s| {
                        var sock = s;
                        if (self.timeoutMs > 0) {
                            sock.setReadInactivityTimeoutMs(self.timeoutMs);
                            sock.setWriteInactivityTimeoutMs(self.timeoutMs);
                        }
                        return sock;
                    } else |_| {}
                }
            } else |_| {}
        }
        return FtpError.ConnectFailed;
    }

    fn dataToPasv(self: *Connection, ip: [4]u8, port: u16) FtpError!tcp.Socket {
        var text: [15]u8 = undefined;
        const host = std.fmt.bufPrint(&text, "{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }) catch return FtpError.MalformedPasv;
        var addr = addressMod.Address.parseIp(host) catch return FtpError.MalformedPasv;
        addr.port = port;
        var sock = tcp.connectAddress(self.ctrl.io, &addr) catch return FtpError.ConnectFailed;
        if (self.timeoutMs > 0) {
            sock.setReadInactivityTimeoutMs(self.timeoutMs);
            sock.setWriteInactivityTimeoutMs(self.timeoutMs);
        }
        return sock;
    }

    /// Downloads `path`, streaming each chunk to `sink(dataChunk)` until EOF.
    pub fn download(
        self: *Connection,
        path: []const u8,
        ctx: anytype,
        comptime sink: fn (@TypeOf(ctx), data: []const u8) FtpError!void,
    ) FtpError!void {
        var buf: [1024]u8 = undefined;
        const pre = std.fmt.bufPrint(&buf, "RETR {s}", .{path}) catch return FtpError.WriteFailed;
        var dataSock = try self.openDataTcp();
        // Safety net for the pre-wrap window only: `wrapData` consumes
        // the socket on success and closes it on failure, so any later
        // fire of this errdefer hits the idempotent `close()` no-op.
        errdefer dataSock.close();
        const r = try self.command(pre);
        defer self.allocator.free(r.text);
        if (r.code != 150 and r.code != 125) return FtpError.ProtocolError;
        // The server has now accepted: safe to TLS-wrap the data leg.
        var data = try self.wrapData(&dataSock);
        errdefer self.dataClose(data);

        var chunk: [16384]u8 = undefined;
        while (true) {
            const n = try data.read(chunk[0..]);
            if (n == 0) break;
            try sink(ctx, chunk[0..n]);
        }

        self.dataClose(data); // Signal completion before reading final reply

        const done = try self.readReply();
        defer self.allocator.free(done.text);
        if (done.code != 226 and done.code != 250) return FtpError.ProtocolError;
    }

    /// Uploads `source` chunks via `fill(ctx) ?[]const u8` (null ends upload).
    pub fn upload(
        self: *Connection,
        path: []const u8,
        ctx: anytype,
        comptime fill: fn (@TypeOf(ctx)) FtpError!?[]const u8,
    ) FtpError!void {
        var buf: [1024]u8 = undefined;
        const pre = std.fmt.bufPrint(&buf, "STOR {s}", .{path}) catch return FtpError.WriteFailed;
        var dataSock = try self.openDataTcp();
        // Pre-wrap safety net only; see download().
        errdefer dataSock.close();
        const r = try self.command(pre);
        defer self.allocator.free(r.text);
        if (r.code != 150 and r.code != 125) return FtpError.ProtocolError;
        var data = try self.wrapData(&dataSock);
        errdefer self.dataClose(data);

        while (try fill(ctx)) |slice| {
            try data.writeAll(slice);
        }
        self.dataClose(data); // signal EOF to the server

        const done = try self.readReply();
        defer self.allocator.free(done.text);
        if (done.code != 226 and done.code != 250) return FtpError.ProtocolError;
    }

    /// Returns a directory listing (raw LIST output).
    /// The returned slice is managed internally by the Connection and remains valid
    /// until the next call to `list()` or `client.deinit()`.
    /// Caller does NOT need to free it.
    pub fn list(self: *Connection, path: []const u8) FtpError![]const u8 {
        self.lastListing.clearRetainingCapacity();

        var dataSock = self.openDataTcp() catch |err| switch (err) {
            // Preserve precise failures; only transport dial problems
            // become ConnectFailed.
            error.ConnectFailed => return FtpError.ConnectFailed,
            else => return err,
        };
        // Pre-wrap safety net only; see download().
        errdefer dataSock.close();

        var buf: [1024]u8 = undefined;
        const pre = if (path.len == 0) "LIST" else std.fmt.bufPrint(&buf, "LIST {s}", .{path}) catch return FtpError.WriteFailed;
        const r = try self.command(pre);
        defer self.allocator.free(r.text);
        if (r.code != 150 and r.code != 125) return FtpError.ProtocolError;
        var data = try self.wrapData(&dataSock);
        errdefer self.dataClose(data);

        var chunk: [8192]u8 = undefined;
        while (true) {
            const n = try data.read(chunk[0..]);
            if (n == 0) break;
            self.lastListing.appendSlice(self.allocator, chunk[0..n]) catch return FtpError.OutOfMemory;
        }

        self.dataClose(data); // Close data connection before reading completion reply

        const done = try self.readReply();
        defer self.allocator.free(done.text);
        if (done.code != 226 and done.code != 250) return FtpError.ProtocolError;
        return self.lastListing.items;
    }

    /// Returns a directory listing as an owned slice.
    /// Caller owns the returned slice and must free it with `self.allocator.free(slice)`.
    pub fn listAlloc(self: *Connection, path: []const u8) FtpError![]u8 {
        const l = try self.list(path);
        return self.allocator.dupe(u8, l) catch FtpError.OutOfMemory;
    }
};

/// Initializes an FTP/FTPS client with `zigantic`-validated `.{}` options.
pub fn init(allocator: Allocator, io: std.Io, opts: Options) FtpError!Connection {
    return Connection.init(allocator, io, opts);
}

pub const connect = Connection.connect;

// Tests

// FTP file download wrapper

/// Validation schema for `DownloadConfig`.
const DownloadConfigSchema = z.objectOf(.{
    .host = z.withDefault(z.string(.{ .min = 1 }), "127.0.0.1"),
    .port = z.withDefault(z.integer(u16, .{ .min = 1 }), 21),
    .user = z.withDefault(z.string(.{}), "anonymous"),
    .password = z.withDefault(z.string(.{}), "anonymous@"),
    .secure = z.withDefault(z.boolean(.{}), false),
    .tlsVerify = z.withDefault(z.enumType(TlsVerifyMode, .{}), .caBundle),
    .tlsCaPem = z.optional(z.string(.{ .min = 1 })),
    .timeoutMs = z.withDefault(z.integer(u31, .{}), 30_000),
}, .{});
/// Connection settings for `httpx.client.ftp.Downloader`.
/// Passed to `init` once; the allocator and I/O engine live on that owner and are reused by every download.
pub const DownloadConfig = DownloadConfigSchema.Value;

/// Per-transfer options for `httpx.client.ftp.Downloader.download`.
pub const DownloadRequest = struct {
    /// Remote path on the server.
    remotePath: []const u8,
    /// Destination path for the downloaded file.
    destinationPath: []const u8,
    /// TLS certificate verification mode.
    verify: VerifyOptions = .{},
    progress: ProgressMode = .auto,
    existing: ExistingFilePolicy = .overwrite,
    atomic: bool = true,
    /// Optional cooperative cancellation flag.
    cancel: ?*const std.atomic.Value(bool) = null,
};

fn mapFtpError(err: anyerror) DownloadError {
    return switch (err) {
        error.OutOfMemory => DownloadError.OutOfMemory,
        error.Cancelled => DownloadError.Cancelled,
        error.Unsupported => DownloadError.Unsupported,
        error.InvalidConfig => DownloadError.InvalidConfig,
        error.ConnectFailed, error.TlsHandshakeFailed, error.CertificateUntrusted, error.CertificateHostMismatch, error.CertificateExpired => DownloadError.ConnectionFailed,
        error.ProtocolError, error.MalformedReply, error.MalformedPasv => DownloadError.ProtocolViolation,
        error.ReadFailed => DownloadError.ReadFailed,
        error.WriteFailed => DownloadError.WriteFailed,
        error.UnexpectedEof => DownloadError.UnexpectedEof,
        else => DownloadError.HttpError,
    };
}

/// Owned FTP/FTPS file downloader. Initialize once with the shared allocator and
/// `std.Io`, then call `download` for any number of files:
///
/// ```zig
/// var ftp = try httpx.client.ftp.Downloader.init(allocator, io, .{
///     .host = "ftp.example.com",
///     .user = "demo",
///     .password = "secret",
/// });
/// defer ftp.deinit();
///
/// const result = try ftp.download(.{
///     .remotePath = "/pub/archive.tar.gz",
///     .destinationPath = "downloads/archive.tar.gz",
///     .verify = .{ .minSize = 1 },
/// });
/// ```
pub const Downloader = struct {
    /// Connection/link settings given to `init`.
    pub const Config = DownloadConfig;
    /// Per-transfer options given to `download`.
    pub const Request = DownloadRequest;

    allocator: Allocator,
    io: std.Io,
    config: DownloadConfig,
    connection: Connection,

    /// Opens the control connection and logs in. The connection is reused by
    /// every subsequent `download` call.
    pub fn init(allocator: Allocator, io: std.Io, config: DownloadConfig) DownloadError!Downloader {
        var scratch: [2048]u8 = undefined;
        const issue = z.checkFirst(DownloadConfigSchema, config, &scratch, .{}) catch return DownloadError.InvalidConfig;
        if (issue != null) return DownloadError.InvalidConfig;
        var connection = Connection.init(allocator, io, .{
            .host = config.host,
            .port = config.port,
            .user = config.user,
            .password = config.password,
            .secure = config.secure,
            .tlsVerify = config.tlsVerify,
            .tlsCaPem = config.tlsCaPem,
            .timeoutMs = config.timeoutMs,
        }) catch |err| return mapFtpError(err);
        errdefer connection.deinit();
        connection.login(config.user, config.password) catch |err| return switch (err) {
            error.OutOfMemory => DownloadError.OutOfMemory,
            error.ConnectFailed => DownloadError.ConnectionFailed,
            else => DownloadError.AuthenticationFailed,
        };
        return .{
            .allocator = allocator,
            .io = io,
            .config = config,
            .connection = connection,
        };
    }

    /// Sends QUIT and releases the control and data sockets.
    pub fn deinit(self: *Downloader) void {
        self.connection.deinit();
    }

    /// Downloads one remote file with progress reporting and checksum
    /// verification. Allocator and I/O come from this owner.
    pub fn download(self: *Downloader, request: DownloadRequest) DownloadError!DownloadResult {
        const startTime = clock.monotonicMillis(self.io);
        const dest = resolveDestination(self.allocator, self.io, request.destinationPath, request.remotePath, null) catch return DownloadError.OutOfMemory;
        defer self.allocator.free(dest);

        const remoteSize = self.connection.size(request.remotePath) catch null;

        var tracker = ProgressTracker.init(self.allocator, self.io, request.remotePath, dest, .{
            .progress = request.progress,
            .verify = request.verify,
        });
        defer tracker.deinit();
        tracker.start(remoteSize);

        const tempDest = if (request.atomic)
            try std.fmt.allocPrint(self.allocator, "{s}.ftp-part", .{dest})
        else
            try self.allocator.dupe(u8, dest);
        defer self.allocator.free(tempDest);

        const fileHandle = FileOps.createTruncate(self.io, tempDest) orelse return DownloadError.FileCreateFailed;
        defer FileOps.close(self.io, fileHandle);

        var hasher = Hasher.init(request.verify);

        const Context = struct {
            /// I/O handle used for file writes.
            io: std.Io,
            hFile: FileOps.Handle,
            h: *Hasher,
            t: *ProgressTracker,
            written: u64 = 0,
            cancel: ?*const std.atomic.Value(bool),

            fn sink(ctx: *@This(), chunk: []const u8) FtpError!void {
                if (ctx.cancel) |cf| {
                    if (cf.load(.acquire)) return FtpError.Cancelled;
                }
                if (!FileOps.writeAll(ctx.io, ctx.hFile, chunk)) return FtpError.WriteFailed;
                ctx.h.update(chunk);
                ctx.written += chunk.len;
                ctx.t.update(ctx.written);
            }
        };

        var ctx = Context{
            .io = self.io,
            .hFile = fileHandle,
            .h = &hasher,
            .t = &tracker,
            .cancel = request.cancel,
        };

        self.connection.download(request.remotePath, &ctx, Context.sink) catch |err| {
            tracker.fail();
            if (request.atomic) _ = FileOps.deleteFile(self.io, tempDest);
            return mapFtpError(err);
        };

        hasher.verify(request.verify) catch |err| {
            tracker.fail();
            if (request.atomic) _ = FileOps.deleteFile(self.io, tempDest);
            return err;
        };

        tracker.finish();

        if (request.atomic) {
            if (!FileOps.renameFile(self.io, tempDest, dest)) return DownloadError.FileRenameFailed;
        }

        return .{
            .destination = dest,
            .downloadedBytes = ctx.written,
            .totalBytes = remoteSize,
            .elapsedMs = @intCast(clock.monotonicMillis(self.io) - startTime),
            .statusCode = 226,
            .verified = true,
            .sha256Hex = hasher.finalSha256Hex(),
        };
    }
};

test "parses single-line replies" {
    const parsed = parseReplyAt("220 welcome\r\n", 0).?;
    try std.testing.expectEqual(@as(u16, 220), parsed.reply.code);
    try std.testing.expectEqual(@as(usize, 13), parsed.consumed);
}

test "reply parser rejects an out-of-range cursor" {
    try std.testing.expect(parseReplyAt("220 ok\r\n", 100) == null);
}

test "ftp command line validation rejects injection and oversized input" {
    try std.testing.expect(validCommandLine("USER anonymous"));
    try std.testing.expect(!validCommandLine("USER guest\r\nQUIT"));
    try std.testing.expect(!validCommandLine("USER guest\x00QUIT"));
    const oversized = (@as([(maxCommandBytes + 1)]u8, @splat('x')));
    try std.testing.expect(!validCommandLine(&oversized));
}

test "parses multiline replies across chunk boundaries" {
    const raw = "331- need password\r\n" ++
        " some hint\r\n" ++
        "331 ok go\r\nNEXT";
    const parsed = parseReplyAt(raw, 0).?;
    try std.testing.expectEqual(@as(u16, 331), parsed.reply.code);
    try std.testing.expect(std.mem.startsWith(u8, parsed.reply.text, "331-"));
    try std.testing.expect(std.mem.endsWith(u8, parsed.reply.text, "331 ok go\r\n"));

    // Incomplete input -> null (needs more bytes).
    try std.testing.expect(parseReplyAt(raw[0 .. raw.len - 6], 0) == null);
}

test "pasv address extraction" {
    const p = parsePasv("227 Entering Passive Mode (127,0,0,1,200,35)").?;
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, p.ip);
    try std.testing.expectEqual(@as(u16, 200 * 256 + 35), p.port);
    try std.testing.expect(parsePasv("225 no parens here") == null);
    try std.testing.expect(parsePasv("227 (1,2,3)") == null); // too few
    try std.testing.expect(parsePasv("227 (127,0,0,1,0,0)") == null); // zero port
}

test "epsv port extraction" {
    try std.testing.expectEqual(@as(u16, 51234), parseEpsv("229 Entering Extended Passive Mode (|||51234|)").?);
    try std.testing.expectEqual(@as(u16, 1234), parseEpsv("229 Entering Extended Passive Mode (|2|1234|)").?);
    try std.testing.expect(parseEpsv("229 bad (||||)") == null);
    try std.testing.expect(parseEpsv("229 zero (|||0|)") == null);
}

test "formatPortCommand formats RFC 959 Active FTP PORT parameters" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("PORT 127,0,0,1,195,80", try formatPortCommand(&buf, "127.0.0.1", 50000));
    try std.testing.expectError(FtpError.InvalidConfig, formatPortCommand(&buf, "127.0.0.1", 0));
    try std.testing.expectError(FtpError.InvalidConfig, formatPortCommand(&buf, "::1", 50000));
}

test "ftp client validates zigantic options with InvalidConfig" {
    const a = std.testing.allocator;
    try std.testing.expectError(FtpError.InvalidConfig, Connection.init(a, std.testing.io, .{ .host = "" }));
    try std.testing.expectError(FtpError.InvalidConfig, Connection.init(a, std.testing.io, .{ .host = "127.0.0.1", .port = 0 }));
}

const ftpsTestCertPem = @embedFile("../protocols/tls/testdata/localhostCert.pem");
const ftpsTestKeyPem = @embedFile("../protocols/tls/testdata/localhostKey.pem");

const FtpsTestState = struct {
    stored: [1024]u8 = undefined,
    /// Stored length. Defaults to `0`.
    storedLen: usize = 0,

    fn authenticate(_: ?*anyopaque, _: []const u8, _: []const u8) bool {
        return true;
    }
    fn list(_: ?*anyopaque, _: []const u8) []const u8 {
        return "-rw-r--r-- 1 owner group 11 Jan 01 2025 hello.txt\r\n";
    }
    fn retrieve(_: ?*anyopaque, _: []const u8) []const u8 {
        return "hello-ftps\n";
    }
    fn store(ctx: ?*anyopaque, _: []const u8, data: []const u8) bool {
        const st: *FtpsTestState = @ptrCast(@alignCast(ctx.?));
        st.storedLen = @min(data.len, st.stored.len);
        @memcpy(st.stored[0..st.storedLen], data[0..st.storedLen]);
        return true;
    }
    fn size(_: ?*anyopaque, _: []const u8) ?u64 {
        return 11;
    }
};

const FtpsUploader = struct {
    data: []const u8,
    off: usize = 0,
    fn fill(self: *@This()) FtpError!?[]const u8 {
        if (self.off >= self.data.len) return null;
        const chunk = self.data[self.off..];
        self.off = self.data.len;
        return chunk;
    }
};

const FtpsDownloader = struct {
    buf: [1024]u8 = undefined,
    len: usize = 0,
    fn sink(self: *@This(), chunk: []const u8) FtpError!void {
        if (self.len + chunk.len > self.buf.len) return FtpError.ProtocolError;
        @memcpy(self.buf[self.len..][0..chunk.len], chunk);
        self.len += chunk.len;
    }
};

test "ftps loopback login/list/upload/download over AUTH TLS and PROT P" {
    if (builtin.single_threaded) return;
    const ftpServerMod = @import("../server/ftp.zig");
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var state = FtpsTestState{};
    var srv = try ftpServerMod.Service.init(a, ctx.io, .{
        .port = 0,
        .certChainPem = ftpsTestCertPem,
        .privateKeyPem = ftpsTestKeyPem,
        .callbacks = .{
            .context = &state,
            .authenticate = FtpsTestState.authenticate,
            .list = FtpsTestState.list,
            .retrieve = FtpsTestState.retrieve,
            .store = FtpsTestState.store,
            .size = FtpsTestState.size,
        },
    });
    defer srv.deinit();
    const port = srv.localPort();

    const Runner = struct {
        fn run(s: *ftpServerMod.Service) void {
            s.run(1) catch {};
        }
    };
    const th = try std.Thread.spawn(.{}, Runner.run, .{&srv});

    var client = try Connection.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = port,
        .secure = true,
        .tlsCaPem = ftpsTestCertPem,
    });
    defer client.deinit();
    try std.testing.expect(client.ctrlTls != null);
    try std.testing.expect(client.protPrivate);

    try client.login("user", "pass");
    const listing = try client.list("");
    try std.testing.expect(std.mem.indexOf(u8, listing, "hello.txt") != null);

    var up = FtpsUploader{ .data = "ftps-secret-bytes" };
    try client.upload("up.bin", &up, FtpsUploader.fill);
    try std.testing.expectEqualStrings("ftps-secret-bytes", state.stored[0..state.storedLen]);

    var down = FtpsDownloader{};
    try client.download("hello.txt", &down, FtpsDownloader.sink);
    try std.testing.expectEqualStrings("hello-ftps\n", down.buf[0..down.len]);

    client.quit();
    th.join();
}

test "ftps fails closed against a plaintext server" {
    if (builtin.single_threaded) return;
    const ftpServerMod = @import("../server/ftp.zig");
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try ftpServerMod.Service.init(a, ctx.io, .{ .port = 0 });
    defer srv.deinit();
    const port = srv.localPort();

    const Runner = struct {
        fn run(s: *ftpServerMod.Service) void {
            s.run(1) catch {};
        }
    };
    const th = try std.Thread.spawn(.{}, Runner.run, .{&srv});

    // AUTH TLS is refused (502) so the client must fail loudly and never
    // send credentials in the clear.
    const res = Connection.init(a, ctx.io, .{ .host = "127.0.0.1", .port = port, .secure = true });
    try std.testing.expectError(FtpError.ProtocolError, res);
    th.join();
}

test "ftp autoLogin authenticates during init" {
    if (builtin.single_threaded) return;
    const ftpServerMod = @import("../server/ftp.zig");
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try ftpServerMod.Service.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .user = "demo",
        .password = "secret",
    });
    defer srv.deinit();

    const Runner = struct {
        fn run(s: *ftpServerMod.Service) void {
            s.run(1) catch {};
        }
    };
    const th = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer th.join();

    var client = try init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = srv.localPort(),
        .user = "demo",
        .password = "secret",
        .autoLogin = true,
    });
    defer client.deinit();
    const cur = try client.pwd();
    try std.testing.expectEqualStrings("/", cur);
    client.quit();
}
