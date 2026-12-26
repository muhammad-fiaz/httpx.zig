//! NSS `SSLKEYLOGFILE` key logging for TLS 1.2 and TLS 1.3 debugging (Wireshark).
//!
//! Disabled by default. When configured via `keyLogFile` or `keyLogCallback`,
//! emits standard NSS key log lines:
//!   `<LABEL> <64-hex-client-random> <hex-secret>\n`

const std = @import("std");
const builtin = @import("builtin");
const sync = @import("../../../common/root.zig").sync;

var fileMutex: sync.Spinlock = .{};

/// Standard NSS SSLKEYLOGFILE labels for TLS 1.2 and TLS 1.3.
pub const Label = enum {
    CLIENT_RANDOM,
    CLIENT_EARLY_TRAFFIC_SECRET,
    CLIENT_HANDSHAKE_TRAFFIC_SECRET,
    SERVER_HANDSHAKE_TRAFFIC_SECRET,
    CLIENT_TRAFFIC_SECRET_0,
    SERVER_TRAFFIC_SECRET_0,
    EXPORTER_SECRET,

    pub fn name(self: Label) []const u8 {
        return switch (self) {
            .CLIENT_RANDOM => "CLIENT_RANDOM",
            .CLIENT_EARLY_TRAFFIC_SECRET => "CLIENT_EARLY_TRAFFIC_SECRET",
            .CLIENT_HANDSHAKE_TRAFFIC_SECRET => "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            .SERVER_HANDSHAKE_TRAFFIC_SECRET => "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            .CLIENT_TRAFFIC_SECRET_0 => "CLIENT_TRAFFIC_SECRET_0",
            .SERVER_TRAFFIC_SECRET_0 => "SERVER_TRAFFIC_SECRET_0",
            .EXPORTER_SECRET => "EXPORTER_SECRET",
        };
    }
};

/// Callback receiving formatted `SSLKEYLOGFILE` lines (including trailing `\n`).
pub const KeyLogCallback = struct {
    ctx: ?*anyopaque = null,
    write: *const fn (?*anyopaque, []const u8) void,
};

const hexChars = "0123456789abcdef";

fn encodeHex(dst: []u8, src: []const u8) void {
    for (src, 0..) |b, i| {
        dst[i * 2] = hexChars[b >> 4];
        dst[i * 2 + 1] = hexChars[b & 0x0f];
    }
}

/// Formats one NSS SSLKEYLOGFILE line into `buf` and returns the written slice.
pub fn formatLine(buf: []u8, label: Label, clientRandom: [32]u8, secret: []const u8) error{NoSpaceLeft}![]const u8 {
    const lbl = label.name();
    const needed = lbl.len + 1 + 64 + 1 + secret.len * 2 + 1;
    if (buf.len < needed) return error.NoSpaceLeft;
    var pos: usize = 0;
    @memcpy(buf[pos..][0..lbl.len], lbl);
    pos += lbl.len;
    buf[pos] = ' ';
    pos += 1;
    encodeHex(buf[pos..][0..64], &clientRandom);
    pos += 64;
    buf[pos] = ' ';
    pos += 1;
    encodeHex(buf[pos..][0 .. secret.len * 2], secret);
    pos += secret.len * 2;
    buf[pos] = '\n';
    pos += 1;
    return buf[0..pos];
}

/// Emits one NSS key log line to `cb` and/or appends it to `filePath`.
/// Best-effort on file I/O errors so debugging hooks never break a handshake.
pub fn emit(
    io: std.Io,
    filePath: ?[]const u8,
    cb: ?KeyLogCallback,
    label: Label,
    clientRandom: [32]u8,
    secret: []const u8,
) void {
    if (filePath == null and cb == null) return;
    var lineBuf: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &lineBuf);
    const line = formatLine(&lineBuf, label, clientRandom, secret) catch return;
    if (cb) |callback| {
        callback.write(callback.ctx, line);
    }
    if (filePath) |path| {
        if (comptime builtin.cpu.arch == .wasm32 or builtin.cpu.arch == .wasm64) return;
        const perms: std.Io.File.Permissions = if (comptime builtin.os.tag != .windows and std.posix.mode_t != u0)
            std.Io.File.Permissions.fromMode(0o600)
        else
            .default_file;
        fileMutex.lock();
        defer fileMutex.unlock();
        const file = std.Io.Dir.cwd().createFile(io, path, .{
            .read = true,
            .truncate = false,
            .lock = .exclusive,
            .permissions = perms,
        }) catch return;
        defer file.close(io);
        const end = file.length(io) catch return;
        file.writePositionalAll(io, line, end) catch {};
    }
}

test "SSLKEYLOGFILE line formatting matches NSS format" {
    var buf: [256]u8 = undefined;
    const rand: [32]u8 = @splat(0xab);
    const sec: [32]u8 = @splat(0x01);
    const line = try formatLine(&buf, .CLIENT_HANDSHAKE_TRAFFIC_SECRET, rand, &sec);
    try std.testing.expect(std.mem.startsWith(u8, line, "CLIENT_HANDSHAKE_TRAFFIC_SECRET "));
    try std.testing.expect(std.mem.endsWith(u8, line, "\n"));
    try std.testing.expectEqual(@as(usize, "CLIENT_HANDSHAKE_TRAFFIC_SECRET".len + 1 + 64 + 1 + 64 + 1), line.len);
}

test "KeyLogCallback receives formatted lines" {
    const Capture = struct {
        buf: [256]u8 = undefined,
        len: usize = 0,
        fn onWrite(ctx: ?*anyopaque, line: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            @memcpy(self.buf[self.len..][0..line.len], line);
            self.len += line.len;
        }
    };
    var cap: Capture = .{};
    const io = std.Io.Threaded.global_single_threaded.io();
    const rand: [32]u8 = @splat(0x12);
    const master: [48]u8 = @splat(0x34);
    emit(io, null, .{ .ctx = &cap, .write = Capture.onWrite }, .CLIENT_RANDOM, rand, &master);
    const got = cap.buf[0..cap.len];
    try std.testing.expect(std.mem.startsWith(u8, got, "CLIENT_RANDOM "));
    try std.testing.expectEqual(@as(usize, "CLIENT_RANDOM".len + 1 + 64 + 1 + 96 + 1), got.len);
}

test "keylog concurrent file writes produce intact lines" {
    if (builtin.single_threaded or builtin.cpu.arch == .wasm32 or builtin.cpu.arch == .wasm64) return;
    const io = std.Io.Threaded.global_single_threaded.io();
    const path = ".zig-cache/tmp-keylog-concurrent.log";
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
    defer std.Io.Dir.cwd().deleteFile(io, path) catch {};

    const Worker = struct {
        fn run(wio: std.Io, p: []const u8, id: u8) void {
            const rand: [32]u8 = @splat(id);
            const sec: [32]u8 = @splat(id ^ 0x5a);
            for (0..15) |_| {
                emit(wio, p, null, .CLIENT_TRAFFIC_SECRET_0, rand, &sec);
            }
        }
    };
    var threads: [6]std.Thread = undefined;
    for (&threads, 0..) |*th, i| {
        th.* = try std.Thread.spawn(.{}, Worker.run, .{ io, path, @as(u8, @intCast(i + 1)) });
    }
    for (&threads) |*th| th.join();

    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, std.testing.allocator, .limited(128 * 1024));
    defer std.testing.allocator.free(data);
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, data, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        try std.testing.expect(std.mem.startsWith(u8, line, "CLIENT_TRAFFIC_SECRET_0 "));
        lines += 1;
    }
    try std.testing.expectEqual(@as(usize, 6 * 15), lines);
}
