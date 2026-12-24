//! Unix domain sockets (AF_UNIX) built on `std.Io.net.UnixAddress`.
//!
//! Provides local IPC stream client (`Socket`) and server (`Listener`) with
//! explicit `std.Io` propagation and deterministic cleanup.

const std = @import("std");
const builtin = @import("builtin");
const net = std.Io.net;

/// Errors returned by Unix domain socket operations.
pub const Error = error{
    PathTooLong,
    ConnectFailed,
    BindFailed,
    AcceptFailed,
    ReadFailed,
    WriteFailed,
    Unsupported,
};

/// Connected Unix domain stream socket.
pub const Socket = struct {
    stream: net.Stream,
    io: std.Io,

    /// Connects to a listening Unix domain socket at `path`.
    pub fn connect(io: std.Io, path: []const u8) Error!Socket {
        if (comptime !net.has_unix_sockets) return Error.Unsupported;
        const addr = net.UnixAddress.init(path) catch return Error.PathTooLong;
        const stream = addr.connect(io) catch return Error.ConnectFailed;
        return .{ .stream = stream, .io = io };
    }

    /// Closes the socket.
    pub fn close(self: *Socket) void {
        self.stream.close(self.io);
    }

    /// Reads up to `buf.len` bytes; returns `0` on EOF.
    pub fn read(self: *Socket, buf: []u8) Error!usize {
        if (buf.len == 0) return 0;
        var data: [1][]u8 = .{buf};
        const res = self.io.operate(.{ .net_read = .{
            .socket_handle = self.stream.socket.handle,
            .data = &data,
        } }) catch return Error.ReadFailed;
        const rr = res.net_read catch return Error.ReadFailed;
        return rr.data_len;
    }

    /// Writes all bytes in `bytes` to the socket.
    pub fn writeAll(self: *Socket, bytes: []const u8) Error!void {
        var sent: usize = 0;
        while (sent < bytes.len) {
            const chunk = bytes[sent..@min(bytes.len, sent + 65536)];
            const res = self.io.operate(.{ .net_write = .{
                .socket_handle = self.stream.socket.handle,
                .data = &.{chunk},
            } }) catch return Error.WriteFailed;
            const n = res.net_write catch return Error.WriteFailed;
            if (n == 0) return Error.WriteFailed;
            sent += n;
        }
    }
};

/// Listening Unix domain stream socket.
pub const Listener = struct {
    server: net.Server,
    io: std.Io,

    /// Binds and listens on Unix domain socket `path`.
    pub fn bind(io: std.Io, path: []const u8) Error!Listener {
        if (comptime !net.has_unix_sockets) return Error.Unsupported;
        const addr = net.UnixAddress.init(path) catch return Error.PathTooLong;
        const server = addr.listen(io, .{}) catch return Error.BindFailed;
        return .{ .server = server, .io = io };
    }

    /// Accepts the next incoming Unix domain socket connection.
    pub fn accept(self: *Listener) Error!Socket {
        const stream = self.server.accept(self.io) catch return Error.AcceptFailed;
        return .{ .stream = stream, .io = self.io };
    }

    /// Closes the listener socket.
    pub fn close(self: *Listener) void {
        self.server.deinit(self.io);
    }
};

test "UnixAddress path validation rejects overly long socket paths" {
    if (comptime !net.has_unix_sockets) return;
    const io = std.Io.Threaded.global_single_threaded.io();
    const tooLong: [net.UnixAddress.max_len + 1]u8 = @splat('a');
    try std.testing.expectError(Error.PathTooLong, Listener.bind(io, &tooLong));
    try std.testing.expectError(Error.PathTooLong, Socket.connect(io, &tooLong));
}
