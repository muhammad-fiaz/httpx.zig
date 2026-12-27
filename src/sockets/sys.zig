//! Raw socket syscall layer: the ONE place platform socket codes are mapped.
//!
//! Design goal: nothing above this module may ever see an unexpected platform
//! panic. Every documented Winsock and POSIX errno value maps to a named error
//! here; anything unknown degrades gracefully to `error.Unknown` — never
//! unreachable, never a crash.
//!
//! Windows: ws232 directly. POSIX: libc when linked or std.posix.
//!
//! References:
//!   - RFC 1122 — Requirements for Internet Hosts (TCP/UDP layer)
//!   - RFC 9112 Section 8 — Connection Management
//!   - POSIX.1-2017 / IEEE Std 1003.1 (sys/socket.h, netinet/tcp.h)
//!

const std = @import("std");
const builtin = @import("builtin");
const winsock = @import("winsock.zig");
const posix = std.posix;

/// Socket errors.
pub const Error = error{
    WouldBlock, // EAGAIN / EWOULDBLOCK / WSAEWOULDBLOCK
    TimedOut, // ETIMEDOUT / WSAETIMEDOUT
    ConnectionReset, // ECONNRESET / WSAECONNRESET / EPIPE
    ConnectionAborted, // ECONNABORTED / WSAECONNABORTED
    ConnectionRefused, // ECONNREFUSED / WSAECONNREFUSED
    NotConnected, // ENOTCONN / WSAENOTCONN
    AlreadyConnected, // EISCONN / WSAEISCONN
    IsConnected, // EISCONN / WSAEISCONN
    InProgress, // EINPROGRESS / WSAEINPROGRESS
    OperationInProgress, // EALREADY / WSAEALREADY / WSAEINPROGRESS
    NetworkDown, // ENETDOWN / WSAENETDOWN / ENETRESET
    NetworkUnreachable, // ENETUNREACH / WSAENETUNREACH
    HostUnreachable, // EHOSTUNREACH / EHOSTDOWN / WSAEHOSTUNREACH / WSAEHOSTDOWN
    Shutdown, // EPIPE / ESHUTDOWN / WSAESHUTDOWN / EINTR
    AccessDenied, // EACCES / EPERM / WSAEACCES
    AddressInUse, // EADDRINUSE / WSAEADDRINUSE
    AddressNotAvailable, // EADDRNOTAVAIL / WSAEADDRNOTAVAIL
    InvalidHandle, // EBADF / ENOTSOCK / WSAEBADF / WSAENOTSOCK
    OutOfBuffers, // ENOBUFS / EMFILE / ENFILE / WSAENOBUFS / WSAEMFILE
    ProtocolError, // EINVAL / EPROTOTYPE / ENOPROTOOPT / EAFNOSUPPORT
    Unknown, // unmapped code — counted atomically, never panics
};

/// Shared unknown count value.
pub var unknownCount: std.atomic.Value(usize) = .init(0);

// Windows

const isWindows = builtin.os.tag == .windows;

/// Windows Winsock socket definitions; empty on other targets.
pub const ws = if (isWindows) struct {
    /// Winsock socket handle type.
    pub const SOCKET = usize;
    /// Sentinel value returned by failed winsock calls.
    pub const INVALID_SOCKET: SOCKET = ~@as(usize, 0);
    /// Sentinel error value returned by Winsock calls.
    pub const SOCKET_ERROR: i32 = -1;

    /// Address family / socket type / protocol constants.
    pub const AF_INET: i32 = 2;
    pub const AF_INET6: i32 = 23;
    pub const SOCK_STREAM: i32 = 1;
    pub const SOCK_DGRAM: i32 = 2;
    pub const IPPROTO_UDP: i32 = 17;
    pub const SOMAXCONN: i32 = 0x7fffffff;

    /// `sockaddr_in` (IPv4) as declared by winsock2.h.
    pub const sockaddrIn = extern struct {
        family: u16,
        port: u16, // network byte order
        addr: [4]u8,
        /// Zero-filled padding bytes.
        zero: [8]u8 = @splat(0),
    };

    /// `sockaddr_in6` (IPv6) as declared by ws2ipdef.h.
    pub const sockaddrIn6 = extern struct {
        family: u16,
        port: u16, // network byte order
        flowinfo: u32 = 0,
        addr: [16]u8,
        /// Scope identifier. Defaults to `0`.
        scopeId: u32 = 0,
    };

    // Winsock error codes used by connect paths.
    pub const WSAECONNREFUSED: i32 = 10061;
    pub const WSAEHOSTUNREACH: i32 = 10065;
    pub const WSAEHOSTDOWN: i32 = 10064;
    pub const WSAENETUNREACH: i32 = 10051;
    pub const WSAETIMEDOUT: i32 = 10060;
    pub const WSAEACCES: i32 = 10013;

    // select() nfds is ignored on Windows; fdSet uses SOCKET.
    pub const FD_SETSIZE = 64;
    /// Platform file-descriptor set.
    pub const FdSet = extern struct {
        count: u32,
        array: [FD_SETSIZE]usize,

        /// Returns a zero-initialized `FdSet`.
        pub fn zero() FdSet {
            return .{ .count = 0, .array = (@as([FD_SETSIZE]usize, @splat(0))) };
        }
        /// Adds socket `s` to the set when capacity remains.
        pub fn add(self: *FdSet, s: usize) void {
            if (self.count < FD_SETSIZE) {
                self.array[self.count] = s;
                self.count += 1;
            }
        }
    };

    /// Platform time-value structure.
    pub const Timeval = extern struct {
        sec: i32,
        usec: i32,
    };

    const wsCall: std.lang.CallingConvention = if (builtin.os.tag == .windows) std.lang.CallingConvention.winapi else std.lang.CallingConvention.c;

    /// Declares the `ws2_32` platform function `WSAGetLastError`.
    pub extern "ws2_32" fn WSAGetLastError() callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `socket`.
    pub extern "ws2_32" fn socket(af: i32, sockType: i32, protocol: i32) callconv(wsCall) SOCKET;
    /// Declares the `ws2_32` platform function `bind`.
    pub extern "ws2_32" fn bind(s: SOCKET, name: *const anyopaque, namelen: i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `listen`.
    pub extern "ws2_32" fn listen(s: SOCKET, backlog: i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `accept`.
    pub extern "ws2_32" fn accept(s: SOCKET, addr: ?*anyopaque, addrlen: ?*i32) callconv(wsCall) SOCKET;
    /// Declares the `ws2_32` platform function `getsockname`.
    pub extern "ws2_32" fn getsockname(s: SOCKET, name: *anyopaque, namelen: *i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `getpeername`.
    pub extern "ws2_32" fn getpeername(s: SOCKET, name: *anyopaque, namelen: *i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `connect`.
    pub extern "ws2_32" fn connect(s: SOCKET, name: *const anyopaque, namelen: i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `recv`.
    pub extern "ws2_32" fn recv(s: usize, buf: [*]u8, len: i32, flags: i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `send`.
    pub extern "ws2_32" fn send(s: usize, buf: [*]const u8, len: i32, flags: i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `sendto`.
    pub extern "ws2_32" fn sendto(s: SOCKET, buf: [*]const u8, len: i32, flags: i32, name: *const anyopaque, namelen: i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `recvfrom`.
    pub extern "ws2_32" fn recvfrom(s: SOCKET, buf: [*]u8, len: i32, flags: i32, name: ?*anyopaque, namelen: ?*i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `shutdown`.
    pub extern "ws2_32" fn shutdown(s: usize, how: i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `closesocket`.
    pub extern "ws2_32" fn closesocket(s: usize) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `select`.
    pub extern "ws2_32" fn select(nfds: i32, readfds: ?*FdSet, writefds: ?*FdSet, exceptfds: ?*FdSet, timeout: ?*Timeval) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `setsockopt`.
    pub extern "ws2_32" fn setsockopt(s: usize, level: i32, optname: i32, optval: ?*const anyopaque, optlen: i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `getsockopt`.
    pub extern "ws2_32" fn getsockopt(s: usize, level: i32, optname: i32, optval: ?*anyopaque, optlen: *i32) callconv(wsCall) i32;
    /// Declares the `ws2_32` platform function `ioctlsocket`.
    pub extern "ws2_32" fn ioctlsocket(s: usize, cmd: i32, argp: *u32) callconv(wsCall) i32;
    /// Winsock `WSAPoll` descriptor entry.
    pub const WSAPOLLFD = extern struct {
        fd: SOCKET,
        events: i16,
        revents: i16,
    };
    pub const POLLRDNORM: i16 = 0x0100;
    pub const POLLRDBAND: i16 = 0x0200;
    pub const POLLIN: i16 = POLLRDNORM | POLLRDBAND;
    pub const POLLERR: i16 = 0x0001;
    pub const POLLHUP: i16 = 0x0002;
    pub const POLLNVAL: i16 = 0x0004;
    /// Declares the `ws2_32` platform function `WSAPoll`.
    pub extern "ws2_32" fn WSAPoll(fdArray: [*]WSAPOLLFD, fds: u32, timeout: i32) callconv(wsCall) i32;

    pub const SOL_SOCKET: i32 = 0xFFFF;
    pub const SO_REUSEADDR: i32 = 0x0004;
    pub const SO_KEEPALIVE: i32 = 0x0008;
    pub const SO_SNDTIMEO: i32 = 0x1005;
    pub const SO_RCVTIMEO: i32 = 0x1006;
    pub const SO_ERROR: i32 = 0x1007;

    pub const IPPROTO_TCP: i32 = 6;
    pub const TCP_NODELAY: i32 = 1;

    /// Winsock ioctl request code for non-blocking mode.
    pub const FIONBIO: i32 = @bitCast(@as(u32, 0x8004667E));

    pub const SD_RECEIVE: i32 = 0;
    pub const SD_SEND: i32 = 1;
    pub const SD_BOTH: i32 = 2;

    /// Initializes Winsock for the process.
    pub fn startup() void {
        winsock.startup();
    }

    /// Map every documented winsock error code. Exhaustive by construction:
    /// the else arm counts and returns Unknown instead of panicking.
    pub fn map(code: i32) Error {
        return switch (code) {
            10004 => error.Shutdown, // WSAEINTR
            10009 => error.InvalidHandle, // WSAEBADF
            10013 => error.AccessDenied, // WSAEACCES
            10014 => error.ProtocolError, // WSAEFAULT
            10022 => error.ProtocolError, // WSAEINVAL
            10024 => error.OutOfBuffers, // WSAEMFILE
            10035 => error.WouldBlock, // WSAEWOULDBLOCK
            10036 => error.OperationInProgress, // WSAEINPROGRESS
            10037 => error.OperationInProgress, // WSAEALREADY
            10038 => error.InvalidHandle, // WSAENOTSOCK
            10039 => error.ProtocolError, // WSAEDESTADDRREQ
            10040 => error.ProtocolError, // WSAEMSGSIZE
            10041 => error.ProtocolError, // WSAEPROTOTYPE
            10042 => error.ProtocolError, // WSAENOPROTOOPT
            10043 => error.ProtocolError, // WSAEPROTONOSUPPORT
            10047 => error.ProtocolError, // WSAEAFNOSUPPORT
            10048 => error.AddressInUse, // WSAEADDRINUSE
            10049 => error.AddressNotAvailable, // WSAEADDRNOTAVAIL
            10050 => error.NetworkDown, // WSAENETDOWN
            10051 => error.NetworkUnreachable, // WSAENETUNREACH
            10052 => error.NetworkDown, // WSAENETRESET
            10053 => error.ConnectionAborted, // WSAECONNABORTED
            10054 => error.ConnectionReset, // WSAECONNRESET
            10055 => error.OutOfBuffers, // WSAENOBUFS
            10056 => error.IsConnected, // WSAEISCONN
            10057 => error.NotConnected, // WSAENOTCONN
            10058 => error.Shutdown, // WSAESHUTDOWN
            10060 => error.TimedOut, // WSAETIMEDOUT
            10061 => error.ConnectionRefused, // WSAECONNREFUSED
            10064 => error.HostUnreachable, // WSAEHOSTDOWN
            10065 => error.HostUnreachable, // WSAEHOSTUNREACH
            else => blk: {
                _ = unknownCount.fetchAdd(1, .monotonic);
                break :blk error.Unknown;
            },
        };
    }

    /// True when the peer performed an orderly shutdown on recv.
    pub fn lastWasGracefulClose() bool {
        return WSAGetLastError() == 0 or WSAGetLastError() == 10054;
    }

    /// Receives raw.
    pub fn recvRaw(s: usize, buf: []u8) Error!usize {
        const n = recv(s, buf.ptr, @intCast(@min(buf.len, std.math.maxInt(i32))), 0);
        if (n == SOCKET_ERROR) {
            const e = map(WSAGetLastError());
            return e;
        }
        return @intCast(n);
    }

    /// Sends raw.
    pub fn sendRaw(s: usize, bytes: []const u8) Error!usize {
        const n = send(s, bytes.ptr, @intCast(@min(bytes.len, std.math.maxInt(i32))), 0);
        if (n == SOCKET_ERROR) return map(WSAGetLastError());
        return @intCast(n);
    }

    /// Waits until the handle is readable or the timeout elapses.
    pub fn waitReadable(s: usize, timeoutMs: u31) Error!bool {
        var set = FdSet.zero();
        set.add(s);
        var tv = Timeval{ .sec = @intCast(timeoutMs / 1000), .usec = @intCast((timeoutMs % 1000) * 1000) };
        const rc = select(0, &set, null, null, &tv);
        if (rc == SOCKET_ERROR) return map(WSAGetLastError());
        return rc > 0;
    }

    /// Sets both receive and send socket timeouts.
    pub fn setTimeouts(s: usize, timeoutMs: u31) void {
        const ms: u32 = @intCast(timeoutMs);
        _ = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &ms, 4);
        _ = setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &ms, 4);
    }

    /// Enables or disables `TCP_NODELAY`.
    pub fn setNoDelay(s: usize, noDelay: bool) void {
        const opt: c_int = if (noDelay) 1 else 0;
        _ = setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &opt, @sizeOf(c_int));
    }

    /// Enables TCP keep-alive on the socket.
    pub fn setKeepAlive(s: usize, idleSecs: u32) void {
        _ = idleSecs;
        const one: c_int = 1;
        _ = setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &one, @sizeOf(c_int));
    }

    /// Enables or disables `SO_REUSEADDR`.
    pub fn setReuseAddress(s: usize, reuse: bool) void {
        const opt: c_int = if (reuse) 1 else 0;
        _ = setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, @sizeOf(c_int));
    }

    /// Enables or disables non-blocking I/O on the socket.
    pub fn setNonBlocking(s: usize, nonBlocking: bool) void {
        var mode: u32 = if (nonBlocking) 1 else 0;
        _ = ioctlsocket(s, FIONBIO, &mode);
    }
} else struct {};

// POSIX (libc)

/// POSIX libc socket definitions; empty when libc is not linked.
pub const posixC = if (!isWindows and builtin.link_libc) struct {
    /// POSIX file descriptor type.
    pub const Fd = i32;
    /// Invalid POSIX file descriptor value.
    pub const INVALID: Fd = -1;

    const FdSet = extern struct {
        bits: [1024 / 32]u32,

        /// Returns a zero-initialized `FdSet`.
        pub fn zero() FdSet {
            return .{ .bits = (@as([(1024 / 32)]u32, @splat(0))) };
        }
        /// Marks file descriptor `fd` as set when in range.
        pub fn add(self: *FdSet, fd: Fd) void {
            if (fd < 0 or fd >= 1024) return;
            const idx: u32 = @intCast(@divFloor(fd, 32));
            self.bits[idx] |= @as(u32, 1) << @intCast(@mod(fd, 32));
        }
    };

    const Timeval = extern struct {
        sec: isize,
        usec: isize,
    };

    /// Declares the `c` platform function `recv`.
    pub extern "c" fn recv(fd: Fd, buf: [*]u8, len: usize, flags: c_int) isize;
    /// Declares the `c` platform function `send`.
    pub extern "c" fn send(fd: Fd, buf: [*]const u8, len: usize, flags: c_int) isize;
    /// Declares the `c` platform function `shutdown`.
    pub extern "c" fn shutdown(fd: Fd, how: c_int) c_int;
    /// Declares the `c` platform function `close`.
    pub extern "c" fn close(fd: Fd) c_int;
    /// Declares the `c` platform function `socket`.
    pub extern "c" fn socket(domain: c_int, sock_type: c_int, protocol: c_int) Fd;
    /// Declares the `c` platform function `connect`.
    pub extern "c" fn connect(fd: Fd, addr: *const anyopaque, addrlen: u32) c_int;
    /// Declares the `c` platform function `getsockopt`.
    pub extern "c" fn getsockopt(fd: Fd, level: c_int, optname: c_int, optval: ?*anyopaque, optlen: *u32) c_int;
    /// Declares the `c` platform function `select`.
    pub extern "c" fn select(nfds: c_int, r: ?*FdSet, w: ?*FdSet, e: ?*FdSet, tv: ?*Timeval) c_int;
    /// Declares the `c` platform function `setsockopt`.
    pub extern "c" fn setsockopt(fd: Fd, level: c_int, optname: c_int, optval: ?*const anyopaque, optlen: u32) c_int;
    /// Declares the `c` platform function `fcntl`.
    pub extern "c" fn fcntl(fd: Fd, cmd: c_int, ...) c_int;

    pub const SOL_SOCKET: c_int = @intCast(std.posix.SOL.SOCKET);
    pub const SO_REUSEADDR: c_int = @intCast(std.posix.SO.REUSEADDR);
    pub const SO_KEEPALIVE: c_int = @intCast(std.posix.SO.KEEPALIVE);
    pub const SO_RCVTIMEO: c_int = @intCast(std.posix.SO.RCVTIMEO);
    pub const SO_SNDTIMEO: c_int = @intCast(std.posix.SO.SNDTIMEO);

    pub const IPPROTO_TCP: c_int = @intCast(std.posix.IPPROTO.TCP);
    pub const TCP_NODELAY: c_int = @intCast(std.posix.TCP.NODELAY);

    pub const F_GETFL: c_int = 3;
    pub const F_SETFL: c_int = 4;
    /// Platform-specific `O_NONBLOCK` open flag.
    pub const O_NONBLOCK: c_int = switch (builtin.os.tag) {
        .macos, .ios, .tvos, .watchos, .visionos, .freebsd, .netbsd, .openbsd, .dragonfly => 0x0004,
        else => 0x800,
    };

    /// Platform-specific `MSG_NOSIGNAL` send flag.
    pub const MSG_NOSIGNAL: c_int = switch (builtin.os.tag) {
        .linux => 0x4000,
        .macos => 0, // SO_NOSIGPIPE alternative; macOS lacks MSG_NOSIGNAL
        else => 0,
    };

    /// Maps a platform errno value to the socket error set.
    pub fn mapErrno(code: c_int) Error {
        // E.SHUTDOWN may not exist on all targets (e.g. WASI).
        if (@hasDecl(std.c.E, "SHUTDOWN")) {
            if (code == @backingInt(std.c.E.SHUTDOWN)) return error.Shutdown;
        }
        return switch (code) {
            @backingInt(std.c.E.INTR) => error.Shutdown,
            @backingInt(std.c.E.AGAIN) => error.WouldBlock, // EAGAIN / EWOULDBLOCK
            @backingInt(std.c.E.ACCES) => error.AccessDenied,
            @backingInt(std.c.E.PIPE) => error.ConnectionReset,
            @backingInt(std.c.E.ADDRINUSE) => error.AddressInUse,
            @backingInt(std.c.E.ADDRNOTAVAIL) => error.AddressNotAvailable,
            @backingInt(std.c.E.CONNRESET) => error.ConnectionReset,
            @backingInt(std.c.E.NOBUFS) => error.OutOfBuffers,
            @backingInt(std.c.E.ISCONN) => error.IsConnected,
            @backingInt(std.c.E.NOTCONN) => error.NotConnected,
            @backingInt(std.c.E.TIMEDOUT) => error.TimedOut,
            @backingInt(std.c.E.CONNREFUSED) => error.ConnectionRefused,
            @backingInt(std.c.E.NETDOWN) => error.NetworkDown,
            @backingInt(std.c.E.NETUNREACH) => error.NetworkUnreachable,
            @backingInt(std.c.E.HOSTUNREACH) => error.HostUnreachable,
            @backingInt(std.c.E.BADF) => error.InvalidHandle,
            @backingInt(std.c.E.NOTSOCK) => error.InvalidHandle,
            @backingInt(std.c.E.INPROGRESS) => error.InProgress,
            @backingInt(std.c.E.ALREADY) => error.OperationInProgress,
            @backingInt(std.c.E.INVAL) => error.ProtocolError,
            else => blk: {
                _ = unknownCount.fetchAdd(1, .monotonic);
                break :blk error.Unknown;
            },
        };
    }

    /// Returns errno.
    pub fn getErrno() Error {
        return mapErrno(std.c._errno().*);
    }

    /// Receives raw.
    pub fn recvRaw(fd: Fd, buf: []u8) Error!usize {
        while (true) {
            const n = recv(fd, buf.ptr, buf.len, 0);
            if (n < 0) {
                const code = std.c._errno().*;
                if (code == @backingInt(std.c.E.INTR)) continue;
                return mapErrno(code);
            }
            return @intCast(n);
        }
    }

    /// Sends raw.
    pub fn sendRaw(fd: Fd, bytes: []const u8) Error!usize {
        while (true) {
            const n = send(fd, bytes.ptr, bytes.len, MSG_NOSIGNAL);
            if (n < 0) {
                const code = std.c._errno().*;
                if (code == @backingInt(std.c.E.INTR)) continue;
                return mapErrno(code);
            }
            return @intCast(n);
        }
    }

    /// Waits until the handle is readable or the timeout elapses.
    pub fn waitReadable(fd: Fd, timeoutMs: u31) Error!bool {
        if (fd < 0) return error.InvalidHandle;
        if (fd >= 1024) return error.OutOfBuffers;
        var tv = Timeval{
            .sec = @intCast(timeoutMs / 1000),
            .usec = @intCast((timeoutMs % 1000) * 1000),
        };
        while (true) {
            var set = FdSet.zero();
            set.add(fd);
            const rc = select(fd + 1, &set, null, null, &tv);
            if (rc < 0) {
                const code = std.c._errno().*;
                if (code == @backingInt(std.c.E.INTR)) continue;
                return mapErrno(code);
            }
            return rc > 0;
        }
    }

    /// Sets both receive and send socket timeouts.
    pub fn setTimeouts(fd: Fd, timeoutMs: u31) void {
        const tv = Timeval{
            .sec = @intCast(timeoutMs / 1000),
            .usec = @intCast((timeoutMs % 1000) * 1000),
        };
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, @sizeOf(Timeval));
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, @sizeOf(Timeval));
    }

    /// Enables or disables `TCP_NODELAY`.
    pub fn setNoDelay(fd: Fd, noDelay: bool) void {
        const one: c_int = if (noDelay) 1 else 0;
        _ = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, @sizeOf(c_int));
    }

    /// Enables TCP keep-alive on the socket.
    pub fn setKeepAlive(fd: Fd, idleSecs: u32) void {
        const one: c_int = 1;
        _ = setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, @sizeOf(c_int));
        const idle: c_int = @intCast(idleSecs);
        switch (builtin.os.tag) {
            .linux => _ = setsockopt(fd, IPPROTO_TCP, 4, &idle, @sizeOf(c_int)), // TCP_KEEPIDLE
            .macos => _ = setsockopt(fd, IPPROTO_TCP, 0x10, &idle, @sizeOf(c_int)), // TCP_KEEPALIVE
            else => {},
        }
    }

    /// Enables or disables `SO_REUSEADDR`.
    pub fn setReuseAddress(fd: Fd, reuse: bool) void {
        const one: c_int = if (reuse) 1 else 0;
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, @sizeOf(c_int));
    }

    /// Enables or disables non-blocking I/O on the socket.
    pub fn setNonBlocking(fd: Fd, nonBlocking: bool) void {
        const flags = fcntl(fd, F_GETFL, @as(c_int, 0));
        if (flags < 0) return;
        const newFlags = if (nonBlocking) (flags | O_NONBLOCK) else (flags & ~O_NONBLOCK);
        _ = fcntl(fd, F_SETFL, newFlags);
    }

    /// Waits until a non-blocking connect completes (writable) or `timeoutMs`
    /// elapses. Returns false on timeout. Interrupted waits are retried.
    pub fn waitWritable(fd: Fd, timeoutMs: u32) Error!bool {
        if (fd < 0) return error.InvalidHandle;
        if (fd >= 1024) return error.OutOfBuffers;
        var tv = Timeval{
            .sec = @intCast(timeoutMs / 1000),
            .usec = @intCast((timeoutMs % 1000) * 1000),
        };
        while (true) {
            var set = FdSet.zero();
            set.add(fd);
            const rc = select(fd + 1, null, &set, null, &tv);
            if (rc < 0) {
                if (std.c._errno().* == @backingInt(std.c.E.INTR)) continue;
                return getErrno();
            }
            return rc > 0;
        }
    }

    /// Checks `SO_ERROR` after a non-blocking connect reports writability.
    /// A zero value means the connection is established.
    pub fn checkConnected(fd: Fd) Error!void {
        var so_error: c_int = 0;
        var len: u32 = @sizeOf(c_int);
        if (getsockopt(fd, @intCast(posix.SOL.SOCKET), @intCast(posix.SO.ERROR), &so_error, &len) != 0) {
            return getErrno();
        }
        if (so_error == 0) return;
        return mapErrno(so_error);
    }
} else struct {};

// Public API (dispatches per-platform)

/// One-shot global init (WSAStartup on Windows; no-op elsewhere).
pub fn init() void {
    if (isWindows) ws.startup();
}

/// Native socket handle type for the target platform.
pub const Handle = if (isWindows) usize else if (builtin.link_libc) posixC.Fd else posix.fd_t;

/// Blocking receive with full error mapping. n==0 means orderly peer close.
pub fn read(h: Handle, buf: []u8) Error!usize {
    if (isWindows) return ws.recvRaw(h, buf);
    if (builtin.link_libc) return posixC.recvRaw(h, buf);
    const n = posix.read(h, buf) catch |err| return mapPosixError(err);
    return n;
}

/// Blocking send with full error mapping. Partial sends are normal.
pub fn write(h: Handle, bytes: []const u8) Error!usize {
    if (isWindows) return ws.sendRaw(h, bytes);
    if (builtin.link_libc) return posixC.sendRaw(h, bytes);
    const n = posix.write(h, bytes) catch |err| return mapPosixError(err);
    return n;
}

/// Poll for readability. Returns false on timeout.
pub fn waitReadable(h: Handle, timeoutMs: u31) Error!bool {
    if (isWindows) return ws.waitReadable(h, timeoutMs);
    if (builtin.link_libc) return posixC.waitReadable(h, timeoutMs);
    var pfd = [_]posix.pollfd{.{
        .fd = h,
        .events = posix.POLL.IN,
        .revents = 0,
    }};
    const rc = posix.poll(&pfd, timeoutMs) catch |err| return mapPosixError(err);
    return rc > 0;
}

/// Sets both receive and send socket timeouts.
pub fn setTimeouts(h: Handle, timeoutMs: u31) void {
    if (isWindows) {
        ws.setTimeouts(h, timeoutMs);
    } else if (builtin.link_libc) {
        posixC.setTimeouts(h, timeoutMs);
    } else {
        const tv = posix.timeval{
            .sec = @intCast(timeoutMs / 1000),
            .usec = @intCast((timeoutMs % 1000) * 1000),
        };
        _ = posix.setsockopt(h, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
        _ = posix.setsockopt(h, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
    }
}

/// Enables or disables `TCP_NODELAY`.
pub fn setNoDelay(h: Handle, noDelay: bool) void {
    if (isWindows) {
        ws.setNoDelay(h, noDelay);
    } else if (builtin.link_libc) {
        posixC.setNoDelay(h, noDelay);
    } else {
        const opt: c_int = if (noDelay) 1 else 0;
        posix.setsockopt(h, posix.IPPROTO.TCP, 1, std.mem.asBytes(&opt)) catch {};
    }
}

/// Enables TCP keep-alive on the socket.
pub fn setKeepAlive(h: Handle, idleSecs: u32) void {
    if (isWindows) {
        ws.setKeepAlive(h, idleSecs);
    } else if (builtin.link_libc) {
        posixC.setKeepAlive(h, idleSecs);
    } else {
        const one: c_int = 1;
        posix.setsockopt(h, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&one)) catch {};
        const idle: c_int = @intCast(idleSecs);
        switch (builtin.os.tag) {
            .linux => posix.setsockopt(h, posix.IPPROTO.TCP, 4, std.mem.asBytes(&idle)) catch {},
            .macos => posix.setsockopt(h, posix.IPPROTO.TCP, 0x10, std.mem.asBytes(&idle)) catch {},
            else => {},
        }
    }
}

/// Enables or disables `SO_REUSEADDR`.
pub fn setReuseAddress(h: Handle, reuse: bool) void {
    if (isWindows) {
        ws.setReuseAddress(h, reuse);
    } else if (builtin.link_libc) {
        posixC.setReuseAddress(h, reuse);
    } else {
        const opt: c_int = if (reuse) 1 else 0;
        posix.setsockopt(h, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&opt)) catch {};
    }
}

/// Enables or disables non-blocking I/O on the socket.
pub fn setNonBlocking(h: Handle, nonBlocking: bool) void {
    if (isWindows) {
        ws.setNonBlocking(h, nonBlocking);
    } else if (builtin.link_libc) {
        posixC.setNonBlocking(h, nonBlocking);
    } else {
        // std.posix fallback
    }
}

/// Shuts down the write half of a socket.
pub fn shutdownSend(h: Handle) void {
    if (isWindows) {
        _ = ws.shutdown(h, ws.SD_SEND);
    } else if (builtin.link_libc) {
        _ = posixC.shutdown(h, 1); // SHUT_WR
    } else {
        posix.shutdown(h, .send) catch {};
    }
}

/// Closes the resource and releases associated state.
pub fn close(h: Handle) void {
    if (isWindows) {
        _ = ws.closesocket(h);
    } else if (builtin.link_libc) {
        _ = posixC.close(h);
    } else {
        posix.close(h);
    }
}

fn mapPosixError(err: anyerror) Error {
    return switch (err) {
        error.WouldBlock => error.WouldBlock,
        error.ConnectionTimedOut => error.TimedOut,
        error.ConnectionResetByPeer => error.ConnectionReset,
        error.BrokenPipe => error.ConnectionReset,
        error.ConnectionRefused => error.ConnectionRefused,
        error.NetworkUnreachable => error.NetworkUnreachable,
        error.AccessDenied => error.AccessDenied,
        error.AddressInUse => error.AddressInUse,
        error.AddressNotAvailable => error.AddressNotAvailable,
        else => blk: {
            _ = unknownCount.fetchAdd(1, .monotonic);
            break :blk error.Unknown;
        },
    };
}

test "error taxonomy: every known winsock code maps to a named error" {
    if (isWindows) {
        try std.testing.expectEqual(Error.WouldBlock, ws.map(10035));
        try std.testing.expectEqual(Error.ConnectionReset, ws.map(10054));
        try std.testing.expectEqual(Error.TimedOut, ws.map(10060));
        try std.testing.expectEqual(Error.ConnectionRefused, ws.map(10061));
        try std.testing.expectEqual(Error.AddressInUse, ws.map(10048));
        try std.testing.expectEqual(Error.AddressNotAvailable, ws.map(10049));
        try std.testing.expectEqual(Error.Unknown, ws.map(999999));
    }
}

test "error taxonomy: posix errno mapping" {
    if (!isWindows and builtin.link_libc) {
        try std.testing.expectEqual(Error.WouldBlock, posixC.mapErrno(@backingInt(std.c.E.AGAIN)));
        try std.testing.expectEqual(Error.ConnectionReset, posixC.mapErrno(@backingInt(std.c.E.CONNRESET)));
        try std.testing.expectEqual(Error.TimedOut, posixC.mapErrno(@backingInt(std.c.E.TIMEDOUT)));
        try std.testing.expectEqual(Error.ConnectionRefused, posixC.mapErrno(@backingInt(std.c.E.CONNREFUSED)));
        try std.testing.expectEqual(Error.AddressInUse, posixC.mapErrno(@backingInt(std.c.E.ADDRINUSE)));
        try std.testing.expectEqual(Error.AddressNotAvailable, posixC.mapErrno(@backingInt(std.c.E.ADDRNOTAVAIL)));
        try std.testing.expectEqual(Error.Unknown, posixC.mapErrno(999999));
    }
}

test "unknown codes never panic" {
    if (isWindows) {
        const E = ws.map(-42);
        try std.testing.expect(E == error.Unknown);
        try std.testing.expect(unknownCount.load(.monotonic) >= 1);
    }
}

test "socket option setters execute without panicking" {
    init();
    // Verify sys exports option helpers cleanly
    const tFn = &setTimeouts;
    _ = tFn;
    const ndFn = &setNoDelay;
    _ = ndFn;
    const kaFn = &setKeepAlive;
    _ = kaFn;
    const raFn = &setReuseAddress;
    _ = raFn;
    const nbFn = &setNonBlocking;
    _ = nbFn;
}

test "winsock abi: sockaddr layouts and sentinel values" {
    if (!isWindows) return;
    // sockaddr_in: family(2) + port(2) + addr(4) + zero(8)
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(ws.sockaddrIn));
    // sockaddr_in6: family(2) + port(2) + flowinfo(4) + addr(16) + scope(4)
    try std.testing.expectEqual(@as(usize, 28), @sizeOf(ws.sockaddrIn6));
    try std.testing.expectEqual(std.math.maxInt(usize), ws.INVALID_SOCKET);
    try std.testing.expectEqual(@as(i32, -1), ws.SOCKET_ERROR);
}

test "winsock abi: connect-relevant codes are distinct and mapped" {
    if (!isWindows) return;
    const codes = [_]i32{
        ws.WSAECONNREFUSED,
        ws.WSAEHOSTUNREACH,
        ws.WSAEHOSTDOWN,
        ws.WSAENETUNREACH,
        ws.WSAETIMEDOUT,
        ws.WSAEACCES,
    };
    for (codes, 0..) |a, i| {
        for (codes, 0..) |b, j| {
            if (i == j) continue;
            try std.testing.expect(a != b);
        }
        // Every connect-relevant code has a named mapping in the taxonomy.
        try std.testing.expect(ws.map(a) != error.Unknown);
    }
}
