//! TCP socket abstraction over std.Io.net (Zig 0.16).
//!
//! IPv4 + IPv6 via net/address.Address. Read/write are one-shot syscalls
//! through the Io vtable: read() returns whatever is available (>=1 byte,
//! or 0 at EOF) without waiting to fill the caller's buffer.
//!
//! References:
//!   - RFC 9112 Section 8 — Connection Management (TCP lifecycle)
//!   - RFC 9112 Section 9.6 — Persistence (keep-alive, Connection header)
//!   - RFC 1122 — Requirements for Internet Hosts (TCP connection behavior)
//
// Windows-specific design:
// On Windows, std.Io.Threaded.netConnectIpWindows maps the AFD
// STATUS_CONNECTION_REFUSED (NTSTATUS 0xc0000236) to error.Unexpected via
// windows.unexpectedStatus(). In Debug mode, unexpectedStatus() calls
// std.debug.dumpCurrentStackTrace(), which writes to stderr. When the test
// binary is launched with --listen=- (the default for `zig build test`), that
// binary protocol is corrupted by the stderr output, causing mainServer to
// panic and the entire test suite to fail.
//
// Fix: on Windows, connectAddress() bypasses std.Io.net entirely and uses
// ws232.connect() directly. WSAECONNREFUSED (10061) is properly mapped to
// ConnectError.ConnectionRefused with no side effects. Socket.read/write/close
// also use ws232 directly on Windows so the same handle type works end-to-end.
// On other platforms the existing std.Io.net path is unchanged.

const std = @import("std");
const net = std.Io.net;
const Allocator = std.mem.Allocator;
const addressMod = @import("../net/address.zig");
const sysMod = @import("sys.zig");
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

const clock = @import("../common/root.zig").clock;
const sync = @import("../common/root.zig").sync;
const posix = std.posix;
const builtin = @import("builtin");

const isWindows = builtin.os.tag == .windows;

// Windows winsock shims.
//
// The single platform mapping (extern declarations, constants, sockaddr
// layouts and the WSAStartup once-guard) lives in `sockets/sys.zig`; this
// module reuses it instead of redeclaring the ws2_32 ABI. `sys.ws` is an
// empty struct on non-Windows targets, so the comptime branches below
// compile to nothing there.
const ws = sysMod.ws;

/// Winsock last-error mapped onto the client-facing connect taxonomy.
/// Deliberately does not use `windows.unexpectedStatus()`: that path dumps a
/// stack trace to stderr and corrupts the test runner's binary protocol.
fn mapConnectError() ConnectError {
    return mapConnectCode(ws.WSAGetLastError());
}

/// Maps one winsock error code (already read from `WSAGetLastError`) onto the
/// connect taxonomy. Split from `mapConnectError` so `SO_ERROR` results and
/// values read before `closesocket` can be mapped without a second syscall.
fn mapConnectCode(code: i32) ConnectError {
    return switch (code) {
        ws.WSAECONNREFUSED => ConnectError.ConnectionRefused,
        ws.WSAEHOSTUNREACH, ws.WSAEHOSTDOWN => ConnectError.HostUnreachable,
        ws.WSAENETUNREACH => ConnectError.NetworkUnreachable,
        ws.WSAETIMEDOUT => ConnectError.TimedOut,
        ws.WSAEACCES => ConnectError.PermissionDenied,
        else => ConnectError.Unexpected,
    };
}

fn mapSysConnectError(err: sysMod.Error) ConnectError {
    return switch (err) {
        error.ConnectionRefused, error.ConnectionReset, error.ConnectionAborted => ConnectError.ConnectionRefused,
        error.HostUnreachable => ConnectError.HostUnreachable,
        error.NetworkUnreachable, error.NetworkDown => ConnectError.NetworkUnreachable,
        error.TimedOut => ConnectError.TimedOut,
        error.AccessDenied => ConnectError.PermissionDenied,
        error.OutOfBuffers => ConnectError.OutOfMemory,
        else => ConnectError.Unexpected,
    };
}

fn elapsedMs(io: std.Io, startedMs: i64) u32 {
    const elapsed = clock.monotonicMillis(io) - startedMs;
    return @intCast(@max(@as(i64, 0), @min(elapsed, @as(i64, std.math.maxInt(u32)))));
}

// Public API for socket tuning

/// Applies SO_RCVTIMEO/SO_SNDTIMEO (milliseconds; 0 = none).
/// Works on Windows sockets and POSIX fds alike (both take the option at
/// SOL_SOCKET level; Windows wants a DWORD ms, POSIX a timeval).
///
/// Only for sockets whose I/O does not run through `std.Io`. A fired
/// `SO_RCVTIMEO` makes `recv` report `EAGAIN`, which Zig's `net_read` treats as
/// a programmer bug and aborts on, so use `Socket.setReadTimeoutMs` or
/// `Socket.setReadInactivityTimeoutMs` for `std.Io` sockets instead.
pub fn setTimeouts(sock: net.Socket.Handle, timeoutMs: u31) void {
    setReadSocketTimeout(sock, timeoutMs);
    setWriteSocketTimeout(sock, timeoutMs);
}

fn setReadSocketTimeout(sock: net.Socket.Handle, timeoutMs: u31) void {
    if (isWindows) {
        const ms: u32 = @intCast(timeoutMs);
        _ = ws.setsockopt(@intCast(@intFromPtr(sock)), ws.SOL_SOCKET, ws.SO_RCVTIMEO, &ms, 4);
    } else {
        const tv = posix.timeval{
            .sec = @intCast(timeoutMs / 1000),
            .usec = @intCast((timeoutMs % 1000) * 1000),
        };
        _ = posix.setsockopt(sock, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
    }
}

fn setWriteSocketTimeout(sock: net.Socket.Handle, timeoutMs: u31) void {
    if (isWindows) {
        const ms: u32 = @intCast(timeoutMs);
        _ = ws.setsockopt(@intCast(@intFromPtr(sock)), ws.SOL_SOCKET, ws.SO_SNDTIMEO, &ms, 4);
    } else {
        const tv = posix.timeval{
            .sec = @intCast(timeoutMs / 1000),
            .usec = @intCast((timeoutMs % 1000) * 1000),
        };
        _ = posix.setsockopt(sock, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
    }
}

/// Best-effort TCP socket tuning. Failures are swallowed by design: options
/// are performance/behavior hints, not correctness requirements (e.g.
/// NODELAY is unsupported on some platforms).
pub fn setNoDelay(sock: net.Socket.Handle) void {
    const one: c_int = 1;
    if (isWindows) {
        _ = ws.setsockopt(@intCast(@intFromPtr(sock)), ws.IPPROTO_TCP, ws.TCP_NODELAY, &one, @sizeOf(c_int));
    } else {
        posix.setsockopt(sock, posix.IPPROTO.TCP, 1, std.mem.asBytes(&one)) catch {}; // TCP_NODELAY == 1
    }
}

/// Enables TCP keep-alive on the socket.
pub fn setKeepAlive(sock: net.Socket.Handle, idleSecs: u32) void {
    const one: c_int = 1;
    if (isWindows) {
        _ = ws.setsockopt(@intCast(@intFromPtr(sock)), ws.SOL_SOCKET, ws.SO_KEEPALIVE, &one, @sizeOf(c_int));
    } else {
        posix.setsockopt(sock, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&one)) catch {};
        const idle: c_int = @intCast(idleSecs);
        switch (builtin.os.tag) {
            .linux => posix.setsockopt(sock, posix.IPPROTO.TCP, 4, std.mem.asBytes(&idle)) catch {}, // TCP_KEEPIDLE
            .macos => posix.setsockopt(sock, posix.IPPROTO.TCP, 0x10, std.mem.asBytes(&idle)) catch {}, // TCP_KEEPALIVE
            else => {},
        }
    }
}

// UploadStream
// Used by the HTTP client for large uploads. On Windows, uses ws232 directly
// to avoid AFD completion-port wedges observed with std.Io for heavy I/O.

/// Direct winsock transport used for data-heavy uploads.
///
/// std.Io's AFD/APC completion path can lose wakeups when one thread
/// interleaves file reads with large socket writes (observed as an
/// indefinite wedge during multipart uploads). The old httpx net stack
/// used plain winsock sockets with chunked sends and was immune, so this
/// type restores that proven path for uploads. Non-Windows falls back to
/// the POSIX socket API directly.
pub const UploadStream = struct {
    /// Native socket handle or descriptor.
    handle: isize, // SOCKET (winsock) or fd (posix)

    /// Initializes Winsock once on Windows; a no-op on other platforms.
    pub fn ensureWinsock() void {
        if (!isWindows) return;
        // Once-gated (see sys.ws.startup): racing threads block until
        // WSAStartup completes instead of observing WSANOTINITIALISED.
        sysMod.init();
    }

    /// Connects to an IPv4 literal host. Returns error.ConnectFailed on any
    /// failure. Applies a 10s send/receive timeout so uploads can't hang
    /// indefinitely.
    pub fn connectIPv4(host: [4]u8, port: u16) ConnectError!UploadStream {
        ensureWinsock();
        if (isWindows) {
            const h = ws.socket(ws.AF_INET, ws.SOCK_STREAM, ws.IPPROTO_TCP);
            if (h == ws.INVALID_SOCKET) return ConnectError.ConnectionRefused;
            var addr = ws.sockaddrIn{
                .family = @intCast(ws.AF_INET),
                .port = std.mem.nativeToBig(u16, port),
                .addr = host,
            };
            if (ws.connect(h, &addr, @sizeOf(ws.sockaddrIn)) == ws.SOCKET_ERROR) {
                // Read the error BEFORE closesocket: successful winsock calls
                // reset the thread's last-error, clobbering the real code.
                const err = mapConnectError();
                _ = ws.closesocket(h);
                return err;
            }
            ws.setTimeouts(h, 10_000);
            return .{ .handle = @intCast(h) };
        } else {
            const fd = std.c.socket(@intCast(posix.AF.INET), @intCast(posix.SOCK.STREAM), @intCast(posix.IPPROTO.TCP));
            if (fd < 0) return ConnectError.ConnectionRefused;
            var addr = posix.sockaddr.in{
                .family = posix.AF.INET,
                .port = std.mem.nativeToBig(u16, port),
                .addr = std.mem.nativeToBig(u32, std.mem.readInt(u32, &host, .big)),
                .zero = (@as([8]u8, @splat(0))),
            };
            if (std.c.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.in)) != 0) {
                _ = std.c.close(fd);
                return ConnectError.ConnectionRefused;
            }
            return .{ .handle = @intCast(fd) };
        }
    }

    const maxSendChunk: usize = 64 * 1024; // old MAX_WINSOCK_SEND_CHUNK

    /// Writes all bytes from the source buffer.
    pub fn writeAll(self: *const UploadStream, data: []const u8) !void {
        var pos: usize = 0;
        while (pos < data.len) {
            const want: usize = @min(data.len - pos, maxSendChunk);
            if (isWindows) {
                const rc = ws.send(@intCast(self.handle), data.ptr + pos, @intCast(want), 0);
                if (rc <= 0) return error.WriteFailed;
                pos += @intCast(rc);
            } else {
                // Use the shared syscall layer so POSIX sends apply its
                // SIGPIPE-safe flags and consistent EINTR/error handling.
                const n = sysMod.write(@intCast(self.handle), data[pos .. pos + want]) catch return error.WriteFailed;
                if (n == 0) return error.WriteFailed;
                pos += @intCast(n);
            }
        }
    }

    /// Reads bytes into the destination buffer.
    pub fn read(self: *const UploadStream, buf: []u8) !usize {
        if (isWindows) {
            const rc = ws.recv(@intCast(self.handle), buf.ptr, @intCast(@min(buf.len, maxSendChunk)), 0);
            if (rc == ws.SOCKET_ERROR) return error.ReadFailed;
            return @intCast(rc);
        } else {
            const n = std.c.recv(@intCast(self.handle), buf.ptr, buf.len, 0);
            if (n < 0) return error.ReadFailed;
            return @intCast(n);
        }
    }

    /// Closes the resource and releases associated state.
    pub fn close(self: *const UploadStream) void {
        if (self.handle < 0) return;
        if (isWindows) {
            _ = ws.closesocket(@intCast(self.handle));
        } else {
            _ = std.c.close(@intCast(self.handle));
        }
    }
};

// Error sets

/// TCP read errors.
pub const ReadError = error{
    ConnectionReset,
    ConnectionClosed,
    ReadFailed,
    Timeout,
};

/// TCP write errors.
pub const WriteError = error{
    ConnectionReset,
    WriteFailed,
    Timeout,
};

/// TCP connect errors.
pub const ConnectError = error{
    ConnectionRefused,
    HostUnreachable,
    NetworkUnreachable,
    TimedOut,
    PermissionDenied,
    OutOfMemory,
    Unexpected,
};

// IoContext

/// Runtime IO context - one per application. Single definition, shared
/// with `httpx.IoContext` (see `common/io.zig`).
pub const IoContext = @import("../common/root.zig").io.IoContext;

// Socket
//
// On Windows: backed by a raw winsock SOCKET (ws.SOCKET / usize).
// On other platforms: backed by a net.Stream (std.Io.net).
//
// The Windows path avoids std.Io.net entirely because netConnectIpWindows
// (Zig 0.16) calls windows.unexpectedStatus() for STATUS_CONNECTION_REFUSED,
// which dumps a stack trace to stderr and corrupts --listen=- test protocol.

/// Value-type TCP connection.
///
/// Internally a tagged union: `winsock` (raw ws232 SOCKET) or `stream`
/// (std.Io.net.Stream). On Windows, `connectAddress` always produces
/// `winsock` sockets. `Listener.accept` produces `stream` sockets on all
/// platforms (accept never triggers STATUS_CONNECTION_REFUSED so the AFD
/// path is safe there).
///
/// All lifecycle methods (close, drainThenClose) are idempotent via an
/// atomic once-guard so multiple owners cannot double-close.
pub const Socket = struct {
    inner: Inner,
    io: std.Io,
    /// Idempotent-teardown guard.
    closeFlag: std.atomic.Value(bool) = .init(false),
    /// Absolute operation deadlines. A caller resets these at protocol phase
    /// boundaries, so a peer cannot keep a request alive by sending one byte
    /// just before each per-read socket timeout.
    readDeadline: ?std.Io.Clock.Timestamp = null,
    writeDeadline: ?std.Io.Clock.Timestamp = null,
    readDeadlineMs: std.atomic.Value(u32) = .init(0),
    writeDeadlineMs: std.atomic.Value(u32) = .init(0),
    /// Rolling per-call budgets for callers whose timeout restarts after every
    /// operation (FTP inactivity limits, client request deadlines). Zero
    /// disables the budget; the absolute deadlines above take precedence.
    readInactivityMs: std.atomic.Value(u32) = .init(0),
    /// Write inactivity timeout in milliseconds.
    writeInactivityMs: std.atomic.Value(u32) = .init(0),
    /// Last SO_RCVTIMEO value applied on Winsock (0xFFFFFFFF = unset) to skip redundant setsockopt calls.
    lastRcvTimeoMs: std.atomic.Value(u32) = .init(std.math.maxInt(u32)),
    /// Last SO_SNDTIMEO value applied on Winsock (0xFFFFFFFF = unset) to skip redundant setsockopt calls.
    lastSndTimeoMs: std.atomic.Value(u32) = .init(std.math.maxInt(u32)),
    /// True right after setReadTimeoutMs / setWriteTimeoutMs applied SO_RCVTIMEO / SO_SNDTIMEO,
    /// letting the next Winsock recv/send skip a redundant clock read.
    readDeadlineFresh: bool = false,
    writeDeadlineFresh: bool = false,
    /// Whether a read is currently blocking.
    readActive: std.atomic.Value(bool) = .init(false),
    /// Whether a write is currently blocking.
    writeActive: std.atomic.Value(bool) = .init(false),
    /// Set when a blocking read was interrupted.
    readInterrupted: std.atomic.Value(bool) = .init(false),
    /// Set when a blocking write was interrupted.
    writeInterrupted: std.atomic.Value(bool) = .init(false),
    /// True while a server worker is blocked waiting for the next request on
    /// an idle keep-alive connection.
    idleKeepAlive: std.atomic.Value(bool) = .init(false),
    /// True while ownership of this socket is parked inside the readiness poller.
    parkedInPoller: std.atomic.Value(bool) = .init(false),
    /// Peer IP text captured at accept time. Empty for client sockets.
    peerAddressBuf: [64]u8 = undefined,
    /// Peer address length. Defaults to `0`.
    peerAddressLen: u8 = 0,

    const Inner = union(enum) {
        /// Raw ws232 SOCKET — used on Windows for client connections.
        winsock: if (isWindows) ws.SOCKET else void,
        /// std.Io.net stream — used on all platforms for accepted connections
        /// and on non-Windows for client connections too.
        stream: net.Stream,
    };

    // Constructors

    /// Construct from a raw Windows SOCKET (Windows-only client connects).
    pub fn fromWinsock(sock: ws.SOCKET, io: std.Io) Socket {
        return .{ .inner = .{ .winsock = sock }, .io = io };
    }

    /// Construct from a net.Stream (non-Windows client connects + all accepts).
    pub fn init(stream: net.Stream, io: std.Io) Socket {
        return .{ .inner = .{ .stream = stream }, .io = io };
    }

    /// Returns true if the socket is immediately readable (or has EOF/error
    /// pending) within `timeoutMs` (`0` for non-blocking check).
    pub fn pollReadable(self: *const Socket, timeoutMs: i32) bool {
        if (self.closeFlag.load(.acquire)) return true;
        return switch (self.inner) {
            .winsock => |s| blk: {
                if (!isWindows) unreachable;
                var pfd = [_]ws.WSAPOLLFD{.{
                    .fd = s,
                    .events = ws.POLLRDNORM,
                    .revents = 0,
                }};
                const rc = ws.WSAPoll(&pfd, 1, timeoutMs);
                if (rc <= 0) break :blk false;
                break :blk (pfd[0].revents & (ws.POLLRDNORM | ws.POLLHUP | ws.POLLERR | ws.POLLNVAL)) != 0;
            },
            .stream => |st| blk: {
                if (isWindows or comptime builtin.cpu.arch == .wasm32) break :blk false;
                var pfd = [_]posix.pollfd{.{
                    .fd = st.socket.handle,
                    .events = posix.POLL.IN,
                    .revents = 0,
                }};
                const rc = posix.poll(&pfd, timeoutMs) catch break :blk false;
                if (rc <= 0) break :blk false;
                break :blk (pfd[0].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0;
            },
        };
    }

    /// Peer IP as text, or an empty slice when it was not captured.
    pub fn peerAddress(self: *const Socket) []const u8 {
        return self.peerAddressBuf[0..self.peerAddressLen];
    }

    fn setPeerAddress(self: *Socket, addr: addressMod.Address) void {
        const text = addr.formatBuf(&self.peerAddressBuf);
        self.peerAddressLen = @intCast(text.len);
    }

    fn capturePeerAddress(self: *Socket) void {
        switch (self.inner) {
            .winsock => {},
            .stream => |st| {
                if (!isWindows) {
                    if (comptime builtin.os.tag == .wasi) return;
                    var storage: posix.sockaddr.storage = undefined;
                    var len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
                    posix.getpeername(st.socket.handle, @ptrCast(&storage), &len) catch return;
                    switch (storage.family) {
                        posix.AF.INET => {
                            const in: *const posix.sockaddr.in = @ptrCast(&storage);
                            var addr = addressMod.Address{
                                .family = .ip4,
                                .port = std.mem.bigToNative(u16, in.port),
                            };
                            @memcpy(addr.bytes[0..4], std.mem.asBytes(&in.addr)[0..4]);
                            self.setPeerAddress(addr);
                        },
                        posix.AF.INET6 => {
                            const in6: *const posix.sockaddr.in6 = @ptrCast(&storage);
                            const addr = addressMod.Address{
                                .family = .ip6,
                                .port = std.mem.bigToNative(u16, in6.port),
                                .bytes = in6.addr,
                                .zone = in6.scope_id,
                            };
                            self.setPeerAddress(addr);
                        },
                        else => {},
                    }
                }
            },
        }
    }

    // Atomic once-guard

    fn acquireClose(self: *const Socket) bool {
        return !@constCast(&self.closeFlag).swap(true, .acq_rel);
    }

    // Close

    /// Closes the resource and releases associated state.
    pub fn close(self: *const Socket) void {
        if (!self.acquireClose()) return;
        switch (self.inner) {
            .winsock => |s| if (isWindows) {
                _ = ws.closesocket(s);
            },
            .stream => |st| st.close(self.io),
        }
    }

    /// Signals end-of-stream to the peer without dropping unread data.
    pub fn shutdownWrite(self: *const Socket) void {
        switch (self.inner) {
            .winsock => |s| if (isWindows) {
                _ = ws.shutdown(s, ws.SD_SEND);
            },
            .stream => |st| st.shutdown(self.io, .send) catch {},
        }
    }

    /// Half-closes the receive direction of the socket.
    pub fn shutdownRead(self: *const Socket) void {
        switch (self.inner) {
            .winsock => |s| if (isWindows) {
                _ = ws.shutdown(s, 0); // SD_RECEIVE
            },
            .stream => |st| st.shutdown(self.io, .recv) catch {},
        }
    }

    /// Half-closes the send direction of the socket.
    pub fn shutdownWriteOnly(self: *const Socket) void {
        switch (self.inner) {
            .winsock => |s| if (isWindows) {
                _ = ws.shutdown(s, ws.SD_SEND);
            },
            .stream => |st| st.shutdown(self.io, .send) catch {},
        }
    }

    /// Interrupts pending I/O while leaving final handle cleanup to the
    /// socket owner. This avoids racing Windows AFD completion with netClose.
    pub fn interruptIo(self: *const Socket) void {
        self.shutdownRead();
        self.shutdownWriteOnly();
    }

    /// Graceful close: half-close write, drain up to 64 KiB with a bounded
    /// timeout, then close. Bounding both bytes and wait time prevents a peer
    /// that ignores FIN or streams infinitely from stalling pool eviction.
    pub fn drainThenClose(self: *const Socket) void {
        if (!self.acquireClose()) return;
        self.shutdownWrite();
        if (self.readDeadline == null and @constCast(&self.readInactivityMs).load(.acquire) == 0) {
            @constCast(self).setReadInactivityTimeoutMs(250);
        }
        var sink: [512]u8 = undefined;
        var drained: usize = 0;
        const maxDrainBytes: usize = 64 * 1024;
        while (drained < maxDrainBytes) {
            const n = self.read(&sink) catch break;
            if (n == 0) break;
            drained += n;
        }
        switch (self.inner) {
            .winsock => |s| if (isWindows) {
                _ = ws.closesocket(s);
            },
            .stream => |st| st.close(self.io),
        }
    }

    /// Probes whether the socket is still open and healthy.
    /// Returns false if closed locally.
    pub fn isAlive(self: *const Socket) bool {
        return !self.closeFlag.load(.monotonic);
    }

    const TimeoutPair = struct {
        /// Absolute `std.Io` deadline, or null when the timeout is disabled.
        deadline: ?std.Io.Clock.Timestamp,
        /// Deadline monitor tick value, or 0 when the timeout is disabled.
        ticks: u32,
    };

    /// Computes both deadline representations from a single clock read.
    /// Calling `std.Io.Clock.Timestamp.now` twice per timeout setter (once for
    /// the `std.Io` deadline and once for the monitor tick) doubled clock
    /// overhead on every request.
    fn timeoutPair(self: *const Socket, timeoutMs: u32) TimeoutPair {
        if (timeoutMs == 0) return .{ .deadline = null, .ticks = 0 };
        const now = std.Io.Clock.Timestamp.now(self.io, .awake);
        const duration: std.Io.Clock.Duration = .{
            .raw = .fromMilliseconds(@intCast(timeoutMs)),
            .clock = .awake,
        };
        return .{
            .deadline = now.addDuration(duration),
            .ticks = toDeadlineTicks(now.raw.toMilliseconds() + @as(i64, @intCast(timeoutMs))),
        };
    }

    /// Computes both deadline representations from a caller-supplied timestamp.
    fn timeoutPairAt(timeoutMs: u32, now: std.Io.Clock.Timestamp) TimeoutPair {
        if (timeoutMs == 0) return .{ .deadline = null, .ticks = 0 };
        const duration: std.Io.Clock.Duration = .{
            .raw = .fromMilliseconds(@intCast(timeoutMs)),
            .clock = .awake,
        };
        return .{
            .deadline = now.addDuration(duration),
            .ticks = toDeadlineTicks(now.raw.toMilliseconds() + @as(i64, @intCast(timeoutMs))),
        };
    }

    /// Sets an absolute read deadline relative to now; zero disables it.
    pub fn setReadTimeoutMs(self: *Socket, timeoutMs: u32) void {
        const tp = self.timeoutPair(timeoutMs);
        self.applyReadTimeout(timeoutMs, tp);
    }

    /// Sets an absolute read deadline relative to a caller-captured `now` timestamp.
    pub fn setReadTimeoutMsAt(self: *Socket, timeoutMs: u32, now: std.Io.Clock.Timestamp) void {
        const tp = timeoutPairAt(timeoutMs, now);
        self.applyReadTimeout(timeoutMs, tp);
    }

    fn applyReadTimeout(self: *Socket, timeoutMs: u32, tp: TimeoutPair) void {
        self.readDeadline = tp.deadline;
        self.readInterrupted.store(false, .release);
        self.readDeadlineMs.store(tp.ticks, .release);
        // An absolute deadline supersedes a rolling inactivity budget.
        if (self.readInactivityMs.load(.monotonic) != 0) {
            self.readInactivityMs.store(0, .release);
        }
        switch (self.inner) {
            // Winsock reads are plain blocking recv calls, where SO_RCVTIMEO is
            // honoured and reports WSAETIMEDOUT. std.Io sockets must not use
            // the option; see read().
            .winsock => |s| if (isWindows) {
                const ms: u32 = timeoutMs;
                if (self.lastRcvTimeoMs.swap(ms, .monotonic) != ms) {
                    _ = ws.setsockopt(s, ws.SOL_SOCKET, ws.SO_RCVTIMEO, &ms, @sizeOf(u32));
                }
                self.readDeadlineFresh = true;
            },
            .stream => {},
        }
    }

    /// Sets an absolute write deadline relative to now; zero disables it.
    pub fn setWriteTimeoutMs(self: *Socket, timeoutMs: u32) void {
        const tp = self.timeoutPair(timeoutMs);
        self.writeDeadline = tp.deadline;
        self.writeInterrupted.store(false, .release);
        self.writeDeadlineMs.store(tp.ticks, .release);
        if (self.writeInactivityMs.load(.monotonic) != 0) {
            self.writeInactivityMs.store(0, .release);
        }
        switch (self.inner) {
            .winsock => |s| if (isWindows) {
                const ms: u32 = timeoutMs;
                if (self.lastSndTimeoMs.swap(ms, .monotonic) != ms) {
                    _ = ws.setsockopt(s, ws.SOL_SOCKET, ws.SO_SNDTIMEO, &ms, @sizeOf(u32));
                }
                self.writeDeadlineFresh = true;
            },
            .stream => {},
        }
    }

    /// Sets a per-system-call timeout that restarts for each read. Use this
    /// for protocols such as FTP whose legacy timeout is an inactivity limit.
    pub fn setReadInactivityTimeoutMs(self: *Socket, timeoutMs: u32) void {
        self.readDeadline = null;
        self.readDeadlineMs.store(0, .release);
        self.readInactivityMs.store(timeoutMs, .release);
        switch (self.inner) {
            .winsock => |s| if (isWindows) {
                const ms: u32 = timeoutMs;
                if (self.lastRcvTimeoMs.swap(ms, .monotonic) != ms) {
                    _ = ws.setsockopt(s, ws.SOL_SOCKET, ws.SO_RCVTIMEO, &ms, @sizeOf(u32));
                }
            },
            .stream => {},
        }
    }

    /// Sets a per-system-call send timeout that restarts for each write.
    pub fn setWriteInactivityTimeoutMs(self: *Socket, timeoutMs: u32) void {
        self.writeDeadline = null;
        self.writeDeadlineMs.store(0, .release);
        self.writeInactivityMs.store(timeoutMs, .release);
        switch (self.inner) {
            .winsock => |s| if (isWindows) {
                const ms: u32 = timeoutMs;
                if (self.lastSndTimeoMs.swap(ms, .monotonic) != ms) {
                    _ = ws.setsockopt(s, ws.SOL_SOCKET, ws.SO_SNDTIMEO, &ms, @sizeOf(u32));
                }
            },
            .stream => {},
        }
    }

    /// Timeout handed to `std.Io` for the next read.
    ///
    /// Socket-option timeouts are unusable on `std.Io` sockets: Zig's own
    /// `net_read` treats the `EAGAIN` a fired `SO_RCVTIMEO` produces as a
    /// programmer bug and aborts the whole process. The deadline therefore
    /// travels with the operation and the Io implementation bounds it.
    fn ioReadTimeout(self: *const Socket) std.Io.Timeout {
        if (self.readDeadline) |deadline| return .{ .deadline = deadline };
        const inactivity = @constCast(&self.readInactivityMs).load(.acquire);
        if (inactivity == 0) return .none;
        return .{ .duration = .{
            .raw = .fromMilliseconds(@intCast(inactivity)),
            .clock = .awake,
        } };
    }

    /// Timeout handed to `std.Io` for the next write. See ioReadTimeout.
    fn ioWriteTimeout(self: *const Socket) std.Io.Timeout {
        if (self.writeDeadline) |deadline| return .{ .deadline = deadline };
        const inactivity = @constCast(&self.writeInactivityMs).load(.acquire);
        if (inactivity == 0) return .none;
        return .{ .duration = .{
            .raw = .fromMilliseconds(@intCast(inactivity)),
            .clock = .awake,
        } };
    }

    fn deadlineAfterMs(io: std.Io, timeoutMs: u32) ?std.Io.Clock.Timestamp {
        if (timeoutMs == 0) return null;
        const duration: std.Io.Clock.Duration = .{
            .raw = .fromMilliseconds(@intCast(timeoutMs)),
            .clock = .awake,
        };
        return .fromNow(io, duration);
    }

    /// Millisecond deadlines are published to the deadline monitor as 32-bit
    /// tick counts: `std.atomic.Value` rejects 64-bit integers wherever pointers
    /// are 32 bits wide, so an `i64` field breaks every 32-bit target. A zero
    /// count keeps the "no deadline" meaning of a zero timeout.
    fn toDeadlineTicks(ms: i64) u32 {
        return @truncate(@as(u64, @bitCast(ms)));
    }

    fn deadlineTicksNow(self: *const Socket, timeoutMs: u32) u32 {
        if (timeoutMs == 0) return 0;
        return toDeadlineTicks(clock.monotonicMillis(self.io) + @as(i64, @intCast(timeoutMs)));
    }

    /// Wrapping comparison: a deadline counts as expired while it lies less
    /// than 2^31 ms (~24.8 days) in the past, which is the only direction a
    /// live I/O deadline can be in.
    fn deadlineExpired(nowMs: i64, deadlineTicks: u32) bool {
        if (deadlineTicks == 0) return false;
        return (toDeadlineTicks(nowMs) -% deadlineTicks) < (@as(u32, 1) << 31);
    }

    fn remainingTimeoutMs(deadline: ?std.Io.Clock.Timestamp, io: std.Io) ?u31 {
        const until = deadline orelse return null;
        const remaining = until.durationFromNow(io).raw.nanoseconds;
        if (remaining <= 0) return 0;
        const ms = @divTrunc(remaining + std.time.ns_per_ms - 1, std.time.ns_per_ms);
        return @intCast(@min(ms, std.math.maxInt(u31)));
    }

    /// Called by the server's deadline monitor. Half-closing the timed-out
    /// direction wakes its pending I/O without racing a full close against
    /// Windows AFD completion processing.
    pub fn closeIfIoDeadlineExpired(self: *const Socket, nowMs: i64) void {
        const readDeadline = @constCast(&self.readDeadlineMs).load(.acquire);
        const readExpired = deadlineExpired(nowMs, readDeadline) and self.readActive.load(.acquire);
        const writeDeadline = @constCast(&self.writeDeadlineMs).load(.acquire);
        const writeExpired = deadlineExpired(nowMs, writeDeadline) and self.writeActive.load(.acquire);
        if (readExpired and !@constCast(&self.readInterrupted).swap(true, .acq_rel)) {
            self.shutdownRead();
            self.shutdownWriteOnly();
        }
        if (writeExpired and !@constCast(&self.writeInterrupted).swap(true, .acq_rel)) self.shutdownWriteOnly();
    }

    fn needsSocketTimeoutUpdate(last: u32, target: u32) bool {
        if (last == target) return false;
        if (last == 0 or target < 1000) return true;
        const diff = if (target > last) target - last else last - target;
        return diff >= 250;
    }

    // I/O

    /// Reads up to buf.len bytes; partial reads are normal.
    pub fn read(self: *const Socket, buf: []u8) ReadError!usize {
        if (buf.len == 0) return 0;
        switch (self.inner) {
            .winsock => |s| {
                if (!isWindows) unreachable;
                if (self.readDeadlineFresh) {
                    @constCast(self).readDeadlineFresh = false;
                } else if (remainingTimeoutMs(self.readDeadline, self.io)) |ms| {
                    if (ms == 0) return ReadError.Timeout;
                    const timeout: u32 = ms;
                    const last = @constCast(&self.lastRcvTimeoMs).load(.monotonic);
                    if (needsSocketTimeoutUpdate(last, timeout)) {
                        @constCast(&self.lastRcvTimeoMs).store(timeout, .monotonic);
                        _ = ws.setsockopt(s, ws.SOL_SOCKET, ws.SO_RCVTIMEO, &timeout, @sizeOf(u32));
                    }
                }
                @constCast(&self.readActive).store(true, .release);
                defer @constCast(&self.readActive).store(false, .release);
                while (true) {
                    const rc = ws.recv(s, buf.ptr, @intCast(@min(buf.len, 65536)), 0);
                    if (rc != ws.SOCKET_ERROR) {
                        if (rc == 0) return 0; // EOF
                        return @intCast(rc);
                    }
                    const err = ws.WSAGetLastError();
                    if (err == 10004) continue; // WSAEINTR
                    if (err == 10035) { // WSAEWOULDBLOCK
                        var set = ws.FdSet.zero();
                        set.add(s);
                        const ms = remainingTimeoutMs(self.readDeadline, self.io) orelse blk: {
                            const inact = @constCast(&self.readInactivityMs).load(.acquire);
                            break :blk if (inact > 0) @as(u31, @intCast(@min(inact, std.math.maxInt(u31)))) else 5000;
                        };
                        if (ms == 0) return ReadError.Timeout;
                        var tv = ws.Timeval{
                            .sec = @intCast(ms / 1000),
                            .usec = @intCast((ms % 1000) * 1000),
                        };
                        const selRes = ws.select(0, &set, null, null, &tv);
                        if (selRes == 0) return ReadError.Timeout;
                        if (selRes == ws.SOCKET_ERROR) {
                            const selErr = ws.WSAGetLastError();
                            if (selErr == 10004) continue;
                            return ReadError.ReadFailed;
                        }
                        continue;
                    }
                    return switch (err) {
                        10053, 10054 => ReadError.ConnectionReset, // WSAECONNABORTED, WSAECONNRESET
                        ws.WSAETIMEDOUT => ReadError.Timeout,
                        0, 10057, 10058 => ReadError.ConnectionClosed, // WSAENOTCONN, WSAESHUTDOWN
                        else => ReadError.ReadFailed,
                    };
                }
            },
            .stream => |st| {
                var data: [1][]u8 = .{buf};
                const operation: std.Io.Operation = .{ .net_read = .{
                    .socket_handle = st.socket.handle,
                    .data = &data,
                } };
                @constCast(&self.readActive).store(true, .release);
                defer @constCast(&self.readActive).store(false, .release);
                const result: std.Io.Operation.Result = blk: {
                    const timeout = self.ioReadTimeout();
                    if (timeout == .none) break :blk self.io.operate(operation) catch return ReadError.ReadFailed;
                    break :blk self.io.operateTimeout(operation, timeout) catch |err| switch (err) {
                        error.Timeout => return ReadError.Timeout,
                        error.Canceled => return ReadError.ConnectionClosed,
                        // An Io implementation without concurrency support
                        // cannot bound an operation. Fall back to an unbounded
                        // read rather than failing the connection: the caller's
                        // deadline monitor still interrupts this socket.
                        error.ConcurrencyUnavailable => break :blk self.io.operate(operation) catch return ReadError.ReadFailed,
                    };
                };
                const rr = result.net_read catch |err| switch (err) {
                    error.ConnectionResetByPeer, error.Unexpected => return ReadError.ConnectionReset,
                    error.ConnectionTimedOut => return ReadError.Timeout,
                    else => return ReadError.ReadFailed,
                };
                if (rr.data_len == 0) return 0; // EOF
                return rr.data_len;
            },
        }
    }

    fn write(self: *const Socket, data: []const u8) WriteError!usize {
        if (data.len == 0) return 0;
        switch (self.inner) {
            .winsock => |s| {
                if (!isWindows) unreachable;
                if (self.writeDeadlineFresh) {
                    @constCast(self).writeDeadlineFresh = false;
                } else if (remainingTimeoutMs(self.writeDeadline, self.io)) |ms| {
                    if (ms == 0) return WriteError.Timeout;
                    const timeout: u32 = ms;
                    const last = @constCast(&self.lastSndTimeoMs).load(.monotonic);
                    if (needsSocketTimeoutUpdate(last, timeout)) {
                        @constCast(&self.lastSndTimeoMs).store(timeout, .monotonic);
                        _ = ws.setsockopt(s, ws.SOL_SOCKET, ws.SO_SNDTIMEO, &timeout, @sizeOf(u32));
                    }
                }
                @constCast(&self.writeActive).store(true, .release);
                defer @constCast(&self.writeActive).store(false, .release);
                while (true) {
                    const rc = ws.send(s, data.ptr, @intCast(@min(data.len, 65536)), 0);
                    if (rc != ws.SOCKET_ERROR) return @intCast(rc);
                    const err = ws.WSAGetLastError();
                    if (err == 10004) continue; // WSAEINTR
                    if (err == 10035) { // WSAEWOULDBLOCK
                        var set = ws.FdSet.zero();
                        set.add(s);
                        const ms = remainingTimeoutMs(self.writeDeadline, self.io) orelse blk: {
                            const inact = @constCast(&self.writeInactivityMs).load(.acquire);
                            break :blk if (inact > 0) @as(u31, @intCast(@min(inact, std.math.maxInt(u31)))) else 5000;
                        };
                        if (ms == 0) return WriteError.Timeout;
                        var tv = ws.Timeval{
                            .sec = @intCast(ms / 1000),
                            .usec = @intCast((ms % 1000) * 1000),
                        };
                        const selRes = ws.select(0, null, &set, null, &tv);
                        if (selRes == 0) return WriteError.Timeout;
                        if (selRes == ws.SOCKET_ERROR) {
                            const selErr = ws.WSAGetLastError();
                            if (selErr == 10004) continue;
                            return WriteError.WriteFailed;
                        }
                        continue;
                    }
                    return switch (err) {
                        10054, 10053, 10057, 10058 => WriteError.ConnectionReset, // WSAECONNRESET, WSAECONNABORTED, WSAENOTCONN, WSAESHUTDOWN
                        ws.WSAETIMEDOUT => WriteError.Timeout,
                        else => WriteError.WriteFailed,
                    };
                }
            },
            .stream => |st| {
                const chunk = data[0..@min(data.len, 65536)];
                const operation: std.Io.Operation = .{ .net_write = .{
                    .socket_handle = st.socket.handle,
                    .data = &.{chunk},
                } };
                @constCast(&self.writeActive).store(true, .release);
                defer @constCast(&self.writeActive).store(false, .release);
                const result: std.Io.Operation.Result = blk: {
                    const timeout = self.ioWriteTimeout();
                    if (timeout == .none) break :blk self.io.operate(operation) catch return WriteError.WriteFailed;
                    break :blk self.io.operateTimeout(operation, timeout) catch |err| switch (err) {
                        error.Timeout => return WriteError.Timeout,
                        error.Canceled => return WriteError.ConnectionReset,
                        error.ConcurrencyUnavailable => break :blk self.io.operate(operation) catch return WriteError.WriteFailed,
                    };
                };
                const n = result.net_write catch |err| switch (err) {
                    error.ConnectionResetByPeer, error.Unexpected => return WriteError.ConnectionReset,
                    error.ConnectionTimedOut => return WriteError.Timeout,
                    else => return WriteError.WriteFailed,
                };
                return n;
            },
        }
    }

    /// Writes all data handling partial writes.
    pub fn writeAll(self: *const Socket, data: []const u8) WriteError!void {
        var pos: usize = 0;
        while (pos < data.len) {
            const n = try self.write(data[pos..]);
            if (n == 0) return WriteError.WriteFailed;
            pos += n;
        }
    }

    /// Returns the underlying std.Io.net socket handle (AFD handle on Windows).
    /// Only valid when the socket was created via `init()` (stream variant).
    /// Used by the TLS layer which requires an AFD-backed socket.
    /// Will be `unreachable` if called on a winsock-variant socket.
    pub fn netSocketHandle(self: *const Socket) net.Socket.Handle {
        return switch (self.inner) {
            .stream => |st| st.socket.handle,
            // winsock sockets have no AFD handle. TLS connections MUST use
            // connectAddressStream() so they always produce the stream variant.
            .winsock => unreachable,
        };
    }
};

// Listener

/// Bound TCP listener.
pub const Listener = struct {
    /// Validation schema for `Config`.
    const ConfigSchema = z.objectOf(.{
        .address = z.optional(typedSchema(addressMod.Address)),
        .port = z.withDefault(z.integer(u16, .{}), 0),
    }, .{});
    /// Listener configuration. `address` binds an explicit address (its
    /// family selects IPv4/IPv6); null binds the `port` on all interfaces.
    /// `port = 0` lets the OS choose an ephemeral port.
    pub const Config = ConfigSchema.Value;

    /// Inner socket or contained value.
    inner: union(enum) {
        winsock: if (isWindows) ws.SOCKET else void,
        stream: net.Server,
    },
    /// Owner allocator, stored by `init` for explicit ownership. Listeners
    /// built with the lower-level `bind`/`bindAddress` carry no allocator;
    /// prefer `init(allocator, io, .{})` so ownership is always explicit.
    allocator: Allocator = undefined,
    address: net.IpAddress,
    boundPort: u16,
    family: addressMod.Family = .ip4,
    closed: std.atomic.Value(bool) = .init(false),
    /// Keeps `wake` from using a handle that `close` has released.
    closeMu: sync.Spinlock = .{},

    /// Creates a listener from an explicit allocator, `std.Io`, and one
    /// inline `.{}`. `.{}` binds an ephemeral port on all interfaces;
    /// `.port` picks a fixed port; `.address` binds that address.
    pub fn init(allocator: Allocator, io: std.Io, cfg: Config) !Listener {
        var listener = if (cfg.address) |addr| blk: {
            var a = addr;
            break :blk try bindAddress(io, &a);
        } else try bind(io, cfg.port);
        listener.allocator = allocator;
        return listener;
    }
    /// Binds a listener with explicit ownership. Flat spelling:
    /// `httpx.tcp.listen(allocator, io, .{ .port = 8080 })`.
    pub fn listen(allocator: Allocator, io: std.Io, cfg: Config) !Listener {
        return init(allocator, io, cfg);
    }

    /// Bind 0.0.0.0:port. port=0 lets OS choose an ephemeral port.
    pub fn bind(io: std.Io, port: u16) !Listener {
        var a = addressMod.Address.unspecified4(port);
        return bindAddress(io, &a);
    }

    /// Bind on an explicit Address - enables IPv6 ("::")  listeners.
    pub fn bindAddress(io: std.Io, addr: *const addressMod.Address) !Listener {
        if (isWindows) return bindWinsock(addr);
        var stdAddr = addr.toStd(null);
        const server = try stdAddr.listen(io, .{ .reuse_address = true });
        return .{
            .inner = .{ .stream = server },
            .address = server.socket.address,
            .boundPort = switch (server.socket.address) {
                .ip4 => |v| v.port,
                .ip6 => |v| v.port,
            },
            .family = addr.family,
        };
    }

    fn mapBindWinsockError() anyerror {
        return switch (ws.WSAGetLastError()) {
            10048 => error.AddressInUse, // WSAEADDRINUSE
            10049 => error.AddressNotAvailable, // WSAEADDRNOTAVAIL
            10013 => error.AccessDenied, // WSAEACCES
            10024, 10055 => error.SystemResources, // WSAEMFILE, WSAENOBUFS
            else => error.Unexpected,
        };
    }

    fn bindWinsock(addr: *const addressMod.Address) !Listener {
        ws.startup();
        const family: i32 = if (addr.family == .ip4) ws.AF_INET else ws.AF_INET6;
        const sock = ws.socket(family, ws.SOCK_STREAM, ws.IPPROTO_TCP);
        if (sock == ws.INVALID_SOCKET) return mapBindWinsockError();
        errdefer _ = ws.closesocket(sock);

        const reuse: c_int = 1;
        _ = ws.setsockopt(sock, ws.SOL_SOCKET, ws.SO_REUSEADDR, &reuse, @sizeOf(c_int));
        var actualPort = addr.port;
        if (addr.family == .ip4) {
            var native = ws.sockaddrIn{
                .family = @intCast(ws.AF_INET),
                .port = std.mem.nativeToBig(u16, addr.port),
                .addr = addr.bytes[0..4].*,
            };
            if (ws.bind(sock, &native, @sizeOf(ws.sockaddrIn)) == ws.SOCKET_ERROR) return mapBindWinsockError();
            if (ws.listen(sock, ws.SOMAXCONN) == ws.SOCKET_ERROR) return mapBindWinsockError();
            if (addr.port == 0) {
                var len: i32 = @sizeOf(ws.sockaddrIn);
                if (ws.getsockname(sock, &native, &len) == ws.SOCKET_ERROR) return mapBindWinsockError();
                actualPort = std.mem.bigToNative(u16, native.port);
            }
        } else {
            var native = ws.sockaddrIn6{
                .family = @intCast(ws.AF_INET6),
                .port = std.mem.nativeToBig(u16, addr.port),
                .addr = addr.bytes,
                .scopeId = addr.zone,
            };
            if (ws.bind(sock, &native, @sizeOf(ws.sockaddrIn6)) == ws.SOCKET_ERROR) return mapBindWinsockError();
            if (ws.listen(sock, ws.SOMAXCONN) == ws.SOCKET_ERROR) return mapBindWinsockError();
            if (addr.port == 0) {
                var len: i32 = @sizeOf(ws.sockaddrIn6);
                if (ws.getsockname(sock, &native, &len) == ws.SOCKET_ERROR) return mapBindWinsockError();
                actualPort = std.mem.bigToNative(u16, native.port);
            }
        }

        return .{
            .inner = .{ .winsock = sock },
            .address = addr.toStd(actualPort),
            .boundPort = actualPort,
            .family = addr.family,
        };
    }

    /// Returns the port to which the server is bound.
    pub fn localPort(self: *const Listener) u16 {
        return self.boundPort;
    }

    /// Accepts a connection.
    pub fn accept(self: *Listener, io: std.Io) !Socket {
        return switch (self.inner) {
            .winsock => |s| blk: {
                if (!isWindows) unreachable;
                var native: ws.sockaddrIn6 = undefined;
                var nativeLen: i32 = @sizeOf(ws.sockaddrIn6);
                const conn = ws.accept(s, &native, &nativeLen);
                if (conn == ws.INVALID_SOCKET) return error.AcceptFailed;
                const one: c_int = 1;
                _ = ws.setsockopt(conn, ws.IPPROTO_TCP, ws.TCP_NODELAY, &one, @sizeOf(c_int));
                var sock = Socket.fromWinsock(conn, io);
                if (native.family == @as(u16, @intCast(ws.AF_INET))) {
                    const in: *const ws.sockaddrIn = @ptrCast(&native);
                    var addr = addressMod.Address{
                        .family = .ip4,
                        .port = std.mem.bigToNative(u16, in.port),
                    };
                    addr.bytes[0..4].* = in.addr;
                    sock.setPeerAddress(addr);
                } else if (native.family == @as(u16, @intCast(ws.AF_INET6))) {
                    sock.setPeerAddress(.{
                        .family = .ip6,
                        .port = std.mem.bigToNative(u16, native.port),
                        .bytes = native.addr,
                        .zone = native.scopeId,
                    });
                }
                break :blk sock;
            },
            .stream => |*server| blk: {
                const conn = server.accept(io) catch return error.AcceptFailed;
                setNoDelay(conn.socket.handle);
                var sock = Socket.init(conn, io);
                sock.capturePeerAddress();
                break :blk sock;
            },
        };
    }

    /// Unblocks a concurrent accept(), which may return an error or a dummy
    /// connection. The handle stays open, so the accepting thread can close it.
    pub fn wake(self: *Listener, io: std.Io) void {
        {
            self.closeMu.lock();
            defer self.closeMu.unlock();
            if (self.closed.load(.acquire)) return;
            switch (self.inner) {
                .winsock => {},
                .stream => |*server| {
                    const stream = net.Stream{ .socket = server.socket };
                    if (stream.shutdown(io, .both)) |_| return else |_| {}
                },
            }
        }
        // Not every platform supports shutdown() on a listener, so connect to it.
        var addr = addressMod.Address.fromStd(self.address);
        if (std.mem.allEqual(u8, &addr.bytes, 0)) addr = switch (addr.family) {
            .ip4 => .loopback4(addr.port),
            .ip6 => .loopback6(addr.port),
        };
        const socket = connectAddress(io, &addr) catch return;
        socket.close();
    }

    /// Closes the listening socket. Idempotent. Must not run while another
    /// thread is in accept(); use `wake` and let that thread close.
    pub fn close(self: *Listener, io: std.Io) void {
        self.closeMu.lock();
        defer self.closeMu.unlock();
        if (self.closed.swap(true, .acq_rel)) return;
        switch (self.inner) {
            .winsock => |s| if (isWindows) {
                _ = ws.closesocket(s);
            },
            .stream => |*server| server.deinit(io),
        }
    }

    /// Returns the local address to which the server is bound.
    pub fn localAddress(self: *const Listener) net.IpAddress {
        return self.address;
    }
};

// Winsock init

/// Initializes winsock on Windows (no-op elsewhere). Safe to call repeatedly.
pub fn initWinsock() void {
    // `sys.init()` performs the once-gated WSAStartup on Windows and is a
    // no-op on every other target.
    sysMod.init();
}

/// Connect a dummy socket to the listening port to wake any blocked accept()
/// call naturally across all platforms (Windows, Linux, macOS) so the accept
/// thread exits without hanging or triggering runtime teardown race conditions.
/// Connect a dummy socket to the listening port matching `family` so a blocked
/// `accept()` wakes cleanly on IPv4 and IPv6-only listeners alike.
pub fn wakeListener(port: u16, family: addressMod.Family) void {
    if (family == .ip6) {
        if (isWindows) {
            initWinsock();
            const sock = ws.socket(ws.AF_INET6, ws.SOCK_STREAM, ws.IPPROTO_TCP);
            if (sock == ws.INVALID_SOCKET) return;
            var sa = ws.sockaddrIn6{
                .family = @intCast(ws.AF_INET6),
                .port = @byteSwap(port),
                .flowinfo = 0,
                .addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
                .scopeId = 0,
            };
            _ = ws.connect(sock, &sa, @sizeOf(ws.sockaddrIn6));
            _ = ws.closesocket(sock);
        } else if (comptime builtin.os.tag != .wasi) {
            const fd = std.c.socket(@intCast(posix.AF.INET6), @intCast(posix.SOCK.STREAM), 0);
            if (fd < 0) return;
            defer _ = std.c.close(fd);
            const addr = posix.sockaddr.in6{
                .family = posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, port),
                .flowinfo = 0,
                .addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
                .scope_id = 0,
            };
            _ = std.c.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.in6));
        }
        return;
    }
    wakeListenerPort(port);
}

pub fn wakeListenerPort(port: u16) void {
    if (isWindows) {
        initWinsock();
        const sock = ws.socket(ws.AF_INET, ws.SOCK_STREAM, ws.IPPROTO_TCP);
        if (sock == ws.INVALID_SOCKET) return;
        var sa = ws.sockaddrIn{
            .family = @intCast(ws.AF_INET),
            .port = @byteSwap(port),
            .addr = .{ 127, 0, 0, 1 },
        };
        _ = ws.connect(sock, &sa, @sizeOf(ws.sockaddrIn));
        _ = ws.closesocket(sock);
    } else if (comptime builtin.os.tag != .wasi) {
        const fd = std.c.socket(@intCast(posix.AF.INET), @intCast(posix.SOCK.STREAM), 0);
        if (fd < 0) return;
        defer _ = std.c.close(fd);
        const addr = posix.sockaddr.in{
            .family = posix.AF.INET,
            .port = std.mem.nativeToBig(u16, port),
            .addr = std.mem.nativeToBig(u32, 0x7F000001),
            .zero = (@as([8]u8, @splat(0))),
        };
        _ = std.c.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.in));
    } else {
        // WASI: socket operations not available.
        return;
    }
}

// Connect

/// Connect to a parsed Address (IPv4 or IPv6).
///
/// On Windows: uses ws232 directly to avoid netConnectIpWindows which maps
/// STATUS_CONNECTION_REFUSED -> error.Unexpected -> unexpectedStatus() stderr
/// output that corrupts the --listen=- test runner binary protocol.
///
/// On other platforms: uses std.Io.net (existing behaviour).
///
/// For TLS connections (which require an AFD handle), use connectAddressStream().
pub fn connectAddress(io: std.Io, addr: *const addressMod.Address) ConnectError!Socket {
    if (isWindows) {
        initWinsock();
        return connectAddressWindows(io, addr);
    }
    const stdAddr = addr.toStd(null);
    const stream = stdAddr.connect(io, .{ .mode = .stream }) catch |err| switch (err) {
        error.ConnectionRefused => return ConnectError.ConnectionRefused,
        error.NetworkUnreachable => return ConnectError.NetworkUnreachable,
        error.HostUnreachable => return ConnectError.HostUnreachable,
        error.AccessDenied => return ConnectError.PermissionDenied,
        error.Timeout => return ConnectError.TimedOut,
        error.ConnectionResetByPeer => return ConnectError.ConnectionRefused,
        else => return ConnectError.Unexpected,
    };
    return Socket.init(stream, io);
}

// Timed reachability connect

/// Connects to `addr` within `timeoutMs`, measures how long the TCP handshake
/// took, then closes the socket again.
///
/// This is the shared primitive for connectivity checks: a completed TCP
/// handshake (regardless of whether the peer ever `accept`s) proves that the
/// address and port are reachable from this host. Returning the socket would
/// be misleading because the caller never performs application I/O with it.
///
/// Returns elapsed milliseconds on success. `timeoutMs == 0` immediately
/// returns `error.TimedOut`; it never means "wait forever".
///
/// Windows uses a non-blocking winsock connect plus `select`/`SO_ERROR`
/// (see the module header for why `std.Io.net` is bypassed there). POSIX uses
/// a non-blocking fd plus `select`/`SO_ERROR`. The blocking `std.Io.net` path
/// is only used when libc is unavailable, where no portable fd-level timeout
/// is exposed; in that build the timeout is not enforced.
pub fn connectAddressTimed(io: std.Io, addr: *const addressMod.Address, timeoutMs: u32) ConnectError!u32 {
    if (timeoutMs == 0) return ConnectError.TimedOut;
    if (isWindows) return connectAddressTimedWindows(io, addr, timeoutMs);
    if (builtin.link_libc) return connectAddressTimedPosix(io, addr, timeoutMs);
    return connectAddressTimedBlocking(io, addr);
}

fn connectAddressTimedWindows(io: std.Io, addr: *const addressMod.Address, timeoutMs: u32) ConnectError!u32 {
    if (!isWindows) unreachable;
    ws.startup();

    const af: i32 = if (addr.family == .ip4) ws.AF_INET else ws.AF_INET6;
    const h = ws.socket(af, ws.SOCK_STREAM, ws.IPPROTO_TCP);
    if (h == ws.INVALID_SOCKET) return mapConnectError();
    defer _ = ws.closesocket(h);

    var nonblocking: u32 = 1;
    if (ws.ioctlsocket(h, ws.FIONBIO, &nonblocking) == ws.SOCKET_ERROR) return ConnectError.Unexpected;

    const started = clock.monotonicMillis(io);

    const rc = switch (addr.family) {
        .ip4 => blk: {
            var sa = ws.sockaddrIn{
                .family = @intCast(ws.AF_INET),
                .port = std.mem.nativeToBig(u16, addr.port),
                .addr = addr.bytes[0..4].*,
            };
            break :blk ws.connect(h, &sa, @sizeOf(ws.sockaddrIn));
        },
        .ip6 => blk: {
            var sa = ws.sockaddrIn6{
                .family = @intCast(ws.AF_INET6),
                .port = std.mem.nativeToBig(u16, addr.port),
                .addr = addr.bytes,
                .scopeId = addr.zone,
            };
            break :blk ws.connect(h, &sa, @sizeOf(ws.sockaddrIn6));
        },
    };

    if (rc == ws.SOCKET_ERROR) {
        const code = ws.WSAGetLastError();
        // WSAEWOULDBLOCK / WSAEINPROGRESS: the handshake is still running.
        if (code != 10035 and code != 10036) return mapConnectCode(code);

        var writeSet = ws.FdSet.zero();
        writeSet.add(h);
        var exceptSet = ws.FdSet.zero();
        exceptSet.add(h);
        var tv = ws.Timeval{
            .sec = @intCast(timeoutMs / 1000),
            .usec = @intCast((timeoutMs % 1000) * 1000),
        };

        const sel = ws.select(0, null, &writeSet, &exceptSet, &tv);
        if (sel == ws.SOCKET_ERROR) return ConnectError.Unexpected;
        if (sel == 0) return ConnectError.TimedOut;

        // select woke us: SO_ERROR distinguishes a completed handshake from a
        // refused/unreachable attempt. Read it before the deferred close.
        var so_error: c_int = 0;
        var len: i32 = @sizeOf(c_int);
        if (ws.getsockopt(h, ws.SOL_SOCKET, ws.SO_ERROR, &so_error, &len) == ws.SOCKET_ERROR) {
            return ConnectError.Unexpected;
        }
        if (so_error != 0) return mapConnectCode(so_error);
    }

    return elapsedMs(io, started);
}

fn connectAddressTimedPosix(io: std.Io, addr: *const addressMod.Address, timeoutMs: u32) ConnectError!u32 {
    if (comptime builtin.os.tag == .wasi) return error.Unexpected;
    const af: c_int = if (addr.family == .ip4) posix.AF.INET else posix.AF.INET6;
    const fd = sysMod.posixC.socket(af, posix.SOCK.STREAM, posix.IPPROTO.TCP);
    if (fd < 0) return mapSysConnectError(sysMod.posixC.getErrno());
    defer _ = sysMod.posixC.close(fd);

    sysMod.posixC.setNonBlocking(fd, true);
    const started = clock.monotonicMillis(io);

    const rc = switch (addr.family) {
        .ip4 => blk: {
            var sa = posix.sockaddr.in{
                .family = posix.AF.INET,
                .port = std.mem.nativeToBig(u16, addr.port),
                .addr = std.mem.nativeToBig(u32, std.mem.readInt(u32, addr.bytes[0..4], .big)),
                .zero = @splat(0),
            };
            break :blk sysMod.posixC.connect(fd, &sa, @sizeOf(posix.sockaddr.in));
        },
        .ip6 => blk: {
            var sa = posix.sockaddr.in6{
                .family = posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, addr.port),
                .flowinfo = 0,
                .addr = addr.bytes,
                .scope_id = addr.zone,
            };
            break :blk sysMod.posixC.connect(fd, &sa, @sizeOf(posix.sockaddr.in6));
        },
    };

    if (rc != 0) {
        const errno_val = std.c._errno().*;
        const pending = errno_val == @backingInt(std.c.E.INPROGRESS) or
            errno_val == @backingInt(std.c.E.ALREADY) or
            errno_val == @backingInt(std.c.E.AGAIN);
        if (!pending) return mapSysConnectError(sysMod.posixC.mapErrno(errno_val));

        const writable = sysMod.posixC.waitWritable(fd, timeoutMs) catch |err| return mapSysConnectError(err);
        if (!writable) return ConnectError.TimedOut;
        sysMod.posixC.checkConnected(fd) catch |err| return mapSysConnectError(err);
    }

    return elapsedMs(io, started);
}

fn connectAddressTimedBlocking(io: std.Io, addr: *const addressMod.Address) ConnectError!u32 {
    const stdAddr = addr.toStd(null);
    const started = clock.monotonicMillis(io);
    const stream = stdAddr.connect(io, .{ .mode = .stream }) catch |err| switch (err) {
        error.ConnectionRefused => return ConnectError.ConnectionRefused,
        error.NetworkUnreachable => return ConnectError.NetworkUnreachable,
        error.HostUnreachable => return ConnectError.HostUnreachable,
        error.AccessDenied => return ConnectError.PermissionDenied,
        error.Timeout => return ConnectError.TimedOut,
        error.ConnectionResetByPeer => return ConnectError.ConnectionRefused,
        else => return ConnectError.Unexpected,
    };
    stream.close(io);
    return elapsedMs(io, started);
}

/// Connect using std.Io.net (always produces a stream-variant Socket with an
/// AFD handle). Required for TLS connections, which must have an AFD-backed
/// socket handle to initialize std.Io.net stream readers/writers.
///
/// On Windows this goes through netConnectIpWindows. It is safe for TLS
/// because TLS connection targets are reachable (we don't test TLS to port 1)
/// and the STATUS_CONNECTION_REFUSED path is never exercised.
pub fn connectAddressStream(io: std.Io, addr: *const addressMod.Address) ConnectError!Socket {
    const stdAddr = addr.toStd(null);
    const stream = stdAddr.connect(io, .{ .mode = .stream }) catch |err| switch (err) {
        error.ConnectionRefused => return ConnectError.ConnectionRefused,
        error.NetworkUnreachable => return ConnectError.NetworkUnreachable,
        error.HostUnreachable => return ConnectError.HostUnreachable,
        error.AccessDenied => return ConnectError.PermissionDenied,
        error.Timeout => return ConnectError.TimedOut,
        error.ConnectionResetByPeer => return ConnectError.ConnectionRefused,
        else => return ConnectError.Unexpected,
    };
    return Socket.init(stream, io);
}

/// Windows-native connect: uses ws232.socket() + ws232.connect() directly.
/// No AFD / NTSTATUS path involved -> no unexpectedStatus() side effects.
fn connectAddressWindows(io: std.Io, addr: *const addressMod.Address) ConnectError!Socket {
    if (!isWindows) unreachable;
    ws.startup();

    switch (addr.family) {
        .ip4 => {
            const h = ws.socket(ws.AF_INET, ws.SOCK_STREAM, ws.IPPROTO_TCP);
            if (h == ws.INVALID_SOCKET) {
                return mapConnectError();
            }
            var sa = ws.sockaddrIn{
                .family = @intCast(ws.AF_INET),
                .port = std.mem.nativeToBig(u16, addr.port),
                .addr = addr.bytes[0..4].*,
            };
            if (ws.connect(h, &sa, @sizeOf(ws.sockaddrIn)) == ws.SOCKET_ERROR) {
                // Read the error BEFORE closesocket (see connectIPv4).
                const err = mapConnectError();
                _ = ws.closesocket(h);
                return err;
            }
            const one: c_int = 1;
            _ = ws.setsockopt(h, ws.IPPROTO_TCP, ws.TCP_NODELAY, &one, @sizeOf(c_int));
            ws.setTimeouts(h, 10_000);
            return Socket.fromWinsock(h, io);
        },
        .ip6 => {
            const h = ws.socket(ws.AF_INET6, ws.SOCK_STREAM, ws.IPPROTO_TCP);
            if (h == ws.INVALID_SOCKET) return mapConnectError();
            var sa = ws.sockaddrIn6{
                .family = @intCast(ws.AF_INET6),
                .port = std.mem.nativeToBig(u16, addr.port),
                .addr = addr.bytes,
                .scopeId = addr.zone,
            };
            if (ws.connect(h, &sa, @sizeOf(ws.sockaddrIn6)) == ws.SOCKET_ERROR) {
                // Read the error BEFORE closesocket (see connectIPv4).
                const err = mapConnectError();
                _ = ws.closesocket(h);
                return err;
            }
            const one: c_int = 1;
            _ = ws.setsockopt(h, ws.IPPROTO_TCP, ws.TCP_NODELAY, &one, @sizeOf(c_int));
            ws.setTimeouts(h, 10_000);
            return Socket.fromWinsock(h, io);
        },
    }
}

/// Connect to an IP-literal host string (dotted quad or IPv6 text).
/// Hostnames require DNS resolution first (see net/dns.zig).
pub fn connect(io: std.Io, host: []const u8, port: u16) ConnectError!Socket {
    var addr = addressMod.Address.parseIp(host) catch return ConnectError.HostUnreachable;
    addr.port = port;
    return connectAddress(io, &addr);
}

// Tests

test "deadline ticks stay 32-bit safe and expire only in the past" {
    // Deadline state is published through `std.atomic.Value`, which rejects
    // 64-bit integers on 32-bit targets, so the encoding must fit in u32.
    comptime {
        std.debug.assert(@sizeOf(@FieldType(Socket, "readDeadlineMs")) == @sizeOf(u32));
        std.debug.assert(@sizeOf(@FieldType(Socket, "writeDeadlineMs")) == @sizeOf(u32));
    }

    const base: i64 = 5_000;
    const deadline = Socket.toDeadlineTicks(base + 250);
    try std.testing.expect(!Socket.deadlineExpired(base, deadline));
    try std.testing.expect(!Socket.deadlineExpired(base + 249, deadline));
    try std.testing.expect(Socket.deadlineExpired(base + 250, deadline));
    try std.testing.expect(Socket.deadlineExpired(base + 10_000, deadline));

    // A zero timeout keeps the "no deadline" meaning.
    try std.testing.expectEqual(@as(u32, 0), Socket.deadlineTicksNow(undefined, 0));
    try std.testing.expect(!Socket.deadlineExpired(base + 1_000_000, 0));

    // Wrapping: a deadline recorded just before the 32-bit tick counter wraps
    // must still read as expired afterwards.
    const near_wrap: i64 = @as(i64, @intCast(std.math.maxInt(u32))) - 100;
    const wrapped = Socket.toDeadlineTicks(near_wrap + 50);
    try std.testing.expect(!Socket.deadlineExpired(near_wrap, wrapped));
    try std.testing.expect(Socket.deadlineExpired(near_wrap + 60, wrapped));
    try std.testing.expect(Socket.deadlineExpired(near_wrap + 1_000, wrapped));
}

test "listener binds and reports port" {
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();
    var l = Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    try std.testing.expect(l.localPort() > 0);
}

test "ipv4 echo through listener" {
    if (builtin.single_threaded) return;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();

    var l = Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const Thread = std.Thread;
    const Echo = struct {
        fn run(lst: *Listener, io: std.Io) void {
            var sock = lst.accept(io) catch return;
            defer sock.close();
            var buf: [64]u8 = undefined;
            const n = sock.read(&buf) catch return;
            _ = sock.write(buf[0..n]) catch {};
        }
    };
    const t = Thread.spawn(.{}, Echo.run, .{ &l, ctx.io }) catch |err| return err;
    defer t.join();

    var s = connect(ctx.io, "127.0.0.1", port) catch |err| return err;
    defer s.close();
    try s.writeAll("ping");
    var buf: [16]u8 = undefined;
    const n = try s.read(&buf);
    // One-shot read returns exactly what one recv provided
    try std.testing.expectEqualStrings("ping", buf[0..n]);
}

test "ipv6 loopback echo" {
    if (builtin.single_threaded) return;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();

    var a = addressMod.Address.loopback6(0);
    var l = try Listener.bindAddress(ctx.io, &a);
    defer l.close(ctx.io);
    const port = l.localPort();
    try std.testing.expectEqual(addressMod.Family.ip6, l.family);

    const Thread = std.Thread;
    const Echo6 = struct {
        fn run(lst: *Listener, io: std.Io) void {
            var sock = lst.accept(io) catch return;
            defer sock.close();
            var buf: [64]u8 = undefined;
            const n = sock.read(&buf) catch return;
            _ = sock.write(buf[0..n]) catch {};
        }
    };
    const t = Thread.spawn(.{}, Echo6.run, .{ &l, ctx.io }) catch |err| return err;
    defer t.join();

    var dst = addressMod.Address.parseIp("::1") catch |err| return err;
    dst.port = port;

    var s = connectAddress(ctx.io, &dst) catch |err| return err;
    defer s.close();
    try s.writeAll("v6");
    var buf: [16]u8 = undefined;
    const n = try s.read(&buf);
    try std.testing.expectEqualStrings("v6", buf[0..n]);
}

test "accepted sockets capture the peer IP" {
    if (builtin.single_threaded) return;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();

    var l = Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const Client = struct {
        fn run(io: std.Io, p: u16) void {
            var s = connect(io, "127.0.0.1", p) catch return;
            s.close();
        }
    };
    const t = std.Thread.spawn(.{}, Client.run, .{ ctx.io, port }) catch |err| return err;

    var conn = l.accept(ctx.io) catch {
        t.join();
        return;
    };
    defer conn.close();
    try std.testing.expectEqualStrings("127.0.0.1", conn.peerAddress());
    t.join();
}

test "writeAll transmits buffers larger than 64 KiB across multiple chunks" {
    if (builtin.single_threaded) return;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();

    var l = try Listener.bind(ctx.io, 0);
    defer l.close(ctx.io);
    const port = l.localPort();

    const payloadLen: usize = 96 * 1024;
    const Receiver = struct {
        fn run(lst: *Listener, io: std.Io, expectedLen: usize) void {
            var sock = lst.accept(io) catch return;
            defer sock.close();
            var buf: [8192]u8 = undefined;
            var total: usize = 0;
            while (total < expectedLen) {
                const n = sock.read(&buf) catch break;
                if (n == 0) break;
                total += n;
            }
            if (total == expectedLen) {
                sock.writeAll("OK") catch {};
            }
        }
    };
    const t = try std.Thread.spawn(.{}, Receiver.run, .{ &l, ctx.io, payloadLen });
    defer t.join();

    const data = try std.testing.allocator.alloc(u8, payloadLen);
    defer std.testing.allocator.free(data);
    @memset(data, 'A');

    var s = try connect(ctx.io, "127.0.0.1", port);
    defer s.close();
    try s.writeAll(data);
    var ack: [4]u8 = undefined;
    const n = try s.read(&ack);
    try std.testing.expectEqualStrings("OK", ack[0..n]);
}

test "drainThenClose completes boundedly when peer keeps write half open" {
    if (builtin.single_threaded) return;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();

    var l = try Listener.bind(ctx.io, 0);
    defer l.close(ctx.io);
    const port = l.localPort();

    const Server = struct {
        fn run(lst: *Listener, io: std.Io) void {
            var sock = lst.accept(io) catch return;
            defer sock.close();
            var buf: [64]u8 = undefined;
            // Read client FIN
            while (true) {
                const n = sock.read(&buf) catch break;
                if (n == 0) break;
            }
            // Deliberately sleep briefly without closing write side immediately
            std.Io.Clock.Duration.sleep(.{ .raw = .fromMilliseconds(400), .clock = .awake }, io) catch {};
        }
    };
    const t = try std.Thread.spawn(.{}, Server.run, .{ &l, ctx.io });
    defer t.join();

    var s = try connect(ctx.io, "127.0.0.1", port);
    // Clear any default timeout to verify drainThenClose bounds itself
    s.setReadTimeoutMs(0);
    s.drainThenClose();
    try std.testing.expect(!s.isAlive());
}

/// Flat listener constructor: `httpx.tcp.listen(allocator, io, .{})`.
pub fn listen(allocator: Allocator, io: std.Io, cfg: Listener.Config) !Listener {
    return Listener.listen(allocator, io, cfg);
}
