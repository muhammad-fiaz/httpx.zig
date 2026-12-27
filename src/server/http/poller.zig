//! Stage B cross-platform readiness poller for idle keep-alive connections.
//!
//! Idle HTTP/1.1 connections (plain TCP and TLS between requests when no
//! plaintext remains buffered) are parked here instead of holding a blocking
//! worker thread and stack.
//!
//! Backends:
//!   - Windows: `WSAPoll` over Winsock `SOCKET`s + loopback wakeup pair.
//!   - Linux: `epoll` (`EPOLLONESHOT`) + `eventfd` wakeup.
//!   - macOS / BSD: `kqueue` (`EV_ONESHOT`) + non-blocking pipe wakeup.
//!   - Other targets (e.g. WASM): unsupported no-op (`park` returns `false`).

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const tcp = @import("../../sockets/root.zig").tcp;
const sys = @import("../../sockets/root.zig").sys;
const clock = @import("../../common/root.zig").clock;

const isWindows = builtin.os.tag == .windows;
const isLinux = builtin.os.tag == .linux;
const isBsd = switch (builtin.os.tag) {
    .macos, .ios, .tvos, .watchos, .freebsd, .netbsd, .openbsd, .dragonfly => true,
    else => false,
};

pub const supported = isWindows or isLinux or isBsd;

pub const CallbackFn = *const fn (ctx: *anyopaque) void;

const Entry = struct {
    ctx: *anyopaque,
    socket: *tcp.Socket,
    deadlineMs: i64,
};

pub const Poller = struct {
    allocator: Allocator,
    io: std.Io,
    onReady: CallbackFn,
    onClose: CallbackFn,

    mu: std.Io.Mutex = .init,
    inbox: std.ArrayList(Entry) = .empty,
    stopping: std.atomic.Value(bool) = .init(false),
    failed: std.atomic.Value(bool) = .init(false),
    evictPending: std.atomic.Value(usize) = .init(0),
    parked: std.atomic.Value(usize) = .init(0),
    thread: ?std.Thread = null,

    // Wakeup handles per platform.
    wakeWinRead: if (isWindows) sys.ws.SOCKET else void = if (isWindows) sys.ws.INVALID_SOCKET else {},
    wakeWinWrite: if (isWindows) sys.ws.SOCKET else void = if (isWindows) sys.ws.INVALID_SOCKET else {},
    epollFd: if (isLinux) std.os.linux.fd_t else void = if (isLinux) -1 else {},
    wakeEventFd: if (isLinux) std.os.linux.fd_t else void = if (isLinux) -1 else {},
    kqueueFd: if (isBsd) c_int else void = if (isBsd) -1 else {},
    wakePipeRead: if (isBsd) c_int else void = if (isBsd) -1 else {},
    wakePipeWrite: if (isBsd) c_int else void = if (isBsd) -1 else {},

    pub fn init(allocator: Allocator, io: std.Io, onReady: CallbackFn, onClose: CallbackFn) Poller {
        return .{
            .allocator = allocator,
            .io = io,
            .onReady = onReady,
            .onClose = onClose,
        };
    }

    pub fn start(self: *Poller) !void {
        if (comptime !supported) return error.Unsupported;
        try self.openWakeup();
        errdefer self.closeWakeup();
        self.thread = try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, runLoop, .{self});
    }

    /// Signals shutdown immediately (safe to call from `Server.stop()`).
    pub fn requestStop(self: *Poller) void {
        self.mu.lockUncancelable(self.io);
        self.stopping.store(true, .release);
        self.mu.unlock(self.io);
        self.wake();
    }

    /// Stops the poller thread, joins it, and closes every parked entry.
    /// Keeps wakeup handles open until `deinit()` so in-flight workers cannot
    /// race `wake()` against handle closure.
    pub fn stop(self: *Poller) void {
        self.requestStop();
        if (self.thread) |th| {
            th.join();
            self.thread = null;
        }
        self.mu.lockUncancelable(self.io);
        var leftover = self.inbox;
        self.inbox = .empty;
        self.mu.unlock(self.io);
        for (leftover.items) |entry| {
            entry.socket.parkedInPoller.store(false, .release);
            entry.socket.idleKeepAlive.store(false, .release);
            self.onClose(entry.ctx);
        }
        leftover.deinit(self.allocator);
        self.parked.store(0, .release);
    }

    /// Joins the poller loop if still running and releases OS wakeup handles.
    /// Must be called only after all workers that may call `park()` have exited.
    pub fn deinit(self: *Poller) void {
        self.stop();
        self.closeWakeup();
    }

    pub fn parkedCount(self: *const Poller) usize {
        return self.parked.load(.acquire);
    }

    /// Requests eviction of one parked idle connection (non-blocking).
    pub fn evictOne(self: *Poller) bool {
        if (self.parked.load(.acquire) == 0) return false;
        _ = self.evictPending.fetchAdd(1, .acq_rel);
        self.wake();
        return true;
    }

    /// Transfers ownership of `ctx` and `socket` into the readiness poller.
    /// Returns `false` if the poller is unavailable or shutting down (caller
    /// retains ownership).
    pub fn park(self: *Poller, ctx: *anyopaque, socket: *tcp.Socket, deadlineMs: i64) bool {
        if (comptime !supported) return false;
        if (self.thread == null or self.stopping.load(.acquire) or self.failed.load(.acquire)) return false;
        // On Windows, WSAPoll requires a raw Winsock SOCKET (not an AFD handle).
        if (comptime isWindows) {
            if (socket.inner != .winsock) return false;
        } else {
            if (socket.inner != .stream) return false;
        }

        self.mu.lockUncancelable(self.io);
        if (self.stopping.load(.acquire) or self.failed.load(.acquire)) {
            self.mu.unlock(self.io);
            return false;
        }
        socket.parkedInPoller.store(true, .release);
        socket.idleKeepAlive.store(true, .release);
        self.inbox.append(self.allocator, .{
            .ctx = ctx,
            .socket = socket,
            .deadlineMs = deadlineMs,
        }) catch {
            socket.parkedInPoller.store(false, .release);
            socket.idleKeepAlive.store(false, .release);
            self.mu.unlock(self.io);
            return false;
        };
        _ = self.parked.fetchAdd(1, .acq_rel);
        self.mu.unlock(self.io);
        self.wake();
        return true;
    }

    fn openWakeup(self: *Poller) !void {
        if (comptime isWindows) {
            const ws = sys.ws;
            ws.startup();
            const lst = ws.socket(ws.AF_INET, ws.SOCK_STREAM, ws.IPPROTO_TCP);
            if (lst == ws.INVALID_SOCKET) return error.WakeupFailed;
            defer _ = ws.closesocket(lst);
            var sa = ws.sockaddrIn{
                .family = @intCast(ws.AF_INET),
                .port = 0,
                .addr = .{ 127, 0, 0, 1 },
            };
            if (ws.bind(lst, &sa, @sizeOf(ws.sockaddrIn)) == ws.SOCKET_ERROR) return error.WakeupFailed;
            if (ws.listen(lst, 1) == ws.SOCKET_ERROR) return error.WakeupFailed;
            var saLen: i32 = @sizeOf(ws.sockaddrIn);
            if (ws.getsockname(lst, &sa, &saLen) == ws.SOCKET_ERROR) return error.WakeupFailed;
            const wr = ws.socket(ws.AF_INET, ws.SOCK_STREAM, ws.IPPROTO_TCP);
            if (wr == ws.INVALID_SOCKET) return error.WakeupFailed;
            errdefer _ = ws.closesocket(wr);
            if (ws.connect(wr, &sa, @sizeOf(ws.sockaddrIn)) == ws.SOCKET_ERROR) return error.WakeupFailed;
            const rd = ws.accept(lst, null, null);
            if (rd == ws.INVALID_SOCKET) return error.WakeupFailed;
            var one: u32 = 1;
            _ = ws.ioctlsocket(rd, ws.FIONBIO, &one);
            _ = ws.ioctlsocket(wr, ws.FIONBIO, &one);
            const nd: c_int = 1;
            _ = ws.setsockopt(wr, ws.IPPROTO_TCP, ws.TCP_NODELAY, &nd, @sizeOf(c_int));
            self.wakeWinRead = rd;
            self.wakeWinWrite = wr;
        } else if (comptime isLinux) {
            const linux = std.os.linux;
            const ep = linux.epoll_create1(linux.EPOLL.CLOEXEC);
            if (linux.errno(ep) != .SUCCESS) return error.WakeupFailed;
            errdefer _ = linux.close(@intCast(ep));
            const efd = linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC);
            if (linux.errno(efd) != .SUCCESS) return error.WakeupFailed;
            var ev = linux.epoll_event{
                .events = linux.EPOLL.IN,
                .data = .{ .fd = @intCast(efd) },
            };
            const rc = linux.epoll_ctl(@intCast(ep), linux.EPOLL.CTL_ADD, @intCast(efd), &ev);
            if (linux.errno(rc) != .SUCCESS) {
                _ = linux.close(@intCast(efd));
                return error.WakeupFailed;
            }
            self.epollFd = @intCast(ep);
            self.wakeEventFd = @intCast(efd);
        } else if (comptime isBsd) {
            const kq = std.c.kqueue();
            if (kq < 0) return error.WakeupFailed;
            errdefer _ = std.c.close(kq);
            var fds: [2]c_int = undefined;
            if (std.c.pipe(&fds) != 0) return error.WakeupFailed;
            const oNonBlock = @as(c_int, @bitCast(@as(u32, @backingInt(std.c.O.NONBLOCK))));
            _ = std.c.fcntl(fds[0], std.c.F.SETFL, oNonBlock);
            _ = std.c.fcntl(fds[1], std.c.F.SETFL, oNonBlock);
            var change = std.c.Kevent{
                .ident = @intCast(fds[0]),
                .filter = std.c.EVFILT.READ,
                .flags = std.c.EV.ADD,
                .fflags = 0,
                .data = 0,
                .udata = 0,
            };
            if (std.c.kevent(kq, @ptrCast(&change), 1, undefined, 0, null) < 0) {
                _ = std.c.close(fds[0]);
                _ = std.c.close(fds[1]);
                return error.WakeupFailed;
            }
            self.kqueueFd = kq;
            self.wakePipeRead = fds[0];
            self.wakePipeWrite = fds[1];
        }
    }

    fn closeWakeup(self: *Poller) void {
        if (comptime isWindows) {
            if (self.wakeWinRead != sys.ws.INVALID_SOCKET) {
                _ = sys.ws.closesocket(self.wakeWinRead);
                self.wakeWinRead = sys.ws.INVALID_SOCKET;
            }
            if (self.wakeWinWrite != sys.ws.INVALID_SOCKET) {
                _ = sys.ws.closesocket(self.wakeWinWrite);
                self.wakeWinWrite = sys.ws.INVALID_SOCKET;
            }
        } else if (comptime isLinux) {
            if (self.wakeEventFd >= 0) {
                _ = std.os.linux.close(self.wakeEventFd);
                self.wakeEventFd = -1;
            }
            if (self.epollFd >= 0) {
                _ = std.os.linux.close(self.epollFd);
                self.epollFd = -1;
            }
        } else if (comptime isBsd) {
            if (self.wakePipeRead >= 0) {
                _ = std.c.close(self.wakePipeRead);
                self.wakePipeRead = -1;
            }
            if (self.wakePipeWrite >= 0) {
                _ = std.c.close(self.wakePipeWrite);
                self.wakePipeWrite = -1;
            }
            if (self.kqueueFd >= 0) {
                _ = std.c.close(self.kqueueFd);
                self.kqueueFd = -1;
            }
        }
    }

    fn wake(self: *Poller) void {
        if (comptime isWindows) {
            if (self.wakeWinWrite == sys.ws.INVALID_SOCKET) return;
            const b = [_]u8{1};
            _ = sys.ws.send(self.wakeWinWrite, &b, 1, 0);
        } else if (comptime isLinux) {
            if (self.wakeEventFd < 0) return;
            const one: u64 = 1;
            _ = std.os.linux.write(self.wakeEventFd, std.mem.asBytes(&one), 8);
        } else if (comptime isBsd) {
            if (self.wakePipeWrite < 0) return;
            const b = [_]u8{1};
            _ = std.c.write(self.wakePipeWrite, &b, 1);
        }
    }

    fn drainInbox(self: *Poller, out: *std.ArrayList(Entry)) void {
        var failed: std.ArrayList(Entry) = .empty;
        self.mu.lockUncancelable(self.io);
        if (self.inbox.items.len > 0) {
            out.appendSlice(self.allocator, self.inbox.items) catch {
                // Swap out before unlocking so `onClose` (which acquires
                // `server.connsMu`) never runs while holding `poller.mu`
                // (avoids ABBA deadlock with `Server.stop()`).
                failed = self.inbox;
                self.inbox = .empty;
            };
            self.inbox.clearRetainingCapacity();
        }
        self.mu.unlock(self.io);
        for (failed.items) |entry| {
            _ = self.parked.fetchSub(1, .acq_rel);
            entry.socket.parkedInPoller.store(false, .release);
            entry.socket.idleKeepAlive.store(false, .release);
            self.onClose(entry.ctx);
        }
        failed.deinit(self.allocator);
    }

    fn runLoop(self: *Poller) void {
        if (comptime isWindows) {
            self.runWindows();
        } else if (comptime isLinux) {
            self.runLinux();
        } else if (comptime isBsd) {
            self.runBsd();
        }
    }

    fn runWindows(self: *Poller) void {
        const ws = sys.ws;
        var entries: std.ArrayList(Entry) = .empty;
        defer entries.deinit(self.allocator);
        var fds: std.ArrayList(ws.WSAPOLLFD) = .empty;
        defer fds.deinit(self.allocator);
        var incoming: std.ArrayList(Entry) = .empty;
        defer incoming.deinit(self.allocator);

        fds.append(self.allocator, .{
            .fd = self.wakeWinRead,
            .events = ws.POLLRDNORM,
            .revents = 0,
        }) catch {
            // Mark failed under `mu` so future `park()` calls immediately
            // return `false` instead of leaking connections into a dead inbox.
            self.mu.lockUncancelable(self.io);
            self.failed.store(true, .release);
            self.stopping.store(true, .release);
            var leftover = self.inbox;
            self.inbox = .empty;
            self.mu.unlock(self.io);
            for (leftover.items) |entry| {
                _ = self.parked.fetchSub(1, .acq_rel);
                entry.socket.parkedInPoller.store(false, .release);
                entry.socket.idleKeepAlive.store(false, .release);
                self.onClose(entry.ctx);
            }
            leftover.deinit(self.allocator);
            return;
        };

        while (!self.stopping.load(.acquire)) {
            incoming.clearRetainingCapacity();
            self.drainInbox(&incoming);
            for (incoming.items) |entry| {
                const sockFd = entry.socket.inner.winsock;
                fds.append(self.allocator, .{
                    .fd = sockFd,
                    .events = ws.POLLRDNORM,
                    .revents = 0,
                }) catch {
                    _ = self.parked.fetchSub(1, .acq_rel);
                    entry.socket.parkedInPoller.store(false, .release);
                    entry.socket.idleKeepAlive.store(false, .release);
                    self.onClose(entry.ctx);
                    continue;
                };
                entries.append(self.allocator, entry) catch {
                    _ = fds.pop();
                    _ = self.parked.fetchSub(1, .acq_rel);
                    entry.socket.parkedInPoller.store(false, .release);
                    entry.socket.idleKeepAlive.store(false, .release);
                    self.onClose(entry.ctx);
                };
            }

            // Honor eviction requests from maxActive pressure.
            var evictN = self.evictPending.swap(0, .acq_rel);
            while (evictN > 0 and entries.items.len > 0) : (evictN -= 1) {
                const entry = entries.swapRemove(0);
                _ = fds.swapRemove(1);
                _ = self.parked.fetchSub(1, .acq_rel);
                entry.socket.parkedInPoller.store(false, .release);
                entry.socket.idleKeepAlive.store(false, .release);
                self.onClose(entry.ctx);
            }

            const now = clock.monotonicMillis(self.io);
            var waitMs: i32 = 100;
            var idx: usize = 0;
            while (idx < entries.items.len) {
                const e = entries.items[idx];
                if (now >= e.deadlineMs) {
                    const expired = entries.swapRemove(idx);
                    _ = fds.swapRemove(idx + 1);
                    _ = self.parked.fetchSub(1, .acq_rel);
                    expired.socket.parkedInPoller.store(false, .release);
                    expired.socket.idleKeepAlive.store(false, .release);
                    self.onClose(expired.ctx);
                    continue;
                }
                const rem = e.deadlineMs - now;
                if (rem < waitMs) waitMs = @intCast(@max(1, rem));
                idx += 1;
            }

            fds.items[0].revents = 0;
            const rc = ws.WSAPoll(fds.items.ptr, @intCast(fds.items.len), waitMs);
            if (rc <= 0) continue;

            if (fds.items[0].revents != 0) {
                var drain: [64]u8 = undefined;
                while (ws.recv(self.wakeWinRead, &drain, drain.len, 0) > 0) {}
            }

            var j: usize = entries.items.len;
            while (j > 0) {
                j -= 1;
                const rev = fds.items[j + 1].revents;
                if (rev == 0) continue;
                fds.items[j + 1].revents = 0;
                const ready = entries.swapRemove(j);
                _ = fds.swapRemove(j + 1);
                _ = self.parked.fetchSub(1, .acq_rel);
                ready.socket.parkedInPoller.store(false, .release);
                ready.socket.idleKeepAlive.store(false, .release);
                if ((rev & ws.POLLNVAL) != 0) {
                    self.onClose(ready.ctx);
                } else {
                    self.onReady(ready.ctx);
                }
            }
        }

        for (entries.items) |entry| {
            _ = self.parked.fetchSub(1, .acq_rel);
            entry.socket.parkedInPoller.store(false, .release);
            entry.socket.idleKeepAlive.store(false, .release);
            self.onClose(entry.ctx);
        }
    }

    fn runLinux(self: *Poller) void {
        const linux = std.os.linux;
        var map = std.AutoHashMap(linux.fd_t, Entry).init(self.allocator);
        defer map.deinit();
        var incoming: std.ArrayList(Entry) = .empty;
        defer incoming.deinit(self.allocator);
        var events: [256]linux.epoll_event = undefined;
        var toDrop: std.ArrayList(linux.fd_t) = .empty;
        defer toDrop.deinit(self.allocator);

        while (!self.stopping.load(.acquire)) {
            incoming.clearRetainingCapacity();
            self.drainInbox(&incoming);
            for (incoming.items) |entry| {
                const fd = entry.socket.inner.stream.socket.handle;
                var ev = linux.epoll_event{
                    .events = linux.EPOLL.IN | linux.EPOLL.ONESHOT,
                    .data = .{ .fd = fd },
                };
                const rc = linux.epoll_ctl(self.epollFd, linux.EPOLL.CTL_ADD, fd, &ev);
                if (linux.errno(rc) != .SUCCESS) {
                    _ = self.parked.fetchSub(1, .acq_rel);
                    entry.socket.parkedInPoller.store(false, .release);
                    entry.socket.idleKeepAlive.store(false, .release);
                    self.onClose(entry.ctx);
                    continue;
                }
                map.put(fd, entry) catch {
                    _ = linux.epoll_ctl(self.epollFd, linux.EPOLL.CTL_DEL, fd, null);
                    _ = self.parked.fetchSub(1, .acq_rel);
                    entry.socket.parkedInPoller.store(false, .release);
                    entry.socket.idleKeepAlive.store(false, .release);
                    self.onClose(entry.ctx);
                };
            }

            const now = clock.monotonicMillis(self.io);
            var evictN = self.evictPending.swap(0, .acq_rel);
            var waitMs: i32 = 100;
            toDrop.clearRetainingCapacity();
            var it = map.iterator();
            while (it.next()) |kv| {
                if (evictN > 0 or now >= kv.value_ptr.deadlineMs) {
                    if (evictN > 0) evictN -= 1;
                    toDrop.append(self.allocator, kv.key_ptr.*) catch {};
                    continue;
                }
                const rem = kv.value_ptr.deadlineMs - now;
                if (rem < waitMs) waitMs = @intCast(@max(1, rem));
            }
            for (toDrop.items) |fd| {
                if (map.fetchRemove(fd)) |kv| {
                    _ = linux.epoll_ctl(self.epollFd, linux.EPOLL.CTL_DEL, fd, null);
                    _ = self.parked.fetchSub(1, .acq_rel);
                    kv.value.socket.parkedInPoller.store(false, .release);
                    kv.value.socket.idleKeepAlive.store(false, .release);
                    self.onClose(kv.value.ctx);
                }
            }

            const n = linux.epoll_wait(self.epollFd, &events, events.len, waitMs);
            if (linux.errno(n) != .SUCCESS or n == 0) continue;
            for (events[0..n]) |ev| {
                const fd = ev.data.fd;
                if (fd == self.wakeEventFd) {
                    var cnt: u64 = 0;
                    _ = linux.read(self.wakeEventFd, std.mem.asBytes(&cnt), 8);
                    continue;
                }
                if (map.fetchRemove(fd)) |kv| {
                    _ = linux.epoll_ctl(self.epollFd, linux.EPOLL.CTL_DEL, fd, null);
                    _ = self.parked.fetchSub(1, .acq_rel);
                    kv.value.socket.parkedInPoller.store(false, .release);
                    kv.value.socket.idleKeepAlive.store(false, .release);
                    self.onReady(kv.value.ctx);
                }
            }
        }

        var it = map.valueIterator();
        while (it.next()) |entry| {
            _ = self.parked.fetchSub(1, .acq_rel);
            entry.socket.parkedInPoller.store(false, .release);
            entry.socket.idleKeepAlive.store(false, .release);
            self.onClose(entry.ctx);
        }
    }

    fn runBsd(self: *Poller) void {
        var map = std.AutoHashMap(c_int, Entry).init(self.allocator);
        defer map.deinit();
        var incoming: std.ArrayList(Entry) = .empty;
        defer incoming.deinit(self.allocator);
        var events: [256]std.c.Kevent = undefined;
        var toDrop: std.ArrayList(c_int) = .empty;
        defer toDrop.deinit(self.allocator);

        while (!self.stopping.load(.acquire)) {
            incoming.clearRetainingCapacity();
            self.drainInbox(&incoming);
            for (incoming.items) |entry| {
                const fd = entry.socket.inner.stream.socket.handle;
                var ch = std.c.Kevent{
                    .ident = @intCast(fd),
                    .filter = std.c.EVFILT.READ,
                    .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
                    .fflags = 0,
                    .data = 0,
                    .udata = 0,
                };
                if (std.c.kevent(self.kqueueFd, @ptrCast(&ch), 1, undefined, 0, null) < 0) {
                    _ = self.parked.fetchSub(1, .acq_rel);
                    entry.socket.parkedInPoller.store(false, .release);
                    entry.socket.idleKeepAlive.store(false, .release);
                    self.onClose(entry.ctx);
                    continue;
                }
                map.put(fd, entry) catch {
                    var del = std.c.Kevent{
                        .ident = @intCast(fd),
                        .filter = std.c.EVFILT.READ,
                        .flags = std.c.EV.DELETE,
                        .fflags = 0,
                        .data = 0,
                        .udata = 0,
                    };
                    _ = std.c.kevent(self.kqueueFd, @ptrCast(&del), 1, undefined, 0, null);
                    _ = self.parked.fetchSub(1, .acq_rel);
                    entry.socket.parkedInPoller.store(false, .release);
                    entry.socket.idleKeepAlive.store(false, .release);
                    self.onClose(entry.ctx);
                };
            }

            const now = clock.monotonicMillis(self.io);
            var evictN = self.evictPending.swap(0, .acq_rel);
            var waitMs: i64 = 100;
            toDrop.clearRetainingCapacity();
            var it = map.iterator();
            while (it.next()) |kv| {
                if (evictN > 0 or now >= kv.value_ptr.deadlineMs) {
                    if (evictN > 0) evictN -= 1;
                    toDrop.append(self.allocator, kv.key_ptr.*) catch {};
                    continue;
                }
                const rem = kv.value_ptr.deadlineMs - now;
                if (rem < waitMs) waitMs = @max(1, rem);
            }
            for (toDrop.items) |fd| {
                if (map.fetchRemove(fd)) |kv| {
                    var del = std.c.Kevent{
                        .ident = @intCast(fd),
                        .filter = std.c.EVFILT.READ,
                        .flags = std.c.EV.DELETE,
                        .fflags = 0,
                        .data = 0,
                        .udata = 0,
                    };
                    _ = std.c.kevent(self.kqueueFd, @ptrCast(&del), 1, undefined, 0, null);
                    _ = self.parked.fetchSub(1, .acq_rel);
                    kv.value.socket.parkedInPoller.store(false, .release);
                    kv.value.socket.idleKeepAlive.store(false, .release);
                    self.onClose(kv.value.ctx);
                }
            }

            var ts = std.c.timespec{
                .sec = @intCast(@divTrunc(waitMs, 1000)),
                .nsec = @intCast(@rem(waitMs, 1000) * std.time.ns_per_ms),
            };
            const n = std.c.kevent(self.kqueueFd, undefined, 0, &events, events.len, &ts);
            if (n <= 0) continue;
            for (events[0..@intCast(n)]) |ev| {
                const fd: c_int = @intCast(ev.ident);
                if (fd == self.wakePipeRead) {
                    var drain: [64]u8 = undefined;
                    while (std.c.read(self.wakePipeRead, &drain, drain.len) > 0) {}
                    continue;
                }
                if (map.fetchRemove(fd)) |kv| {
                    _ = self.parked.fetchSub(1, .acq_rel);
                    kv.value.socket.parkedInPoller.store(false, .release);
                    kv.value.socket.idleKeepAlive.store(false, .release);
                    self.onReady(kv.value.ctx);
                }
            }
        }

        var it = map.valueIterator();
        while (it.next()) |entry| {
            _ = self.parked.fetchSub(1, .acq_rel);
            entry.socket.parkedInPoller.store(false, .release);
            entry.socket.idleKeepAlive.store(false, .release);
            self.onClose(entry.ctx);
        }
    }
};
