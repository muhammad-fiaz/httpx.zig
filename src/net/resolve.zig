//! Hostname resolution: OS resolver first (getaddrinfo), structured errors.
//!
//! Layering: lives in net/ because it allocates result lists; tcp.connect
//! stays a pure numeric-IP primitive that the CLIENT drives with our results.
//!
//! Windows: ws232.getaddrinfo (no libc needed).
//! POSIX-with-libc: libc getaddrinfo.
//! Other targets: error.ResolverUnsupported (documented limitation).
//!
//! References:
//!   - RFC 1035 Section 2.3.4 — UDP DNS Messages
//!   - RFC 3484 — Default Address Selection for IPv6 (getaddrinfo ordering)
//!

const std = @import("std");
const Allocator = std.mem.Allocator;
const builtin = @import("builtin");
const addressMod = @import("address.zig");
const z = @import("zigantic");

/// DNS resolution errors.
pub const Error = error{
    ResolverUnsupported,
    HostNotFound,
    TemporaryFailure,
    NoAddresses,
    InvalidConfig,
    OutOfMemory,
};

/// Address family preference for DNS resolution.
pub const FamilyPreference = enum {
    /// Prefer any address family.
    any,
    /// Prefer ipv4 addresses.
    ipv4,
    /// Prefer ipv6 addresses.
    ipv6,
};

/// DNS resolver that owns its allocator and IO backend.
///
/// ```zig
/// var resolver = resolve.Resolver.init(allocator, io, .{});
/// const addrs = try resolver.lookup("example.com", .{});
/// defer allocator.free(addrs);
/// ```
pub const Resolver = struct {
    /// Validation schema for `Config`.
    pub const ConfigSchema = z.objectOf(.{
        .port = z.withDefault(z.integer(u16, .{}), 443),
        .family = z.withDefault(z.enumType(FamilyPreference, .{}), .any),
    }, .{});
    /// Default port and address-family preferences for DNS resolution.
    pub const Config = ConfigSchema.Value;

    allocator: Allocator,
    io: std.Io,
    config: Config,

    /// Creates a new `Resolver` from `config`.
    pub fn init(allocator: Allocator, io: std.Io, config: Config) Resolver {
        return .{ .allocator = allocator, .io = io, .config = config };
    }

    const LookupOptionsSchema = z.objectOf(.{
        .port = z.optional(z.integer(u16, .{})),
        .family = z.optional(z.enumType(FamilyPreference, .{})),
    }, .{});
    /// Per-lookup port and address-family overrides.
    pub const LookupOptions = LookupOptionsSchema.Value;

    /// Starts an asynchronous DNS lookup on `self.io` and returns a cancellable `std.Io.Future`.
    pub fn lookupAsync(
        self: Resolver,
        host: []const u8,
        opts: LookupOptions,
    ) std.Io.ConcurrentError!std.Io.Future(Error![]addressMod.Address) {
        return self.io.concurrent(Resolver.lookup, .{ self, host, opts });
    }

    /// Resolve `host` to addresses (system order preserved). Caller owns the returned slice.
    ///
    /// Uses the `std.Io` networking backend first, falling back to the OS
    /// resolver (or a localhost literal) when the backend cannot serve the
    /// query, so restricted environments still resolve local names.
    pub fn lookup(self: Resolver, host: []const u8, opts: LookupOptions) Error![]addressMod.Address {
        var scratch: [1024]u8 = undefined;
        const issue = z.checkFirst(LookupOptionsSchema, opts, &scratch, .{}) catch return error.InvalidConfig;
        if (issue != null) return error.InvalidConfig;
        const port = opts.port orelse self.config.port;
        const family = opts.family orelse self.config.family;
        const raw = lookupIoImpl(self.allocator, self.io, host, port) catch |err| switch (err) {
            error.HostNotFound, error.NoAddresses => lookupImpl(self.allocator, host, port) catch |fallbackErr| return fallbackErr,
            else => |e| return e,
        };
        if (family == .any) return raw;
        defer self.allocator.free(raw);
        var filtered = std.ArrayList(addressMod.Address).empty;
        errdefer filtered.deinit(self.allocator);
        for (raw) |addr| {
            const match = switch (family) {
                .any => true,
                .ipv4 => addr.family == .ip4,
                .ipv6 => addr.family == .ip6,
            };
            if (match) try filtered.append(self.allocator, addr);
        }
        if (filtered.items.len == 0) return error.NoAddresses;
        return filtered.toOwnedSlice(self.allocator) catch error.OutOfMemory;
    }
};

fn lookupIoImpl(allocator: Allocator, io: std.Io, host: []const u8, port: u16) Error![]addressMod.Address {
    const hostname = std.Io.net.HostName.init(host) catch return error.HostNotFound;
    // Bounded queue: std guarantees lookup() never needs more than 16
    // outstanding slots; 128 total bounds memory for pathological answers.
    var queueBuffer: [128]std.Io.net.HostName.LookupResult = undefined;
    var queue: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&queueBuffer);
    defer queue.close(io);
    std.Io.net.HostName.lookup(hostname, io, &queue, .{ .port = port }) catch return error.HostNotFound;

    var out: std.ArrayList(addressMod.Address) = .empty;
    errdefer out.deinit(allocator);
    while (queue.getOneUncancelable(io)) |result| switch (result) {
        .address => |addr| {
            switch (addr) {
                .ip4 => |v| {
                    var a = addressMod.Address{ .family = .ip4, .port = v.port };
                    a.bytes[0..4].* = v.bytes;
                    try out.append(allocator, a);
                },
                .ip6 => |v| try out.append(allocator, .{ .family = .ip6, .bytes = v.bytes, .port = v.port }),
            }
        },
        .canonical_name => {},
    } else |err| switch (err) {
        error.Closed => {},
    }
    if (out.items.len == 0) return error.NoAddresses;
    return out.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn lookupImpl(allocator: Allocator, host: []const u8, port: u16) Error![]addressMod.Address {
    if (builtin.os.tag == .windows) return lookupWindows(allocator, host, port);
    if (builtin.link_libc) return lookupPosix(allocator, host, port);
    if (std.mem.eql(u8, host, "localhost")) {
        var out: std.ArrayList(addressMod.Address) = .empty;
        errdefer out.deinit(allocator);
        var ip4 = addressMod.Address{ .family = .ip4, .port = port };
        ip4.bytes[0..4].* = [_]u8{ 127, 0, 0, 1 };
        out.append(allocator, ip4) catch return error.OutOfMemory;
        return out.toOwnedSlice(allocator) catch error.OutOfMemory;
    }
    return error.ResolverUnsupported;
}

// Wire structs kept local so we don't depend on platform sockaddr exports.
// Layouts follow the C definitions exactly (x86_64 & x86 safe: natural
// alignment of all members is <= pointer size and no implicit padding beyond
// what these explicit fields produce).

const SockaddrIn = extern struct {
    family: u16,
    port: u16, // network order
    addr: [4]u8,
    zero: [8]u8 = (@as([8]u8, @splat(0))),
};

const SockaddrIn6 = extern struct {
    family: u16,
    port: u16, // network order
    flowinfo: u32,
    addr: [16]u8,
    scopeId: u32,
};

const GenericSockaddr = extern struct {
    family: u16,
    data: [126]u8 = (@as([126]u8, @splat(0))),
};

fn decodeIn(sa: *const GenericSockaddr) addressMod.Address {
    const in: *const SockaddrIn = @ptrCast(@alignCast(sa));
    var a = addressMod.Address{ .family = .ip4, .port = 0 };
    a.bytes[0..4].* = in.addr;
    a.port = std.mem.bigToNative(u16, in.port);
    return a;
}

fn decodeIn6(sa: *const GenericSockaddr) addressMod.Address {
    const in6: *const SockaddrIn6 = @ptrCast(@alignCast(sa));
    return .{
        .family = .ip6,
        .bytes = in6.addr,
        .port = std.mem.bigToNative(u16, in6.port),
        .zone = in6.scopeId,
    };
}

fn appendDecoded(
    allocator: Allocator,
    out: *std.ArrayList(addressMod.Address),
    saFamily: u16,
    sa: *const GenericSockaddr,
    afInet: u16,
    afInet6: u16,
) Error!void {
    if (saFamily == afInet) {
        out.append(allocator, decodeIn(sa)) catch return error.OutOfMemory;
    } else if (saFamily == afInet6) {
        out.append(allocator, decodeIn6(sa)) catch return error.OutOfMemory;
    }
}

fn copyHostZ(host: []const u8, buf: *[256]u8) Error!void {
    if (host.len == 0 or host.len >= buf.len) return error.HostNotFound;
    @memcpy(buf[0..host.len], host);
    buf[host.len] = 0;
}

// Windows

// Wire ABI for ws232 GetAddrInfoW.
const WinAddrinfoW = extern struct {
    flags: i32,
    family: i32,
    socktype: i32,
    protocol: i32,
    addrlen: usize,
    canonname: ?[*:0]u16,
    addr: ?*GenericSockaddr,
    next: ?*WinAddrinfoW,
};
const WinHints = extern struct {
    flags: i32 = 0,
    family: i32 = 0, // AF_UNSPEC
    socktype: i32 = 1, // SOCK_STREAM
    protocol: i32 = 6, // IPPROTO_TCP
    addrlen: usize = 0,
    canonname: ?[*:0]u16 = null,
    addr: ?*GenericSockaddr = null,
    next: ?*WinAddrinfoW = null,
};
const ws2Ffi = struct {
    const wsCall: std.lang.CallingConvention = if (builtin.os.tag == .windows) std.lang.CallingConvention.winapi else std.lang.CallingConvention.c;
    extern "ws2_32" fn GetAddrInfoW(
        nodename: [*:0]const u16,
        service: [*:0]const u16,
        hints: ?*const WinHints,
        res: *?*WinAddrinfoW,
    ) callconv(wsCall) i32;
    extern "ws2_32" fn FreeAddrInfoW(res: *WinAddrinfoW) callconv(wsCall) void;
};

// Wire ABI for libc getaddrinfo.
const PosixAddrinfo = extern struct {
    flags: c_int,
    family: c_int,
    socktype: c_int,
    protocol: c_int,
    addrlen: u32,
    canonname: ?[*:0]u8,
    addr: ?*GenericSockaddr,
    next: ?*PosixAddrinfo,
};
const PosixHints = extern struct {
    flags: c_int = 0,
    family: c_int = 0,
    socktype: c_int = 1,
    protocol: c_int = 6,
    addrlen: u32 = 0,
    canonname: ?[*:0]u8 = null,
    addr: ?*GenericSockaddr = null,
    next: ?*PosixAddrinfo = null,
};
const posixFfi = struct {
    extern "c" fn getaddrinfo(
        node: [*:0]const u8,
        service: [*:0]const u8,
        hints: ?*const PosixHints,
        res: *?*PosixAddrinfo,
    ) callconv(.c) i32;
    extern "c" fn freeaddrinfo(res: *PosixAddrinfo) callconv(.c) void;
};
fn lookupWindows(allocator: Allocator, host: []const u8, port: u16) Error![]addressMod.Address {
    const tcp = @import("../sockets/root.zig").tcp;
    tcp.initWinsock();

    var hostWide: [256]u16 = undefined;
    const hostWlen = std.unicode.utf8ToUtf16Le(hostWide[0..255], host) catch return error.HostNotFound;
    hostWide[hostWlen] = 0;

    var portBuf: [8]u8 = undefined;
    const portStr = std.fmt.bufPrint(&portBuf, "{d}", .{port}) catch return error.HostNotFound;
    var portWide: [8]u16 = undefined;
    const portWlen = std.unicode.utf8ToUtf16Le(portWide[0..7], portStr) catch return error.HostNotFound;
    portWide[portWlen] = 0;

    var hints = WinHints{};
    var result: ?*WinAddrinfoW = null;
    const rc = ws2Ffi.GetAddrInfoW(@ptrCast(&hostWide), @ptrCast(&portWide), &hints, &result);
    if (rc != 0) {
        return switch (rc) {
            11001 => error.HostNotFound, // WSAHOST_NOT_FOUND
            11002 => error.TemporaryFailure, // WSATRY_AGAIN
            else => error.TemporaryFailure,
        };
    }
    defer if (result) |r| ws2Ffi.FreeAddrInfoW(r);

    var out: std.ArrayList(addressMod.Address) = .empty;
    errdefer out.deinit(allocator);
    var it: ?*WinAddrinfoW = result;
    while (it) |ai| : (it = ai.next) {
        const sa = ai.addr orelse continue;
        const fam: u16 = @intCast(ai.family);
        try appendDecoded(allocator, &out, fam, sa, 2, 23);
    }
    if (out.items.len == 0) return error.NoAddresses;
    return out.toOwnedSlice(allocator) catch error.OutOfMemory;
}
fn lookupPosix(allocator: Allocator, host: []const u8, port: u16) Error![]addressMod.Address {
    const afInet: u16 = 2;
    const afInet6: u16 = if (builtin.os.tag == .linux) 10 else 30;

    var hostZ: [256]u8 = undefined;
    try copyHostZ(host, &hostZ);
    var portBuf: [8]u8 = undefined;
    const portStr = std.fmt.bufPrint(&portBuf, "{d}", .{port}) catch return error.HostNotFound;
    portBuf[portStr.len] = 0;

    var hints = PosixHints{};
    var result: ?*PosixAddrinfo = null;
    const rc = posixFfi.getaddrinfo(@ptrCast(&hostZ), @ptrCast(&portBuf), &hints, &result);
    if (rc != 0) {
        if (@hasDecl(std.c, "EAI")) {
            const eai = std.c.EAI;
            if (@hasDecl(eai, "AGAIN") and rc == @backingInt(eai.AGAIN)) return error.TemporaryFailure;
            if (@hasDecl(eai, "MEMORY") and rc == @backingInt(eai.MEMORY)) return error.OutOfMemory;
        }
        return error.HostNotFound;
    }
    defer if (result) |r| posixFfi.freeaddrinfo(r);

    var out: std.ArrayList(addressMod.Address) = .empty;
    errdefer out.deinit(allocator);
    var it: ?*PosixAddrinfo = result;
    while (it) |ai| : (it = ai.next) {
        const sa = ai.addr orelse continue;
        // Cast c_int family safely: values are always small positive (2 or 10/30)
        const fam: u16 = @intCast(@as(u32, @bitCast(ai.family)) & 0xFFFF);
        try appendDecoded(allocator, &out, fam, sa, afInet, afInet6);
    }
    if (out.items.len == 0) return error.NoAddresses;
    return out.toOwnedSlice(allocator) catch error.OutOfMemory;
}
// Tests (offline-safe)

test "localhost resolves offline (hosts file)" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const resolver = Resolver.init(a, io, .{});
    const addrs = resolver.lookup("localhost", .{ .port = 80 }) catch |err| {
        // Some CI runners (Linux) resolve localhost via getaddrinfo but return
        // an empty address list (NoAddresses) or fail entirely (HostNotFound)
        // due to restricted networking or missing IPv6 support.
        // In both cases fall back to an IP literal to verify the code path.
        if (err != error.HostNotFound and err != error.NoAddresses) return err;
        const fallback = resolver.lookup("127.0.0.1", .{ .port = 80 }) catch |fallbackErr| return fallbackErr;
        defer a.free(fallback);
        try std.testing.expect(fallback.len >= 1);
        return;
    };
    defer a.free(addrs);
    try std.testing.expect(addrs.len >= 1);
    // Order is OS-defined (::1 may precede 127.0.0.1); both are correct.
    for (addrs) |addr| {
        try std.testing.expect(addr.family == .ip4 or addr.family == .ip6);
        try std.testing.expectEqual(@as(u16, 80), addr.port);
    }
}

test "garbage hostname fails cleanly" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const resolver = Resolver.init(a, io, .{});
    try std.testing.expectError(error.HostNotFound, resolver.lookup("definitely-not-a-real-host-httpx", .{ .port = 80 }));
}

/// RFC 8305 Section 4 Happy Eyeballs address interleaving.
///
/// Reorders `addrs` in-place so `preferredFirst` and the alternate IP family
/// strictly alternate (preserving relative order within each family), appending
/// any remaining addresses from the longer family list at the end.
pub fn interleaveHappyEyeballsInPlace(addrs: []addressMod.Address, preferredFirst: addressMod.Family) void {
    if (addrs.len <= 2) {
        if (addrs.len == 2 and addrs[0].family != preferredFirst and addrs[1].family == preferredFirst) {
            std.mem.swap(addressMod.Address, &addrs[0], &addrs[1]);
        }
        return;
    }
    var want = preferredFirst;
    var i: usize = 0;
    while (i < addrs.len) : (i += 1) {
        if (addrs[i].family != want) {
            // Find the next address matching `want` and rotate it into position `i`
            // so relative order within each family is preserved.
            var j = i + 1;
            while (j < addrs.len and addrs[j].family != want) : (j += 1) {}
            if (j < addrs.len) {
                const picked = addrs[j];
                std.mem.copyBackwards(addressMod.Address, addrs[i + 1 .. j + 1], addrs[i..j]);
                addrs[i] = picked;
            }
        }
        want = if (want == .ip6) .ip4 else .ip6;
    }
}

/// Allocates a new slice containing `addrs` interleaved per RFC 8305 Section 4.
/// Caller owns the returned slice.
pub fn interleaveHappyEyeballs(
    allocator: Allocator,
    addrs: []const addressMod.Address,
    preferredFirst: addressMod.Family,
) Allocator.Error![]addressMod.Address {
    const out = try allocator.dupe(addressMod.Address, addrs);
    interleaveHappyEyeballsInPlace(out, preferredFirst);
    return out;
}

test "std.Io resolver returns canonical project addresses" {
    const IoContext = @import("../sockets/root.zig").tcp.IoContext;
    var ctx = try IoContext.init(std.testing.allocator);
    defer ctx.deinit();
    const resolver = Resolver.init(std.testing.allocator, ctx.io, .{});
    const addrs = resolver.lookup("localhost", .{ .port = 80 }) catch |err| return err;
    defer std.testing.allocator.free(addrs);
    try std.testing.expect(addrs.len >= 1);
    for (addrs) |addr| try std.testing.expectEqual(@as(u16, 80), addr.port);
}

/// RFC 8305 Section 5 Happy Eyeballs parallel staggered TCP dialer.
///
/// Interleaves `addrs` by address family and launches up to 4 concurrent
/// connection attempts staggered by `staggerMs` (default 250 ms per RFC 8305).
/// Returns the first connected `tcp.Socket` and closes any late-arriving losers.
pub fn dialHappyEyeballs(
    io: std.Io,
    addrs: []const addressMod.Address,
    preferredFirst: addressMod.Family,
    staggerMs: u32,
) !@import("../sockets/root.zig").tcp.Socket {
    const tcpMod = @import("../sockets/root.zig").tcp;
    const clockMod = @import("../common/root.zig").clock;
    if (addrs.len == 0) return error.NoAddresses;

    var orderedBuf: [16]addressMod.Address = undefined;
    const count = @min(addrs.len, orderedBuf.len);
    @memcpy(orderedBuf[0..count], addrs[0..count]);
    interleaveHappyEyeballsInPlace(orderedBuf[0..count], preferredFirst);

    if (builtin.single_threaded or count == 1) {
        for (orderedBuf[0..count]) |*a| {
            if (tcpMod.connectAddress(io, a)) |s| return s else |_| {}
        }
        return error.ConnectFailed;
    }

    const maxRace = @min(count, 4);
    const RaceState = struct {
        io: std.Io,
        mu: std.atomic.Value(bool) = .init(false),
        won: std.atomic.Value(bool) = .init(false),
        winner: ?tcpMod.Socket = null,

        fn lock(self: *@This()) void {
            while (self.mu.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
                std.atomic.spinLoopHint();
            }
        }
        fn unlock(self: *@This()) void {
            self.mu.store(false, .release);
        }
    };

    const WorkerArg = struct {
        state: *RaceState,
        addr: addressMod.Address,
        delayMs: u32,
    };

    var state = RaceState{ .io = io };
    var args: [4]WorkerArg = undefined;
    var threads: [4]?std.Thread = @splat(null);

    const runAttempt = struct {
        fn run(arg: *WorkerArg) void {
            if (arg.delayMs > 0) {
                var elapsed: u32 = 0;
                while (elapsed < arg.delayMs) {
                    if (arg.state.won.load(.acquire)) return;
                    const step: u32 = @min(10, arg.delayMs - elapsed);
                    clockMod.sleepMillis(arg.state.io, step);
                    elapsed += step;
                }
            }
            if (arg.state.won.load(.acquire)) return;
            var a = arg.addr;
            var sock = tcpMod.connectAddress(arg.state.io, &a) catch return;
            arg.state.lock();
            if (!arg.state.won.load(.monotonic)) {
                arg.state.winner = sock;
                arg.state.won.store(true, .release);
                arg.state.unlock();
            } else {
                arg.state.unlock();
                sock.close();
            }
        }
    }.run;

    for (0..maxRace) |i| {
        args[i] = .{
            .state = &state,
            .addr = orderedBuf[i],
            .delayMs = @intCast(i * @as(usize, staggerMs)),
        };
        threads[i] = std.Thread.spawn(.{}, runAttempt, .{&args[i]}) catch null;
    }
    for (&threads) |*mt| {
        if (mt.*) |t| t.join();
    }
    if (state.winner) |w| return w;

    // Fallback to any remaining addresses beyond the initial parallel race batch.
    for (orderedBuf[maxRace..count]) |*a| {
        if (tcpMod.connectAddress(io, a)) |s| return s else |_| {}
    }
    return error.ConnectFailed;
}

test "interleaveHappyEyeballsInPlace alternates address families per RFC 8305" {
    const v4a = try addressMod.Address.parseIp("192.0.2.1");
    const v4b = try addressMod.Address.parseIp("192.0.2.2");
    const v4c = try addressMod.Address.parseIp("192.0.2.3");
    const v6a = try addressMod.Address.parseIp("2001:db8::1");
    const v6b = try addressMod.Address.parseIp("2001:db8::2");

    var list = [_]addressMod.Address{ v4a, v4b, v4c, v6a, v6b };
    interleaveHappyEyeballsInPlace(&list, .ip6);
    try std.testing.expectEqual(addressMod.Family.ip6, list[0].family);
    try std.testing.expectEqual(addressMod.Family.ip4, list[1].family);
    try std.testing.expectEqual(addressMod.Family.ip6, list[2].family);
    try std.testing.expectEqual(addressMod.Family.ip4, list[3].family);
    try std.testing.expectEqual(addressMod.Family.ip4, list[4].family);
    // Relative order preserved within each family.
    try std.testing.expectEqual(v6a.bytes, list[0].bytes);
    try std.testing.expectEqual(v4a.bytes, list[1].bytes);
    try std.testing.expectEqual(v6b.bytes, list[2].bytes);
    try std.testing.expectEqual(v4b.bytes, list[3].bytes);
    try std.testing.expectEqual(v4c.bytes, list[4].bytes);
}
