//! Native TLS 1.2 (RFC 5246 / 5288 / 5746 / 7627 / 7905 / 8422 / 5077)
//! implementation: client, server, AEAD cipher suites, PRF/key schedule,
//! Extended Master Secret, SCSV, downgrade protection, mTLS, session-ID and
//! RFC 5077 ticket resumption, record layer, and handshake wire codec.

const std = @import("std");

pub const cipher = @import("cipher.zig");
pub const client = @import("client.zig");
pub const handshake = @import("handshake.zig");
pub const key_schedule = @import("key_schedule.zig");
pub const record = @import("record.zig");
pub const server = @import("server.zig");
pub const session_cache = @import("session_cache.zig");
pub const ticket = @import("ticket.zig");

pub const wireVersion: u16 = 0x0303;
pub const isNativeSupported: bool = true;

test {
    _ = cipher;
    _ = key_schedule;
    _ = record;
    _ = handshake;
    _ = ticket;
    _ = session_cache;
}

test "native TLS 1.2 full handshake, EMS, mTLS, session resumption, and downgrade sentinel" {
    const tcp = @import("../../../sockets/root.zig").tcp;
    const alpnMod = @import("../common/alpn.zig");
    const certPem = @embedFile("../testdata/localhostCert.pem");
    const keyPem = @embedFile("../testdata/localhostKey.pem");

    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    var store: server.SessionStore = .{};
    defer store.deinit();

    // 1. All 3 AEAD cipher suites + EMS + SCSV + mTLS + session issuance
    var saved: ?client.ClientSession = null;
    defer if (saved) |*s| s.zero();

    for (cipher.DEFAULT_SUITES, 0..) |suite, idx| {
        // This fixture is an ECDSA certificate; RSA suites are exercised by
        // the RSA-certificate test below.
        if (suite.isRsa()) continue;
        var listener = try tcp.Listener.bind(io, 0);
        defer listener.close(io);
        const port = listener.localPort();

        const ServerCtx = struct {
            l: *tcp.Listener,
            io: std.Io,
            a: std.mem.Allocator,
            store: *server.SessionStore,
            requireMtls: bool,
            err: ?anyerror = null,
            gotAlpn: ?alpnMod.Protocol = null,
            gotEms: bool = false,
            gotResumed: bool = false,
            gotMtls: bool = false,
            fn run(ctx: *@This()) void {
                var sock = ctx.l.accept(ctx.io) catch |e| {
                    ctx.err = e;
                    return;
                };
                defer sock.close();
                var conn = server.accept(ctx.a, ctx.io, &sock, .{
                    .certificatePem = certPem,
                    .privateKeyPem = keyPem,
                    .alpn = &.{ .h2, .@"http/1.1" },
                    .clientAuth = if (ctx.requireMtls) .required else .disabled,
                    .clientCaPem = if (ctx.requireMtls) certPem else null,
                    .sessionStore = ctx.store,
                    .tls13Enabled = true,
                }) catch |e| {
                    ctx.err = e;
                    return;
                };
                defer conn.deinit();
                ctx.gotAlpn = conn.alpn();
                ctx.gotEms = conn.extendedMasterSecret;
                ctx.gotResumed = conn.resumed;
                ctx.gotMtls = conn.clientAuthenticated;
                var buf: [64]u8 = undefined;
                const n = conn.read(&buf) catch |e| {
                    ctx.err = e;
                    return;
                };
                conn.writeAll(buf[0..n]) catch |e| {
                    ctx.err = e;
                    return;
                };
                conn.closeNotify();
            }
        };

        var sctx: ServerCtx = .{ .l = &listener, .io = io, .a = a, .store = &store, .requireMtls = (idx == 0) };
        const th = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});

        var cliSock = try tcp.connect(io, "127.0.0.1", port);
        defer cliSock.close();

        const singleSuite = [_]cipher.CipherSuite{suite};
        var cliConn = try client.connect(a, io, &cliSock, "127.0.0.1", .{
            .verify = .none,
            .clientCertPem = if (idx == 0) certPem else null,
            .clientKeyPem = if (idx == 0) keyPem else null,
            .alpn = &.{.@"http/1.1"},
            .cipherSuites = &singleSuite,
        });
        defer cliConn.deinit();

        try std.testing.expect(cliConn.extendedMasterSecret);
        try std.testing.expect(cliConn.renegotiationInfo);
        try std.testing.expectEqual(alpnMod.Protocol.@"http/1.1", cliConn.alpn().?);
        try cliConn.writeAll("ping-tls12");
        var reply: [64]u8 = undefined;
        const n = try cliConn.read(&reply);
        try std.testing.expectEqualStrings("ping-tls12", reply[0..n]);
        if (idx == 0) saved = cliConn.exportSession();
        cliConn.closeNotify();

        th.join();
        if (sctx.err) |e| return e;
        try std.testing.expect(sctx.gotEms);
        if (idx == 0) try std.testing.expect(sctx.gotMtls);
    }

    // 2. Session-ID resumption (abbreviated handshake)
    try std.testing.expect(saved != null);
    {
        var listener = try tcp.Listener.bind(io, 0);
        defer listener.close(io);
        const port = listener.localPort();

        const ResumeSrv = struct {
            l: *tcp.Listener,
            io: std.Io,
            a: std.mem.Allocator,
            store: *server.SessionStore,
            err: ?anyerror = null,
            resumed: bool = false,
            fn run(ctx: *@This()) void {
                var sock = ctx.l.accept(ctx.io) catch |e| {
                    ctx.err = e;
                    return;
                };
                defer sock.close();
                var conn = server.accept(ctx.a, ctx.io, &sock, .{
                    .certificatePem = certPem,
                    .privateKeyPem = keyPem,
                    .sessionStore = ctx.store,
                }) catch |e| {
                    ctx.err = e;
                    return;
                };
                defer conn.deinit();
                ctx.resumed = conn.resumed;
                var buf: [64]u8 = undefined;
                const n = conn.read(&buf) catch |e| {
                    ctx.err = e;
                    return;
                };
                conn.writeAll(buf[0..n]) catch |e| {
                    ctx.err = e;
                    return;
                };
                conn.closeNotify();
            }
        };
        var rctx: ResumeSrv = .{ .l = &listener, .io = io, .a = a, .store = &store };
        const th = try std.Thread.spawn(.{}, ResumeSrv.run, .{&rctx});

        var cliSock = try tcp.connect(io, "127.0.0.1", port);
        defer cliSock.close();
        var cliConn = try client.connect(a, io, &cliSock, "127.0.0.1", .{
            .verify = .none,
            .resumeSession = &saved.?,
        });
        defer cliConn.deinit();
        try std.testing.expect(cliConn.resumed);
        try cliConn.writeAll("resumed-ok");
        var reply: [64]u8 = undefined;
        const n = try cliConn.read(&reply);
        try std.testing.expectEqualStrings("resumed-ok", reply[0..n]);
        cliConn.closeNotify();
        th.join();
        if (rctx.err) |e| return e;
        try std.testing.expect(rctx.resumed);
    }

    // 3. RFC 8446 §4.1.3 downgrade sentinel rejection when caller forbids downgrade
    {
        var listener = try tcp.Listener.bind(io, 0);
        defer listener.close(io);
        const port = listener.localPort();

        const DownSrv = struct {
            l: *tcp.Listener,
            io: std.Io,
            a: std.mem.Allocator,
            fn run(ctx: *@This()) void {
                var sock = ctx.l.accept(ctx.io) catch return;
                defer sock.close();
                var conn = server.accept(ctx.a, ctx.io, &sock, .{
                    .certificatePem = certPem,
                    .privateKeyPem = keyPem,
                    .tls13Enabled = true,
                }) catch return;
                conn.deinit();
            }
        };
        var dctx: DownSrv = .{ .l = &listener, .io = io, .a = a };
        const th = try std.Thread.spawn(.{}, DownSrv.run, .{&dctx});

        var cliSock = try tcp.connect(io, "127.0.0.1", port);
        defer cliSock.close();
        try std.testing.expectError(error.DowngradeDetected, client.connect(a, io, &cliSock, "127.0.0.1", .{
            .verify = .none,
            .rejectDowngrade = true,
        }));
        th.join();
    }
}

test "native TLS 1.2 RSA certificate suites and mutual TLS" {
    const tcp = @import("../../../sockets/root.zig").tcp;
    const certPem = @embedFile("../testdata/localhostRsaCert.pem");
    const keyPem = @embedFile("../testdata/localhostRsaKey.pem");
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    const rsaSuites = [_]cipher.CipherSuite{
        .ecdhe_rsa_aes_128_gcm_sha256,
        .ecdhe_rsa_aes_256_gcm_sha384,
        .ecdhe_rsa_chacha20_poly1305_sha256,
    };
    for (rsaSuites, 0..) |suite, idx| {
        var listener = try tcp.Listener.bind(io, 0);
        defer listener.close(io);
        const port = listener.localPort();
        const ServerCtx = struct {
            l: *tcp.Listener,
            io: std.Io,
            a: std.mem.Allocator,
            requireMtls: bool,
            err: ?anyerror = null,
            gotMtls: bool = false,
            fn run(ctx: *@This()) void {
                var sock = ctx.l.accept(ctx.io) catch |e| {
                    ctx.err = e;
                    return;
                };
                defer sock.close();
                var conn = server.accept(ctx.a, ctx.io, &sock, .{
                    .certificatePem = certPem,
                    .privateKeyPem = keyPem,
                    .clientAuth = if (ctx.requireMtls) .required else .disabled,
                    .clientCaPem = if (ctx.requireMtls) certPem else null,
                }) catch |e| {
                    ctx.err = e;
                    return;
                };
                defer conn.deinit();
                ctx.gotMtls = conn.clientAuthenticated;
                var buf: [64]u8 = undefined;
                const n = conn.read(&buf) catch |e| {
                    ctx.err = e;
                    return;
                };
                conn.writeAll(buf[0..n]) catch |e| {
                    ctx.err = e;
                    return;
                };
                conn.closeNotify();
            }
        };
        var sctx: ServerCtx = .{ .l = &listener, .io = io, .a = a, .requireMtls = idx == 0 };
        const th = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});

        var cliSock = try tcp.connect(io, "127.0.0.1", port);
        defer cliSock.close();
        const single = [_]cipher.CipherSuite{suite};
        var cliConn = try client.connect(a, io, &cliSock, "127.0.0.1", .{
            .verify = .none,
            .clientCertPem = if (idx == 0) certPem else null,
            .clientKeyPem = if (idx == 0) keyPem else null,
            .cipherSuites = &single,
        });
        defer cliConn.deinit();
        try cliConn.writeAll("rsa-tls12");
        var reply: [32]u8 = undefined;
        const n = try cliConn.read(&reply);
        try std.testing.expectEqualStrings("rsa-tls12", reply[0..n]);
        cliConn.closeNotify();
        th.join();
        if (sctx.err) |e| return e;
        if (idx == 0) try std.testing.expect(sctx.gotMtls);
    }
}

test "native TLS 1.2 RFC 5077 ticket issuance, resumption, renewal, and invalid-ticket fallback" {
    const tcp = @import("../../../sockets/root.zig").tcp;
    const alpnMod = @import("../common/alpn.zig");
    const certPem = @embedFile("../testdata/localhostCert.pem");
    const keyPem = @embedFile("../testdata/localhostKey.pem");
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    const keys: ticket.TicketKeys = .{ .current = @splat(0x6B), .previous = null };

    const SrvCtx = struct {
        l: *tcp.Listener,
        io: std.Io,
        a: std.mem.Allocator,
        keys: ticket.TicketKeys,
        err: ?anyerror = null,
        resumed: bool = false,
        gotAlpn: ?alpnMod.Protocol = null,
        fn run(ctx: *@This()) void {
            var sock = ctx.l.accept(ctx.io) catch |e| {
                ctx.err = e;
                return;
            };
            defer sock.close();
            var conn = server.accept(ctx.a, ctx.io, &sock, .{
                .certificatePem = certPem,
                .privateKeyPem = keyPem,
                .alpn = &.{.@"http/1.1"},
                .ticketKeys = ctx.keys,
                .ticketLifetimeSecs = 3600,
            }) catch |e| {
                ctx.err = e;
                return;
            };
            defer conn.deinit();
            ctx.resumed = conn.resumed;
            ctx.gotAlpn = conn.alpn();
            var buf: [64]u8 = undefined;
            const n = conn.read(&buf) catch |e| {
                ctx.err = e;
                return;
            };
            conn.writeAll(buf[0..n]) catch |e| {
                ctx.err = e;
                return;
            };
            conn.closeNotify();
        }
    };

    const runClient = struct {
        fn roundTrip(
            l: *tcp.Listener,
            keys_in: ticket.TicketKeys,
            resume_session: ?*const client.ClientSession,
            payload: []const u8,
            out: *SrvCtx,
            io_in: std.Io,
            a_in: std.mem.Allocator,
        ) !struct { conn_resumed: bool, conn: client.Connection } {
            var ctx: SrvCtx = .{ .l = l, .io = io_in, .a = a_in, .keys = keys_in };
            const th = try std.Thread.spawn(.{}, SrvCtx.run, .{&ctx});
            var cliSock = try tcp.connect(io_in, "127.0.0.1", l.localPort());
            defer cliSock.close();
            var cliConn = try client.connect(a_in, io_in, &cliSock, "127.0.0.1", .{
                .verify = .none,
                .alpn = &.{.@"http/1.1"},
                .resumeSession = resume_session,
            });
            errdefer cliConn.deinit();
            try cliConn.writeAll(payload);
            var reply: [64]u8 = undefined;
            const n = try cliConn.read(&reply);
            try std.testing.expectEqualStrings(payload, reply[0..n]);
            const wasResumed = cliConn.resumed;
            cliConn.closeNotify();
            th.join();
            if (ctx.err) |e| return e;
            out.* = ctx;
            return .{ .conn_resumed = wasResumed, .conn = cliConn };
        }
    };

    // 1. Full handshake: client offers the empty extension and receives a ticket.
    {
        var listener = try tcp.Listener.bind(io, 0);
        defer listener.close(io);
        var sctx: SrvCtx = undefined;
        var r = try runClient.roundTrip(&listener, keys, null, "ticket-full", &sctx, io, a);
        defer r.conn.deinit();
        try std.testing.expect(!r.conn_resumed);
        try std.testing.expect(!sctx.resumed);
        try std.testing.expectEqual(alpnMod.Protocol.@"http/1.1", sctx.gotAlpn.?);
        const first = r.conn.exportSession() orelse return error.TlsHandshakeFailed;
        var saved = first;
        defer saved.zero();
        try std.testing.expectEqual(@as(usize, ticket.ticketBlobLen), saved.ticket().len);
        try std.testing.expectEqual(@as(usize, 0), saved.id().len);
        try std.testing.expectEqual(@as(u32, 3600), saved.ticketLifetimeSecs);
        try std.testing.expect(saved.ticketUsable(std.Io.Clock.Timestamp.now(io, .real).raw.toMilliseconds()));

        // 2. Ticket resumption with renewed ticket.
        var sctx2: SrvCtx = undefined;
        var r2 = try runClient.roundTrip(&listener, keys, &saved, "ticket-resume", &sctx2, io, a);
        defer r2.conn.deinit();
        try std.testing.expect(r2.conn_resumed);
        try std.testing.expect(sctx2.resumed);
        const renewedOpt = r2.conn.exportSession();
        try std.testing.expect(renewedOpt != null);
        var renewed = renewedOpt.?;
        defer renewed.zero();
        try std.testing.expectEqual(@as(usize, ticket.ticketBlobLen), renewed.ticket().len);
        try std.testing.expect(!std.mem.eql(u8, saved.ticket(), renewed.ticket()));

        // 3. Renewed ticket works for another resumption.
        var sctx3: SrvCtx = undefined;
        var r3 = try runClient.roundTrip(&listener, keys, &renewed, "ticket-reuse", &sctx3, io, a);
        defer r3.conn.deinit();
        try std.testing.expect(r3.conn_resumed);
        try std.testing.expect(sctx3.resumed);

        // 4. A tampered ticket falls back to a full handshake and issues a
        // fresh ticket from the same server keys.
        var bad = renewed;
        defer bad.zero();
        bad.ticketBuf[0] ^= 0xFF;
        var sctx4: SrvCtx = undefined;
        var r4 = try runClient.roundTrip(&listener, keys, &bad, "ticket-bad", &sctx4, io, a);
        defer r4.conn.deinit();
        try std.testing.expect(!r4.conn_resumed);
        try std.testing.expect(!sctx4.resumed);
        const freshOpt = r4.conn.exportSession();
        try std.testing.expect(freshOpt != null);
        var fresh = freshOpt.?;
        defer fresh.zero();
        try std.testing.expectEqual(@as(usize, ticket.ticketBlobLen), fresh.ticket().len);
        try std.testing.expect(!std.mem.eql(u8, renewed.ticket(), fresh.ticket()));

        // 5. An expired client-held ticket is not offered; full handshake runs
        // and the server issues a new ticket.
        var expired = fresh;
        defer expired.zero();
        expired.ticketIssuedMs = 0;
        expired.ticketLifetimeSecs = 1;
        var sctx5: SrvCtx = undefined;
        var r5 = try runClient.roundTrip(&listener, keys, &expired, "ticket-expired", &sctx5, io, a);
        defer r5.conn.deinit();
        try std.testing.expect(!r5.conn_resumed);
        try std.testing.expect(!sctx5.resumed);
        try std.testing.expect(r5.conn.exportSession() != null);

        // 6. A ticket sealed with different server keys is rejected and
        // replaced after a full handshake.
        const other_keys: ticket.TicketKeys = .{ .current = @splat(0x7C) };
        var sctx6: SrvCtx = undefined;
        var r6 = try runClient.roundTrip(&listener, other_keys, &fresh, "ticket-other-keys", &sctx6, io, a);
        defer r6.conn.deinit();
        try std.testing.expect(!r6.conn_resumed);
        try std.testing.expect(!sctx6.resumed);
        try std.testing.expect(r6.conn.exportSession() != null);
    }
}

test "native TLS 1.2 close_notify exchange and failed writes" {
    const tcp = @import("../../../sockets/root.zig").tcp;
    const certPem = @embedFile("../testdata/localhostCert.pem");
    const keyPem = @embedFile("../testdata/localhostKey.pem");
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    const Role = enum {
        closes,
        replies,
        failsWrite,
        seesEof,

        fn run(role: @This(), conn: anytype) !void {
            var buf: [16]u8 = undefined;
            switch (role) {
                .closes => {
                    conn.closeNotify();
                    // Without a close_notify in reply this is error.TlsRecordError.
                    try std.testing.expectEqual(@as(usize, 0), try conn.read(&buf));
                },
                .replies => try std.testing.expectEqual(@as(usize, 0), try conn.read(&buf)),
                .failsWrite => {
                    const seq = conn.txSeq;
                    conn.socket.shutdownWrite();
                    try std.testing.expectError(error.IoError, conn.writeAll("x"));
                    // Would seal an alert with the failed record's nonce.
                    conn.closeNotify();
                    try std.testing.expectEqual(seq, conn.txSeq);
                },
                .seesEof => {
                    try std.testing.expectEqual(@as(usize, 0), try conn.socket.read(&buf));
                    return;
                },
            }
            try std.testing.expectError(error.IoError, conn.writeAll("late"));
        }
    };
    const Srv = struct {
        fn run(l: *tcp.Listener, sio: std.Io, role: Role, out: *anyerror!void) void {
            out.* = serve(l, sio, role);
        }
        fn serve(l: *tcp.Listener, sio: std.Io, role: Role) !void {
            var sock = try l.accept(sio);
            defer sock.close();
            sock.setReadTimeoutMs(2_000);
            var conn = try server.accept(std.testing.allocator, sio, &sock, .{
                .certificatePem = certPem,
                .privateKeyPem = keyPem,
            });
            defer conn.deinit();
            try role.run(&conn);
        }
    };

    for ([_][2]Role{
        .{ .closes, .replies },
        .{ .replies, .closes },
        .{ .failsWrite, .seesEof },
        .{ .seesEof, .failsWrite },
    }) |roles| {
        var listener = try tcp.Listener.bind(io, 0);
        defer listener.close(io);
        var result: anyerror!void = error.NotRun;
        const th = try std.Thread.spawn(.{}, Srv.run, .{ &listener, io, roles[1], &result });
        {
            defer th.join();
            var sock = try tcp.connect(io, "127.0.0.1", listener.localPort());
            defer sock.close();
            sock.setReadTimeoutMs(2_000);
            var conn = try client.connect(a, io, &sock, "127.0.0.1", .{ .verify = .none });
            defer conn.deinit();
            try roles[0].run(&conn);
        }
        try result;
    }
}
