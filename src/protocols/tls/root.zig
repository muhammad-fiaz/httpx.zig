//! HTTPX Unified TLS & Cryptography Subsystem.
//!
//! Organized into:
//! - `common/` — version-independent X.509, keys, ALPN, trust stores,
//!   verification, OCSP, SCT, PKCS#12, and transport policy.
//! - `tls13/` — complete native TLS 1.3 (RFC 8446) client, server, handshake
//!   engine, record layer, and session ticket/resumption cache.
//! - `tls12/` — complete native TLS 1.2 (RFC 5246 / 5077 / 5288 / 5746 / 7627
//!   / 7905 / 8422) client, server, AEAD cipher suites, PRF/key schedule, EMS,
//!   SCSV, downgrade sentinel, mTLS, session-ID and ticket resumption, and
//!   record layer.
//! - `quic/` — QUIC TLS 1.3 integration (RFC 9001).

const std = @import("std");

pub const common = @import("common/root.zig");
pub const tls12 = @import("tls12/root.zig");
pub const tls13 = @import("tls13/root.zig");
pub const quic = @import("quic/root.zig");

pub const errors = @import("errors.zig");
pub const client = @import("client.zig");
pub const server = @import("server.zig");
pub const engine = @import("tls13/engine.zig");

// Top-level unified types & policy.
pub const Version = errors.Version;
pub const VersionConfig = errors.VersionConfig;
pub const Client = client.Client;
pub const Server = server.Server;
pub const Session = tls13.session.ClientSession;
pub const SessionCache = tls13.session.SessionCache;
pub const ReplayCache = tls13.session.ReplayCache;
pub const TicketKeys = tls13.session.TicketKeys;
pub const Certificate = common.certificate.X509Certificate;
pub const TrustStore = common.trust.TrustStore;
pub const TrustMode = common.trust.TrustMode;
pub const VerifyMode = common.transport.VerifyMode;
pub const ClientAuthMode = server.ClientAuthMode;
pub const TlsError = errors.TlsError;
pub const AlpnProtocol = common.alpn.Protocol;

// Module aliases for clean facade access without exposing internal layout.
pub const alpn = common.alpn;
pub const certCompress = common.certCompress;
pub const certificate = common.certificate;
pub const crl = common.crl;
pub const key = common.key;
pub const keylog = common.keylog;
pub const KeyLogCallback = common.keylog.KeyLogCallback;
pub const ocsp = common.ocsp;
pub const pkcs12 = common.pkcs12;
pub const sct = common.sct;
pub const transport = common.transport;
pub const trustStore = common.trust;
pub const verify = common.verification;
pub const verification = common.verification;
pub const handshake = tls13.handshake;
pub const record = tls13.record;
pub const session = tls13.session;
pub const quicTls = quic.tls;

test {
    _ = common;
    _ = tls12;
    _ = tls13;
    _ = errors;
}

test "tls version negotiation prefers TLS 1.3 and supports native TLS 1.2" {
    const both: VersionConfig = .{ .minVersion = .tls12, .maxVersion = .tls13 };
    try std.testing.expectEqual(Version.tls13, try both.negotiateNative());
    try std.testing.expect(both.allows(.tls12));
    try std.testing.expect(both.allows(.tls13));

    const only12: VersionConfig = .{ .minVersion = .tls12, .maxVersion = .tls12 };
    try std.testing.expectEqual(Version.tls12, try only12.negotiateNative());
    try std.testing.expect(only12.allows(.tls12));
    try std.testing.expect(!only12.allows(.tls13));

    try std.testing.expectError(error.UnsupportedProtocol, (VersionConfig{
        .minVersion = .tls13,
        .maxVersion = .tls12,
    }).validate());
}

test "local TLS handshake serves HTTPS end to end" {
    const httpClientMod = @import("../../client/http/core.zig");
    const httpServerMod = @import("../../server/http/root.zig");
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    const H = struct {
        fn handle(_: *@import("../../web/http/router/root.zig").router.Context) anyerror!@import("../../web/http/router/root.zig").router.Response {
            return .{ .status = 200, .body = "tls-hello" };
        }
    };

    var srv = try httpServerMod.Server.init(a, io, .{
        .host = "127.0.0.1",
        .port = 0,
        .limits = .{ .maxConnections = 2 },
        .tls = .{
            .certificatePem = @embedFile("testdata/localhostCert.pem"),
            .privateKeyPem = @embedFile("testdata/localhostKey.pem"),
        },
    });
    defer srv.deinit();
    try srv.get("/", .{ .handler = H.handle });

    const port = srv.localPort();
    const r = try srv.start();
    defer {
        srv.requestShutdown();
        r.join();
    }

    var cli = httpClientMod.Client.init(a, io, .{});
    defer cli.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/", .{port});
    var res = try cli.get(url, .{ .tls = .{ .verify = .none, .allowTruncation = true }, .timeoutMs = 15_000 });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("tls-hello", res.body);
}

test "HTTP client selects native TLS 1.2 through TlsOptions" {
    const httpClientMod = @import("../../client/http/core.zig");
    const httpServerMod = @import("../../server/http/root.zig");
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    const H = struct {
        fn handle(_: *@import("../../web/http/router/root.zig").router.Context) anyerror!@import("../../web/http/router/root.zig").router.Response {
            return .{ .status = 200, .body = "tls12-hello" };
        }
    };

    var srv = try httpServerMod.Server.init(a, io, .{
        .host = "127.0.0.1",
        .port = 0,
        .limits = .{ .maxConnections = 2 },
        .tls = .{
            .certificatePem = @embedFile("testdata/localhostCert.pem"),
            .privateKeyPem = @embedFile("testdata/localhostKey.pem"),
            .minVersion = .tls12,
            .maxVersion = .tls13,
        },
    });
    defer srv.deinit();
    try srv.get("/", .{ .handler = H.handle });

    const port = srv.localPort();
    const r = try srv.start();
    defer {
        srv.requestShutdown();
        r.join();
    }

    var cli = httpClientMod.Client.init(a, io, .{});
    defer cli.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/", .{port});
    var res = try cli.get(url, .{
        .tls = .{ .verify = .none, .allowTruncation = true, .minVersion = .tls12, .maxVersion = .tls12 },
        .timeoutMs = 15_000,
    });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("tls12-hello", res.body);
}

test "unified TLS client and server negotiate TLS 1.2 and TLS 1.3 on one socket" {
    const tcp = @import("../../sockets/root.zig").tcp;
    const certPem = @embedFile("testdata/localhostCert.pem");
    const keyPem = @embedFile("testdata/localhostKey.pem");
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    var listener = try tcp.Listener.bind(io, 0);
    defer listener.close(io);
    const port = listener.localPort();

    var srv = try Server.init(a, io, .{
        .certificatePem = certPem,
        .privateKeyPem = keyPem,
        .minVersion = .tls12,
        .maxVersion = .tls13,
    });
    defer srv.deinit();

    const AcceptTwo = struct {
        fn run(l: *tcp.Listener, i: std.Io, s: *Server, versions: *[2]Version, errOut: *?anyerror) void {
            for (0..2) |idx| {
                var sock = l.accept(i) catch |e| {
                    errOut.* = e;
                    return;
                };
                defer sock.close();
                var conn = s.accept(&sock) catch |e| {
                    errOut.* = e;
                    return;
                };
                defer conn.deinit();
                versions[idx] = conn.version();
                var buf: [64]u8 = undefined;
                const n = conn.read(&buf) catch |e| {
                    errOut.* = e;
                    return;
                };
                conn.writeAll(buf[0..n]) catch |e| {
                    errOut.* = e;
                    return;
                };
            }
            errOut.* = null;
        }
    };

    var srvVersions: [2]Version = undefined;
    var srvErr: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, AcceptTwo.run, .{ &listener, io, &srv, &srvVersions, &srvErr });

    var cli = try Client.init(a, io, .{ .verify = .none, .minVersion = .tls12, .maxVersion = .tls13 });
    defer cli.deinit();

    // 1. Force TLS 1.2 against dual-version server
    {
        var sock = try tcp.connect(io, "127.0.0.1", port);
        errdefer sock.close();
        var conn = try cli.connect(&sock, "127.0.0.1", .{ .minVersion = .tls12, .maxVersion = .tls12 });
        defer conn.deinit();
        try std.testing.expectEqual(Version.tls12, conn.version());
        try conn.writeAll("hello-12");
        var reply: [32]u8 = undefined;
        const n = try conn.read(&reply);
        try std.testing.expectEqualStrings("hello-12", reply[0..n]);
    }

    // 2. Prefer TLS 1.3 against the exact same dual-version server
    {
        var sock = try tcp.connect(io, "127.0.0.1", port);
        errdefer sock.close();
        var conn = try cli.connect(&sock, "127.0.0.1", .{});
        defer conn.deinit();
        try std.testing.expectEqual(Version.tls13, conn.version());
        try conn.writeAll("hello-13");
        var reply: [32]u8 = undefined;
        const n = try conn.read(&reply);
        try std.testing.expectEqualStrings("hello-13", reply[0..n]);
    }

    th.join();
    if (srvErr) |e| return e;
    try std.testing.expectEqual(Version.tls12, srvVersions[0]);
    try std.testing.expectEqual(Version.tls13, srvVersions[1]);
}
