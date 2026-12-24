//! Live HTTP/3 incremental response streaming through the public `httpx.Client`
//! API using `.responseSink` without buffering `Response.body`.
//!
//! Run with: `zig build run-protocols-http3Streaming`

const std = @import("std");
const httpx = @import("httpx");

const payloadSize: usize = 64 * 1024;

const StreamStats = struct {
    status: u16 = 0,
    chunks: usize = 0,
    bytes: usize = 0,
    completed: bool = false,

    fn onHeaders(ctx: ?*anyopaque, _: u64, status: u16, _: []const httpx.http3.qpack.FieldLine) anyerror!void {
        const self: *StreamStats = @ptrCast(@alignCast(ctx.?));
        self.status = status;
    }

    fn onData(ctx: ?*anyopaque, _: u64, data: []const u8) anyerror!void {
        const self: *StreamStats = @ptrCast(@alignCast(ctx.?));
        self.chunks += 1;
        self.bytes += data.len;
    }

    fn onComplete(ctx: ?*anyopaque, _: u64) void {
        const self: *StreamStats = @ptrCast(@alignCast(ctx.?));
        self.completed = true;
    }
};

const demoCertPem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBmTCCAT+gAwIBAgIURhx0CMJWTUTFJXV9z2OlmW/cNlcwCgYIKoZIzj0EAwIw
    \\FDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MDkwOTE4MTczOFoXDTM2MDkwNjE4
    \\MTczOFowFDESMBAGA1UEAwwJMTI3LjAuMC4xMFkwEwYHKoZIzj0CAQYIKoZIzj0D
    \\AQcDQgAE71D4pM0SAPK8sdt+xlEESZX/EJoKHUC+4IpPuSlOiQuCXOkN04ozVGKA
    \\mrmUtDqQCdvmdjHbjqGY6TCszXTCnKNvMG0wHQYDVR0OBBYEFFjYJYGodkVKyvXf
    \\4qrn7rvQx+PFMB8GA1UdIwQYMBaAFFjYJYGodkVKyvXf4qrn7rvQx+PFMA8GA1Ud
    \\EwEB/wQFMAMBAf8wGgYDVR0RBBMwEYcEfwAAAYIJbG9jYWxob3N0MAoGCCqGSM49
    \\BAMCA0gAMEUCIQD0sAcuw/jdWdfBrxLXY1ur2cU8F0CAkPCvS2qKn7XK4QIgAP71
    \\95toW+Gsh8/VZlNoHL2s14olRp5zl3cYDPzKM10=
    \\-----END CERTIFICATE-----
;

const demoKeyPem =
    \\-----BEGIN PRIVATE KEY-----
    \\MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgyp549r9FrXbm02Cn
    \\81gAdAbUzHatPYQWVDIWnQdCMPChRANCAATvUPikzRIA8ryx237GUQRJlf8Qmgod
    \\QL7gik+5KU6JC4Jc6Q3TijNUYoCauZS0OpAJ2+Z2MduOoZjpMKzNdMKc
    \\-----END PRIVATE KEY-----
;

fn largeHandler(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    const buf = try ctx.allocator.alloc(u8, payloadSize);
    @memset(buf, 'S');
    return .{
        .status = 200,
        .body = buf,
        .contentType = "application/octet-stream",
    };
}

pub fn main(init: std.process.Init) !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = init.io;

    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 0,
        .protocols = .{ .http3 = true },
        .tls = .{
            .certificatePem = demoCertPem,
            .privateKeyPem = demoKeyPem,
        },
    });
    defer server.deinit();
    try server.get("/stream", largeHandler);

    const srvThread = try server.start();
    defer {
        server.requestShutdown();
        srvThread.join();
    }

    const port = server.http3.port() orelse return error.NoHttp3Endpoint;
    while (server.h3Pump == null) {
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }

    var client = httpx.Client.init(allocator, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/stream", .{port});

    // 1. Stream 64 KiB incrementally (identity encoding) via public Client `.responseSink`
    var stats = StreamStats{};
    var res = try client.get(url, .{
        .httpVersion = .http3,
        .headers = &.{.{ .name = "accept-encoding", .value = "identity" }},
        .tls = .{ .verify = .caBundle, .caPem = demoCertPem },
        .timeoutMs = 15_000,
        .responseSink = .{
            .ctx = &stats,
            .onHeaders = StreamStats.onHeaders,
            .onData = StreamStats.onData,
            .onComplete = StreamStats.onComplete,
        },
    });
    defer res.deinit();

    if (res.status != 200) return error.UnexpectedStatus;
    if (res.body.len != 0) return error.UnexpectedBufferedBody;
    std.debug.print("1. H3 streamed {d} bytes across {d} chunk(s), completed={}, Response.body.len={d}\n", .{
        stats.bytes,
        stats.chunks,
        stats.completed,
        res.body.len,
    });
    if (stats.bytes != payloadSize or !stats.completed) return error.IncompleteStream;

    // 2. Pooled connection stays reusable for a follow-up streamed request
    var stats2 = StreamStats{};
    var res2 = try client.get(url, .{
        .httpVersion = .http3,
        .headers = &.{.{ .name = "accept-encoding", .value = "identity" }},
        .tls = .{ .verify = .caBundle, .caPem = demoCertPem },
        .timeoutMs = 15_000,
        .responseSink = .{
            .ctx = &stats2,
            .onHeaders = StreamStats.onHeaders,
            .onData = StreamStats.onData,
            .onComplete = StreamStats.onComplete,
        },
    });
    defer res2.deinit();
    if (res2.status != 200 or stats2.bytes != payloadSize or !stats2.completed) return error.PoolReuseFailed;
    std.debug.print("2. H3 pooled reuse streamed {d} bytes across {d} chunk(s)\n", .{
        stats2.bytes,
        stats2.chunks,
    });
}
