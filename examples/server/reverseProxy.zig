//! Native HTTP reverse proxy handler backed by httpx.Client.

const std = @import("std");
const httpx = @import("httpx");

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var proxy = httpx.middleware.ReverseProxy.init(allocator, io, .{
        .upstream = "http://127.0.0.1:9000",
        .stripPrefix = "/api",
        .addForwardedHeaders = true,
        .timeoutMs = 15_000,
    });
    defer proxy.deinit();

    const targetUrl = try httpx.middleware.reverseProxy.buildUpstreamUrl(
        allocator,
        proxy.config.upstream,
        "/api/v1/health",
        "verbose=1",
        proxy.config.stripPrefix,
    );
    defer allocator.free(targetUrl);

    std.debug.print("ReverseProxy upstream target: {s}\n", .{targetUrl});
}
