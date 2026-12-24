//! Minimal HTTP/1.0 server with a loopback client check.
//!
//! Run with: `zig build run-http10-server`

const std = @import("std");
const httpx = @import("httpx");

fn hello(_: *httpx.router.Context) anyerror!httpx.router.Response {
    return .{
        .status = 200,
        .body = "served over HTTP/1.0",
        .contentType = "text/plain; charset=utf-8",
    };
}

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 0,
        .protocols = .{ .preferred = .http10 },
        .limits = .{ .maxConnections = 1 },
    });
    defer server.deinit();
    try server.router.get("/", hello, .{});

    const port = server.localPort();
    const thread = try server.start();
    var joined = false;
    defer if (!joined) {
        server.stop();
        thread.join();
    };

    var client = httpx.Client.init(allocator, io, .{ .httpVersion = .http11 });
    defer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/", .{port});

    var response = try client.get(url, .{ .httpVersion = .http10 });
    defer response.deinit();
    if (response.version != .http10) return error.UnexpectedHttpVersion;

    thread.join();
    joined = true;
    std.debug.print("HTTP/1.0 {d}: {s}\n", .{ response.status, response.body });
}
