//! Verified atomic download with size limits, SHA-256 verification, and
//! checksum-manifest parsing.
//!
//! Run with: `zig build run-download-verify`

const std = @import("std");
const httpx = @import("httpx");

// SHA-256 of the three-byte payload "abc" served below.
const expectedSha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn payloadHandler(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    const data = try ctx.allocator.dupe(u8, "abc");
    return .{
        .status = 200,
        .body = data,
        .contentType = "application/octet-stream",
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
    });
    defer server.deinit();
    try server.router.add(.GET, "/sample-local-payload.bin", payloadHandler, .{});
    const port = server.localPort();
    const thread = try server.start();
    defer {
        server.requestShutdown();
        thread.join();
    }

    var client = httpx.Client.init(allocator, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const sampleUrl = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/sample-local-payload.bin", .{port});

    // Production manifests look like `<sha256>  <filename>`.
    const checksumManifest =
        \\# Release Hashes
        \\ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  sample-local-payload.bin
    ;
    const targetFilename = "sample-local-payload.bin";
    const parsedHash = httpx.client.downloads.parseChecksumFile(checksumManifest, targetFilename) orelse
        return error.MissingChecksum;
    std.debug.print("Parsed manifest hash for {s}: {s}\n", .{ targetFilename, parsedHash });

    const result = try client.download(
        sampleUrl,
        .{
            .path = "downloads/verified-sample.bin",
            .verify = .{
                .minSize = 3,
                .maxSize = 50 * 1024 * 1024,
                .sha256 = expectedSha256,
            },
            .progress = .auto,
            .atomic = true,
            .createDirs = true,
        },
    );

    if (!result.verified) return error.VerificationFailed;
    std.debug.print("Verified file saved to: {s}\n", .{
        httpx.client.downloads.destinationPath(&result),
    });
    if (result.sha256Hex) |hex| {
        std.debug.print("SHA-256: {s}\n", .{hex});
    }
}
