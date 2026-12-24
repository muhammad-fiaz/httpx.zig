//! Basic download workflow: remote metadata, directory paths, explicit names,
//! verification of existing files, and existing-file policies.
//!
//! Run with: `zig build run-download`

const std = @import("std");
const httpx = @import("httpx");

fn bytesHandler(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    const data = try ctx.allocator.alloc(u8, 90);
    @memset(data, 'X');
    return .{
        .status = 200,
        .body = data,
        .contentType = "application/octet-stream",
    };
}

fn pdfHandler(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    const data = try ctx.allocator.alloc(u8, 1024);
    @memset(data, '%');
    return .{
        .status = 200,
        .body = data,
        .contentType = "application/pdf",
        .headers = &.{
            .{ .name = "Accept-Ranges", .value = "bytes" },
            .{ .name = "ETag", .value = "\"etag-xyz\"" },
            .{ .name = "Last-Modified", .value = "Wed, 21 Oct 2026 07:28:00 GMT" },
        },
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
    try server.router.add(.GET, "/bytes/90", bytesHandler, .{});
    try server.router.add(.HEAD, "/sample-local-pdf.pdf", pdfHandler, .{});
    try server.router.add(.GET, "/sample-local-pdf.pdf", pdfHandler, .{});
    const port = server.localPort();
    const thread = try server.start();
    defer {
        server.requestShutdown();
        thread.join();
    }

    var client = httpx.Client.init(allocator, io, .{});
    defer client.deinit();

    var sampleUrlBuf: [64]u8 = undefined;
    var pdfUrlBuf: [96]u8 = undefined;
    const sampleUrl = try std.fmt.bufPrint(&sampleUrlBuf, "http://127.0.0.1:{d}/bytes/90", .{port});
    const pdfUrl = try std.fmt.bufPrint(&pdfUrlBuf, "http://127.0.0.1:{d}/sample-local-pdf.pdf", .{port});

    // 1. Inspect remote metadata with a HEAD request.
    const info = try client.lookupFileInfo(pdfUrl, .{});
    var sizeBuf: [32]u8 = undefined;
    std.debug.print("Remote file: {s}, {d} bytes ({s}), ranges={any}, etag={?s}\n", .{
        info.fileName(),
        info.fileSize orelse 0,
        info.formatSize(&sizeBuf),
        info.acceptsRanges,
        info.etag(),
    });

    // 2. Download to a directory, using the URL basename.
    const result1 = try client.download(sampleUrl, .{
        .path = "downloads/",
        .progress = .enabled,
        .existing = .overwrite,
        .createDirs = true,
    });
    std.debug.print("Auto filename: {s} ({d} bytes in {d} ms)\n", .{
        httpx.client.downloads.destinationPath(&result1),
        result1.downloadedBytes,
        result1.elapsedMs,
    });

    // 3. Download to an explicit destination filename.
    const result2 = try client.download(sampleUrl, .{
        .path = "downloads/custom_named_doc.bin",
        .progress = .enabled,
        .existing = .overwrite,
        .createDirs = true,
    });
    std.debug.print("Explicit filename: {s} ({d} bytes)\n", .{
        httpx.client.downloads.destinationPath(&result2),
        result2.downloadedBytes,
    });

    // 4. Trust an existing file when it passes verification.
    const existing = try client.download(sampleUrl, .{
        .path = "downloads/custom_named_doc.bin",
        .existing = .verifyExisting,
        .verify = .{ .minSize = 90 },
    });
    std.debug.print("Existing file: skipped={any}, verified={any}\n", .{ existing.skipped, existing.verified });

    // 5. Fail when the destination exists and overwrite is not allowed.
    if (client.download(sampleUrl, .{
        .path = "downloads/custom_named_doc.bin",
        .existing = .fail,
    })) |_| {
        return error.ExpectedExistingFileFailure;
    } else |err| {
        std.debug.print("Existing-file policy rejected overwrite: {s}\n", .{@errorName(err)});
    }
}
