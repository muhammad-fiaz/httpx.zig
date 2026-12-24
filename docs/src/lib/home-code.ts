export const heroCode = `const std = @import("std");
const httpx = @import("httpx");

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var client = httpx.Client.init(allocator, io, .{
        .timeoutMs = 5_000,
        .followRedirects = true,
        .maxRetries = 2,
    });
    defer client.deinit();

    var res = try client.get("https://example.com/", .{});
    defer res.deinit();

    std.debug.print("status={d}\\n{s}\\n", .{ res.status, res.bytes() });
}`;

export interface CodeShowcaseSnippet {
  value: string;
  label: string;
  title: string;
  code: string;
}

export interface HighlightedSnippet extends CodeShowcaseSnippet {
  html: string;
}

export interface HighlightedHomeCode {
  hero: string;
  tabs: HighlightedSnippet[];
}

export const codeShowcaseSnippets: CodeShowcaseSnippet[] = [
  {
    value: 'server',
    label: 'HTTP Server + OpenAPI 3.1',
    title: 'examples/server/restApi.zig',
    code: `const std = @import("std");
const httpx = @import("httpx");

const Health = struct { service: []const u8, version: []const u8 };

fn getHealth(_: *httpx.router.Context) !httpx.router.Result(Health) {
    return .{ .body = .{ .service = "api", .version = httpx.version } };
}

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 8080,
        .protocols = .{ .http2 = true },
    });
    defer server.deinit();

    try server.get("/health", .{
        .handler = getHealth,
        .summary = "Service health check",
        .tags = &.{"system"},
    });

    var docs = httpx.docs.init(allocator, io, &server.router);
    try docs.mount(.{ .title = "API", .version = "1.0.0" });
    defer docs.deinit();

    server.serve();
}`,
  },
  {
    value: 'client',
    label: 'Client RequestBuilder',
    title: 'Client RequestBuilder',
    code: `const std = @import("std");
const httpx = @import("httpx");

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var client = httpx.Client.init(allocator, io, .{
        .maxRetries = 2,
        .retryMs = 250,
        .pool = .{ .maxConnections = 64, .maxPerHost = 12 },
    });
    defer client.deinit();

    var req = client.builder(.POST, "https://httpbun.com/post");
    defer req.deinit();

    _ = req
        .bearerAuth("demo-token")
        .header("X-Client", "httpx.zig")
        .query("format", "json")
        .timeoutMs(8_000)
        .json(.{ .action = "deploy", .ok = true });

    var res = try req.send();
    defer res.deinit();

    std.debug.print("{d}: {s}\\n", .{ res.status, res.bytes() });
}`,
  },
  {
    value: 'http3',
    label: 'HTTP/3 + 0-RTT',
    title: 'examples/protocols/http3ZeroRtt.zig',
    code: `// Enable HTTP/3 + QUIC + TLS 1.3 early data on one Client
var client = httpx.Client.init(allocator, io, .{
    .httpVersion = .http3,
    .http3 = true,
});
defer client.deinit();

// Cold handshake caches the NewSessionTicket
var res1 = try client.get("https://127.0.0.1:8443/initial", .{
    .httpVersion = .http3,
    .tls = .{ .verify = .caBundle, .caPem = demoCertPem },
    .timeoutMs = 15_000,
});
defer res1.deinit();

// Close idle connections, then resume with 0-RTT early data
client.close();
var res2 = try client.get("https://127.0.0.1:8443/early-data", .{
    .httpVersion = .http3,
    .tls = .{ .verify = .caBundle, .caPem = demoCertPem },
    .earlyData = .{ .enabled = true },
});
defer res2.deinit();`,
  },
  {
    value: 'downloads',
    label: 'Verified Downloads',
    title: 'examples/client/downloads/verify.zig',
    code: `// Streaming atomic download with partial resume and size checks
const result = try client.download("https://example.com/archive.tar.gz", .{
    .path = "downloads/archive.tar.gz",
    .existing = .resumePartial,
    .atomic = true,
    .createDirs = true,
    .progress = .auto,
    .maxRetries = 3,
    .verify = .{ .minSize = 1024 },
});

std.debug.print("saved {s} ({d} bytes, verified={any})\\n", .{
    httpx.client.download.destinationPath(&result),
    result.downloadedBytes,
    result.verified,
});`,
  },
];
