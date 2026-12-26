//! Deterministic adversarial parser tests.
//!
//! These tests are not a replacement for coverage-guided fuzzing. They use
//! fixed PRNG seeds, malformed corpora, truncations, and byte mutations so
//! every test run checks the same security-sensitive inputs on every OS.

const std = @import("std");
const http1 = @import("../protocols/http1/common/parser.zig");
const hpack = @import("../protocols/http2/hpack.zig");
const qpack = @import("../protocols/http3/qpack.zig");
const dns = @import("../net/dns/resolver.zig");
const uri = @import("../common/http/uri.zig");
const multipart = @import("../web/http/multipart/parser.zig");
const cookies = @import("../client/cookies.zig");
const site = @import("../web/site/static.zig");
const route = @import("../web/http/router/pattern.zig");
const wsDeflate = @import("../protocols/websocket/deflate.zig");
const wsSession = @import("../protocols/websocket/session.zig");
const gzip = @import("../compression/gzip.zig");
const zlib = @import("../compression/zlib.zig");
const brotli = @import("../compression/brotli.zig");
const zstd = @import("../compression/zstd.zig");

/// Produces either a mutated seed or arbitrary bytes with a bounded length.
fn nextInput(rng: std.Random, buf: []u8, seeds: []const []const u8) []u8 {
    if (rng.uintLessThan(u8, 4) != 0) {
        const seed = seeds[rng.uintLessThan(usize, seeds.len)];
        const len = @min(buf.len, seed.len);
        @memcpy(buf[0..len], seed[0..len]);
        const mutations = 1 + rng.uintLessThan(usize, 5);
        var i: usize = 0;
        while (i < mutations) : (i += 1) {
            const idx = rng.uintLessThan(usize, len);
            buf[idx] = switch (rng.uintLessThan(u8, 5)) {
                0 => rng.int(u8),
                1 => buf[idx] ^ (@as(u8, 1) << @intCast(rng.uintLessThan(u8, 8))),
                2 => "\r\n\x00:;= -\xff"[rng.uintLessThan(usize, 10)],
                3 => 0,
                else => rng.uintAtMost(u8, 0x7F),
            };
        }
        return buf[0..len];
    }
    const len = rng.uintLessThan(usize, buf.len + 1);
    rng.bytes(buf[0..len]);
    return buf[0..len];
}

fn freeHpackResult(a: std.mem.Allocator, res: hpack.Decoder.Result) void {
    for (res.fields) |f| {
        a.free(f.name);
        a.free(f.value);
    }
    a.free(res.fields);
}

test "adversarial: HTTP/1 parser headers and framing under mutations" {
    const seeds = [_][]const u8{
        "GET /a?b=1 HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\nbody",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: x\r\nX-Fold: a\r\n b\r\n\r\n",
    };
    var prng = std.Random.DefaultPrng.init(0xA11CE);
    const rng = prng.random();
    var buf: [256]u8 = undefined;
    var fields: [16]http1.Field = undefined;
    var chunk: [256]u8 = undefined;

    for (0..250) |_| {
        const input = nextInput(rng, &buf, &seeds);
        _ = http1.parseRequestHead(input, .{}) catch {};
        _ = http1.parseResponseHead(input, .{}) catch {};
        _ = http1.parseHeaderBlock(input, 0, &fields, .{}) catch {};
        _ = http1.framingFull(fields[0..0], .{}) catch {};

        @memcpy(chunk[0..input.len], input);
        var dec = http1.ChunkedDecoder.init(.{});
        _ = dec.decode(chunk[0..input.len]) catch {};
    }
}

test "adversarial: HPACK and QPACK decoders under mutations" {
    const seeds = [_][]const u8{
        &[_]u8{ 0x82, 0x84, 0x86, 0x87 },
        &[_]u8{ 0x40, 0x0a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y', 0x05, 'v', 'a', 'l', 'u', 'e' },
        &[_]u8{ 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff },
        &[_]u8{ 0x3f, 0xe1, 0x1f, 0x82 },
        &[_]u8{ 0x00, 0x04, 't', 'e', 's', 't', 0x04, 'd', 'a', 't', 'a' },
        &[_]u8{ 0x00, 0x00, 0xd1 },
        &[_]u8{ 0x3f, 0xbd, 0x01, 0xc0, 0x0f, 'w', 'w', 'w', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm' },
    };
    const a = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xB0B);
    const rng = prng.random();
    var buf: [160]u8 = undefined;

    for (0..180) |_| {
        const input = nextInput(rng, &buf, &seeds);

        var hp = hpack.Decoder.init(a);
        defer hp.deinit();
        if (hp.decode(input)) |res| freeHpackResult(a, res) else |_| {}

        var qp = qpack.Decoder.init(a);
        defer qp.deinit();
        qp.setMaxTableCapacity(4096);
        qp.readEncoderStream(input, true) catch {};
        var ack = std.ArrayList(u8).empty;
        defer ack.deinit(a);
        if (qp.decodeSectionCounted(input, 1, &ack)) |fieldLines| {
            qp.freeFields(fieldLines);
        } else |_| {}
    }
}

test "adversarial: DNS response parser under mutations" {
    const seeds = [_][]const u8{
        &[_]u8{ 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 },
        &[_]u8{ 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0, 0, 1 },
        &[_]u8{ 0x00, 0x01, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c, 0x00, 0x05 },
    };
    const a = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xD15);
    const rng = prng.random();
    var buf: [160]u8 = undefined;

    for (0..300) |_| {
        const input = nextInput(rng, &buf, &seeds);
        if (dns.parseResponse(a, input)) |resp| {
            var owned = resp;
            owned.deinit();
        } else |_| {}
    }
}

test "adversarial: URI, path join, range and route parsers under mutations" {
    const seeds = [_][]const u8{
        "https://user:pass@[2001:db8::1]:8443/a/%2e%2e/b?q=1#frag",
        "http://example.test/../../etc/passwd",
        "https://example.test/%00/%5c/%3a/..%2f..%2fsecret",
        "bytes=0-10",
        "bytes=-5",
        "bytes=999999999999999999999999-",
        "/users/{id:uint}/files/{*path}",
        "/a/{id:int}/{id:int}",
        "//[::1]",
    };
    const a = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xC0DE);
    const rng = prng.random();
    var buf: [192]u8 = undefined;
    var authBuf: [256]u8 = undefined;

    for (0..350) |_| {
        const input = nextInput(rng, &buf, &seeds);
        if (uri.parse(input)) |parsed| {
            _ = uri.effectivePort(&parsed);
            _ = uri.isSecure(&parsed);
            _ = uri.authority(&parsed, &authBuf) catch {};
        } else |_| {}

        if (site.percentDecode(a, input)) |decoded| {
            a.free(decoded);
        } else |_| {}
        if (site.safeJoin(a, input, "/srv/site")) |maybe| {
            if (maybe) |joined| a.free(joined);
        } else |_| {}
        for ([_]u64{ 0, 1, 10, std.math.maxInt(u64) }) |size| {
            _ = site.parseRangeResult(input, size);
        }
        _ = route.parsePattern(input) catch {};
    }
}

test "adversarial: multipart and cookie parsers under mutations" {
    const seeds = [_][]const u8{
        "--b\r\nContent-Disposition: form-data; name=\"a\"; filename=\"../x\"\r\n\r\nv\r\n--b--\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"a\"; filename*=UTF-8''%2e%2e%2fx\r\n\r\nv\r\n--b--\r\n",
        "--b\r\nX: y\r\n\r\n\r\n--b--\r\n",
        "multipart/form-data; boundary=b",
        "session=abc; Path=/; HttpOnly; Secure; SameSite=Lax",
        "session=abc; Domain=example.test; Domain=example.test",
        "=; ; ;",
        "a=b; Max-Age=999999999999999999999999; Expires=notadate",
    };
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var prng = std.Random.DefaultPrng.init(0xC00C1E);
    const rng = prng.random();
    var buf: [192]u8 = undefined;
    var cookieBuf: [256]u8 = undefined;

    var jar = cookies.Jar.init(a, io, .{ .maxCookies = 64 });
    defer jar.deinit();

    for (0..220) |_| {
        const input = nextInput(rng, &buf, &seeds);
        _ = multipart.extractBoundary(input);
        _ = multipart.detectSubtype(input);

        var dec = try multipart.Decoder.init(a, io, .{});
        defer dec.deinit();
        if (dec.parseBoundary(input, "b")) |fields| {
            dec.free(fields);
        } else |_| {}

        jar.setFromHeader(input, "example.test");
        _ = jar.cookieHeader("example.test", "/", false, &cookieBuf);
        _ = jar.cookieHeader("example.test", "/", true, &cookieBuf);
    }
}

test "adversarial: WebSocket extension and close-code validation under mutations" {
    const seeds = [_][]const u8{
        "permessage-deflate; server_no_context_takeover; client_no_context_takeover; client_max_window_bits=14",
        "x-other, permessage-deflate; client_max_window_bits",
        "permessage-deflate;;server_no_context_takeover",
        "permessage-deflate; server_max_window_bits=7",
    };
    var prng = std.Random.DefaultPrng.init(0x75E);
    const rng = prng.random();
    var buf: [192]u8 = undefined;

    for (0..220) |_| {
        const input = nextInput(rng, &buf, &seeds);
        _ = wsDeflate.acceptOffer(input);
        _ = wsDeflate.parseNegotiatedExtension(input);
    }
    for (0..65536) |code| {
        _ = wsSession.validCloseCode(@intCast(code));
    }
}

test "adversarial: compression decoders reject malformed input within bounds" {
    const seeds = [_][]const u8{
        &[_]u8{ 0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        &[_]u8{ 0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01 },
        &[_]u8{ 0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00 },
        &[_]u8{ 0x28, 0x2a, 0x4c, 0x1d, 0x00, 0x00, 0x00, 0x00 },
    };
    const a = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xC0DEC);
    const rng = prng.random();
    var buf: [160]u8 = undefined;

    for (0..100) |_| {
        const input = nextInput(rng, &buf, &seeds);
        if (gzip.decompressLimited(a, input, 4096)) |out| a.free(out) else |_| {}
        if (zlib.decompressLimited(a, input, 4096)) |out| a.free(out) else |_| {}
        if (brotli.decompressLimited(a, input, 4096)) |out| a.free(out) else |_| {}
        if (zstd.decompressLimited(a, input, 4096)) |out| a.free(out) else |_| {}
    }
}
