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
const flate = @import("../compression/flate.zig");
const tls13Record = @import("../protocols/tls/tls13/record.zig");
const h2Frame = @import("../protocols/http2/frame.zig");
const quicPacket = @import("../protocols/quic/packet.zig");
const wsFrame = @import("../protocols/websocket/frame.zig");
const tlsCert = @import("../protocols/tls/common/certificate.zig");
const tlsOcsp = @import("../protocols/tls/common/ocsp.zig");
const tlsCrl = @import("../protocols/tls/common/crl.zig");
const tplParser = @import("../web/site/templates/parser.zig");
const tplRenderer = @import("../web/site/templates/renderer.zig");
const tplContext = @import("../web/site/templates/context.zig");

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

fn fuzzHttp1(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    const input = buf[0..len];
    var fields: [16]http1.Field = undefined;
    _ = http1.parseRequestHead(input, .{}) catch {};
    _ = http1.parseResponseHead(input, .{}) catch {};
    _ = http1.parseHeaderBlock(input, 0, &fields, .{}) catch {};
    var dec = http1.ChunkedDecoder.init(.{});
    _ = dec.decode(buf[0..len]) catch {};
}

fn fuzzHttp2Frame(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    const input = buf[0..len];
    if (input.len < h2Frame.FRAME_HEADER_SIZE) return;
    const hdr = h2Frame.FrameHeader.parse(input[0..h2Frame.FRAME_HEADER_SIZE]);
    if (h2Frame.Frame.parse(hdr, input[h2Frame.FRAME_HEADER_SIZE..], std.testing.allocator)) |frame| {
        if (frame == .settings) std.testing.allocator.free(frame.settings);
    } else |_| {}
}

fn fuzzHpackQpack(_: void, smith: *std.testing.Smith) anyerror!void {
    const a = std.testing.allocator;
    var buf: [256]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    const input = buf[0..len];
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

fn fuzzQuicPacket(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [256]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    const input = buf[0..len];
    _ = quicPacket.parseVersionNegotiation(input) catch {};
    _ = quicPacket.parseLongHeaderCids(input) catch {};
    _ = quicPacket.parseLongHeader(input) catch {};
    _ = quicPacket.parseShortHeader(input, 8) catch {};
    _ = quicPacket.parseRetry(input) catch {};
}

fn fuzzWebsocket(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [256]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    const input = buf[0..len];
    _ = wsFrame.parseFrameHeader(input) catch {};
    _ = wsDeflate.acceptOffer(input);
    _ = wsDeflate.parseNegotiatedExtension(input);
}

fn fuzzDns(_: void, smith: *std.testing.Smith) anyerror!void {
    const a = std.testing.allocator;
    var buf: [256]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    const input = buf[0..len];
    if (dns.parseResponse(a, input)) |resp| {
        var owned = resp;
        owned.deinit();
    } else |_| {}
}

fn fuzzTlsPki(_: void, smith: *std.testing.Smith) anyerror!void {
    const a = std.testing.allocator;
    var buf: [1024]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    const input = buf[0..len];
    if (tlsCert.X509Certificate.parseDer(input)) |cert| {
        cert.checkCriticalExtensions() catch {};
    } else |_| {}
    if (tlsCert.parseCertificateChainPem(a, input)) |chain| {
        var owned = chain;
        owned.deinit();
    } else |_| {}
    if (tlsOcsp.parseOcspResponse(a, input)) |ocsp| {
        var owned = ocsp;
        owned.deinit();
    } else |_| {}
    if (tlsCrl.parseCrl(a, input, 4096)) |crl| {
        var owned = crl;
        owned.deinit();
    } else |_| {}
}

fn fuzzCompression(_: void, smith: *std.testing.Smith) anyerror!void {
    const a = std.testing.allocator;
    var buf: [256]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    const input = buf[0..len];
    if (gzip.decompressLimited(a, input, 4096)) |out| a.free(out) else |_| {}
    if (zlib.decompressLimited(a, input, 4096)) |out| a.free(out) else |_| {}
    if (brotli.decompressLimited(a, input, 4096)) |out| a.free(out) else |_| {}
    if (zstd.decompressLimited(a, input, 4096)) |out| a.free(out) else |_| {}
}

fn fuzzTemplate(_: void, smith: *std.testing.Smith) anyerror!void {
    const a = std.testing.allocator;
    var buf: [256]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    const input = buf[0..len];
    var p = tplParser.Parser.init(a, "fuzz.html", input);
    if (p.parse()) |ast| {
        var owned = ast;
        defer owned.deinit();
        var ctx = tplContext.Context.init(a, .{}) catch return;
        defer ctx.deinit();
        const r = tplRenderer.Renderer{ .options = .{ .maxOutput = 4096, .maxMacroDepth = 8, .maxRangeItems = 32 } };
        if (r.renderToString(a, &owned, &ctx, null)) |out| a.free(out) else |_| {}
    } else |_| {}
}

test "fuzz: HTTP/1 parser" {
    try std.testing.fuzz({}, fuzzHttp1, .{
        .corpus = &.{
            "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        },
    });
}

test "fuzz: HTTP/2 frame decoder" {
    try std.testing.fuzz({}, fuzzHttp2Frame, .{
        .corpus = &.{
            &.{ 0, 0, 6, 0x04, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100 },
        },
    });
}

test "fuzz: HPACK and QPACK decoders" {
    try std.testing.fuzz({}, fuzzHpackQpack, .{
        .corpus = &.{
            &.{ 0x82, 0x84, 0x86, 0x87 },
            &.{ 0x00, 0x00, 0xd1 },
        },
    });
}

test "fuzz: QUIC packet header parser" {
    try std.testing.fuzz({}, fuzzQuicPacket, .{
        .corpus = &.{
            &.{ 0xc0, 0, 0, 0, 1, 0, 0, 0, 0 },
            &.{ 0x40, 1, 2, 3, 4, 5, 6, 7, 8, 0 },
        },
    });
}

test "fuzz: WebSocket frame and extension parser" {
    try std.testing.fuzz({}, fuzzWebsocket, .{
        .corpus = &.{
            &.{ 0x81, 0x05, 'h', 'e', 'l', 'l', 'o' },
            "permessage-deflate; client_no_context_takeover",
        },
    });
}

test "fuzz: DNS response parser" {
    try std.testing.fuzz({}, fuzzDns, .{
        .corpus = &.{
            &.{ 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0 },
        },
    });
}

test "fuzz: TLS certificate OCSP and CRL parsers" {
    try std.testing.fuzz({}, fuzzTlsPki, .{
        .corpus = &.{
            &.{ 0x30, 0x03, 0x02, 0x01, 0x00 },
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
        },
    });
}

test "fuzz: compression decoders" {
    try std.testing.fuzz({}, fuzzCompression, .{
        .corpus = &.{
            &.{ 0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff },
            &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00 },
            &.{ 0x50, 0x2a, 0x4d, 0x18, 0x00, 0x00, 0x00, 0x00 },
        },
    });
}

fn fuzzBoundedDirectWriter(_: void, smith: *std.testing.Smith) anyerror!void {
    const a = std.testing.allocator;
    var buf: [512]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    if (len < 2) return;
    const container: std.compress.flate.Container = switch (buf[0] % 3) {
        0 => .raw,
        1 => .zlib,
        else => .gzip,
    };
    const maxSizes = [_]usize{ 0, 1, 16, 256, 4096, 65536 };
    const maxSize = maxSizes[buf[1] % maxSizes.len];
    const input = buf[2..len];
    if (flate.decompressLimited(a, container, input, maxSize)) |out| {
        defer a.free(out);
        try std.testing.expect(out.len <= maxSize);
    } else |_| {}
}

fn fuzzTls13EncodeRecordInto(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [1024]u8 = undefined;
    const len = smith.sliceWithHash(&buf, 0);
    if (len < 2) return;
    const cipher: tls13Record.RecordCipher = switch (buf[0] % 3) {
        0 => .aes128Gcm,
        1 => .aes256Gcm,
        else => .chacha20Poly1305,
    };
    const seq: u64 = buf[1];
    const payload = buf[2..len];
    const key16: [16]u8 = @splat(0x42);
    const key32: [32]u8 = @splat(0x24);
    const key: []const u8 = if (cipher == .aes128Gcm) &key16 else &key32;
    const iv: [12]u8 = @splat(0x99);

    var wire: [tls13Record.maxRecordWire]u8 = undefined;
    const written = try tls13Record.encodeRecordInto(&wire, .application_data, payload, seq, key, &iv, cipher);
    const ref = try tls13Record.encodeRecord(.application_data, payload, seq, key, &iv, cipher);
    try std.testing.expectEqualSlices(u8, ref.bytes[0..ref.len], wire[0..written]);

    var plain: [1024 + 16]u8 = undefined;
    const dec = try tls13Record.decodeRecord(wire[0..written], &plain, seq, key, &iv, cipher);
    try std.testing.expectEqual(tls13Record.ContentType.application_data, dec.contentType);
    try std.testing.expectEqualSlices(u8, payload, dec.plaintext);

    if (written > 0) {
        try std.testing.expectError(
            error.BufferTooSmall,
            tls13Record.encodeRecordInto(wire[0 .. written - 1], .application_data, payload, seq, key, &iv, cipher),
        );
    }
}

test "fuzz: template parser and renderer" {
    try std.testing.fuzz({}, fuzzTemplate, .{
        .corpus = &.{
            "{{ 1 + 2 }}",
            "{% for x in range(3) %}{{ x }}{% endfor %}",
        },
    });
}

test "fuzz: BoundedDirectWriter flate decompression" {
    try std.testing.fuzz({}, fuzzBoundedDirectWriter, .{
        .corpus = &.{
            &.{ 2, 4, 0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff },
            &.{ 1, 2, 0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01 },
            &.{ 0, 0, 0x03, 0x00 },
        },
    });
}

test "fuzz: TLS 1.3 encodeRecordInto parity and roundtrip" {
    try std.testing.fuzz({}, fuzzTls13EncodeRecordInto, .{
        .corpus = &.{
            &.{ 0, 0 },
            &.{ 1, 7, 'h', 'e', 'l', 'l', 'o' },
            &.{ 2, 42, 0x00, 0xff, 0xaa, 0x55 },
        },
    });
}
