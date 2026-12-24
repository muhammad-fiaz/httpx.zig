//! Live end-to-end RPC client/server demonstration with zero global state.
//! All dispatchers are stack-owned and injected via `ctx.userData`.
//!
//! Run with: `zig build run-protocols-rpc`

const std = @import("std");
const httpx = @import("httpx");

fn jsonrpcAdd(ctx: *httpx.router.Context, params: ?std.json.Value) anyerror![]u8 {
    const arr = (params orelse return error.MissingParams).array.items;
    return std.fmt.allocPrint(ctx.allocator, "{d}", .{arr[0].integer + arr[1].integer});
}

fn jsonrpcRoute(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    const d: *httpx.rpc.jsonrpc.Dispatcher = @ptrCast(@alignCast(ctx.userData.?));
    return d.handleHttp(ctx);
}

fn grpcEcho(ctx: *httpx.router.Context, reqPayload: []const u8) anyerror![]u8 {
    return ctx.allocator.dupe(u8, reqPayload);
}

fn grpcRoute(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    const d: *httpx.rpc.grpc.Dispatcher = @ptrCast(@alignCast(ctx.userData.?));
    return d.handleHttp(ctx);
}

fn connectSayHello(ctx: *httpx.router.Context, body: []const u8) anyerror![]u8 {
    return std.fmt.allocPrint(ctx.allocator, "{{\"echo\":{s}}}", .{body});
}

fn connectRoute(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    const d: *httpx.rpc.connect.Dispatcher = @ptrCast(@alignCast(ctx.userData.?));
    return d.handleHttp(ctx);
}

fn trpcGreeting(ctx: *httpx.router.Context, inputJson: ?[]const u8) anyerror![]u8 {
    return std.fmt.allocPrint(ctx.allocator, "{{\"input\":\"{s}\"}}", .{inputJson orelse ""});
}

fn trpcRoute(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    const d: *httpx.rpc.trpc.Dispatcher = @ptrCast(@alignCast(ctx.userData.?));
    return d.handleHttp(ctx);
}

fn xmlrpcPing(ctx: *httpx.router.Context, _: []const u8) anyerror!httpx.rpc.xmlrpc.Value {
    return .{ .string = try ctx.allocator.dupe(u8, "pong") };
}

fn xmlrpcRoute(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    const d: *httpx.rpc.xmlrpc.Dispatcher = @ptrCast(@alignCast(ctx.userData.?));
    return d.handleHttp(ctx);
}

pub fn main(init: std.process.Init) !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = init.io;

    // Instance-owned dispatchers (no mutable global state).
    var jrpcDisp = httpx.rpc.jsonrpc.Dispatcher.init(allocator);
    defer jrpcDisp.deinit();
    try jrpcDisp.register("add", jsonrpcAdd);

    var grpcDisp = httpx.rpc.grpc.Dispatcher.init(allocator);
    defer grpcDisp.deinit();
    try grpcDisp.register("/demo.Echo/Say", grpcEcho);

    var connDisp = httpx.rpc.connect.Dispatcher.init(allocator);
    defer connDisp.deinit();
    try connDisp.register("/demo.Greet/Hello", connectSayHello);

    var trpcDisp = httpx.rpc.trpc.Dispatcher.init(allocator);
    defer trpcDisp.deinit();
    try trpcDisp.registerQuery("greeting", trpcGreeting);
    try trpcDisp.registerMutation("greeting", trpcGreeting);

    var xmlDisp = httpx.rpc.xmlrpc.Dispatcher.init(allocator);
    defer xmlDisp.deinit();
    try xmlDisp.register("ping", xmlrpcPing);

    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 0,
    });
    defer server.deinit();

    try server.router.add(.POST, "/jsonrpc", jsonrpcRoute, .{ .userData = &jrpcDisp });
    try server.router.add(.POST, "/demo.Echo/Say", grpcRoute, .{ .userData = &grpcDisp });
    try server.router.add(.POST, "/demo.Greet/Hello", connectRoute, .{ .userData = &connDisp });
    try server.router.add(.GET, "/trpc/greeting", trpcRoute, .{ .userData = &trpcDisp });
    try server.router.add(.POST, "/trpc/greeting", trpcRoute, .{ .userData = &trpcDisp });
    try server.router.add(.POST, "/xmlrpc", xmlrpcRoute, .{ .userData = &xmlDisp });

    const port = server.localPort();
    const thread = try server.start();
    defer {
        server.requestShutdown();
        thread.join();
    }

    var httpClient = httpx.Client.init(allocator, io, .{});
    defer httpClient.deinit();
    var baseBuf: [64]u8 = undefined;
    const baseUrl = try std.fmt.bufPrint(&baseBuf, "http://127.0.0.1:{d}", .{port});

    // 1. JSON-RPC 2.0 live call
    const jrpcUrl = try std.fmt.allocPrint(allocator, "{s}/jsonrpc", .{baseUrl});
    defer allocator.free(jrpcUrl);
    var jrpcClient = httpx.rpc.jsonrpc.Client.init(&httpClient, jrpcUrl);
    var jres = try jrpcClient.call(allocator, "add", "[19,23]");
    defer jres.deinit();
    std.debug.print("1. [live] JSON-RPC 2.0 -> {s}\n", .{jres.body});

    // 2. gRPC-Web binary + text live calls
    var grpcClient = httpx.rpc.grpc.Client.init(&httpClient, baseUrl);
    const gbin = try grpcClient.callWeb(allocator, "/demo.Echo/Say", "hello-grpc-web", false);
    defer allocator.free(gbin);
    const gtxt = try grpcClient.callWebText(allocator, "/demo.Echo/Say", "hello-web-text");
    defer allocator.free(gtxt);
    std.debug.print("2. [live] gRPC-Web binary={s}, text={s}\n", .{ gbin, gtxt });

    // 3. ConnectRPC unary JSON live call
    var connClient = httpx.rpc.connect.Client.init(&httpClient, baseUrl);
    var cres = try connClient.callJson(allocator, "/demo.Greet/Hello", "{\"name\":\"zig\"}");
    defer cres.deinit();
    std.debug.print("3. [live] ConnectRPC -> {s}\n", .{cres.body});

    // 4. tRPC query + mutation live calls
    const trpcBase = try std.fmt.allocPrint(allocator, "{s}/trpc", .{baseUrl});
    defer allocator.free(trpcBase);
    var trpcClient = httpx.rpc.trpc.Client.init(&httpClient, trpcBase);
    var tq = try trpcClient.query(allocator, "greeting", "hi");
    defer tq.deinit();
    var tm = try trpcClient.mutate(allocator, "greeting", "hello");
    defer tm.deinit();
    std.debug.print("4. [live] tRPC query={s}, mutation={s}\n", .{ tq.body, tm.body });

    // 5. XML-RPC live call
    const xmlUrl = try std.fmt.allocPrint(allocator, "{s}/xmlrpc", .{baseUrl});
    defer allocator.free(xmlUrl);
    var xmlClient = httpx.rpc.xmlrpc.Client.init(&httpClient, xmlUrl);
    var xres = try xmlClient.call(allocator, "ping", &.{.{ .string = "httpx" }});
    defer xres.deinit();
    std.debug.print("5. [live] XML-RPC -> {s}\n", .{xres.body});

    // 6. WebTransport RFC 9297 datagram codec helper
    const dgram = try httpx.rpc.webtransport.encodeDatagram(allocator, 4, "hello-wt");
    defer allocator.free(dgram);
    const dec = try httpx.rpc.webtransport.decodeDatagram(dgram);
    std.debug.print("6. [codec] WebTransport datagram: session={d} payload={s}\n", .{ dec.sessionStreamId, dec.payload });
}
