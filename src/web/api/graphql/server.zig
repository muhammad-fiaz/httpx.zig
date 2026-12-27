//! GraphQL over HTTP: schema mounting, request parsing, and execution.
//!
//! Transport rules implemented here:
//!
//! - `POST` with a JSON document media type (`application/json`,
//!   `application/graphql-response+json`, `application/graphql+json`,
//!   `application/vnd.api+json`, `problem+json`, etc.) — detected by
//!   `httpx.json.isJsonMediaType`.
//! - `POST` with `application/graphql` (the raw query body, GraphQL-over-HTTP
//!   legacy form).
//! - `POST` with `application/x-www-form-urlencoded` (`query`, `variables`,
//!   `operationName` fields).
//! - `GET` with URL-encoded `query`, `variables`, and `operationName` params.
//! - `OPTIONS` for CORS preflight.
//! - Anything else is `415 Unsupported Media Type`.
//!
//! JSON keys are never restricted to Zig identifiers: the payload is parsed as
//! `std.json.Value`, so `operationName`, `variables`, or any user-supplied key
//! arrives exactly as sent.

const std = @import("std");
const Allocator = std.mem.Allocator;
const routerMod = @import("../../http/router/root.zig");
const Context = routerMod.Context;
const Response = routerMod.Response;
const schemaMod = @import("schema.zig");
const jsonMod = @import("../../../utils/root.zig").json;
const mediaTypeMod = @import("../../../utils/root.zig").mime;
const parseMod = @import("../../../common/root.zig").parse;
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

pub const Schema = schemaMod.Schema;
pub const SchemaConfig = schemaMod.SchemaConfig;
pub const Scalar = schemaMod.Scalar;
pub const Type = schemaMod.Type;
pub const Query = schemaMod.Query;
pub const Mutation = schemaMod.Mutation;

/// Validation schema for `HandlerConfig`.
const HandlerConfigSchema = z.objectOf(.{
    .endpoint = z.withDefault(z.string(.{ .min = 1, .prefix = "/" }), "/graphql"),
    .maxBodySize = z.withDefault(z.positiveInt(usize, .{}), 2 * 1024 * 1024),
    .cors = z.withDefault(z.boolean(.{}), true),
    .allowGet = z.withDefault(z.boolean(.{}), true),
    .responseContentType = z.withDefault(z.string(.{ .min = 1 }), jsonMod.applicationJsonUtf8),
}, .{});
/// GraphQL-over-HTTP request payload. Parsed dynamically from the document so
/// arbitrary JSON keys in `variables` are preserved exactly.
pub const HandlerConfig = HandlerConfigSchema.Value;

/// Validation schema for `MountConfig`.
pub const MountConfigSchema = z.objectOf(.{
    .query = typedSchema(schemaMod.ObjectTypeDef),
    .mutation = z.optional(typedSchema(schemaMod.ObjectTypeDef)),
    .types = z.withDefault(typedSchema([]const schemaMod.ObjectTypeDef), &.{}),
    .enums = z.withDefault(typedSchema([]const schemaMod.EnumTypeDef), &.{}),
    .inputs = z.withDefault(typedSchema([]const schemaMod.InputTypeDef), &.{}),
    .interfaces = z.withDefault(typedSchema([]const schemaMod.InterfaceTypeDef), &.{}),
    .unions = z.withDefault(typedSchema([]const schemaMod.UnionTypeDef), &.{}),
    .maxDepth = z.withDefault(z.positiveInt(usize, .{}), 32),
    .maxComplexity = z.withDefault(z.integer(usize, .{}), 500),
    .introspection = z.withDefault(z.boolean(.{}), true),
    .endpoint = z.withDefault(z.string(.{ .min = 1, .prefix = "/" }), "/graphql"),
    .maxBodySize = z.withDefault(z.positiveInt(usize, .{}), 2 * 1024 * 1024),
    .cors = z.withDefault(z.boolean(.{}), true),
    .allowGet = z.withDefault(z.boolean(.{}), true),
    .responseContentType = z.withDefault(z.string(.{ .min = 1 }), jsonMod.applicationJsonUtf8),
}, .{});
/// Server-side mount configuration. `server.graphql(.{ .query = …, .types = … })`
/// builds the `Schema` from the server's allocator and `std.Io`, so no
/// separate `Schema.init` is needed: schema fields and mount fields live in
/// one literal.
pub const MountConfig = MountConfigSchema.Value;

/// Splits a mount configuration into the handler half the HTTP layer needs.
/// The mount config carries the schema plus the handler fields; this keeps
/// that mapping in one place instead of at every call site.
pub fn handlerConfigFrom(cfg: MountConfig) HandlerConfig {
    return .{
        .endpoint = cfg.endpoint,
        .maxBodySize = cfg.maxBodySize,
        .cors = cfg.cors,
        .allowGet = cfg.allowGet,
        .responseContentType = cfg.responseContentType,
    };
}

/// Server state state.
pub const ServerState = struct {
    /// Ownership borrowed from the mounter; `unmount` reuses it to release
    /// the state, so the same allocator that mounted it must still be alive.
    allocator: Allocator,
    io: std.Io,
    schema: Schema,
    cfg: HandlerConfig,
};

const corsHeaders = [_]routerMod.Header{
    .{ .name = "Access-Control-Allow-Origin", .value = "*" },
};

const preflightHeaders = [_]routerMod.Header{
    .{ .name = "Access-Control-Allow-Origin", .value = "*" },
    .{ .name = "Access-Control-Allow-Methods", .value = "GET, POST, OPTIONS" },
    .{ .name = "Access-Control-Allow-Headers", .value = "Content-Type, Authorization, Accept" },
    .{ .name = "Access-Control-Max-Age", .value = "86400" },
};

fn getState(ctx: *Context) !*ServerState {
    return @ptrCast(@alignCast(ctx.userData orelse return error.SchemaNotMounted));
}

/// Mounts `schema` at `cfg.endpoint` (POST, GET, OPTIONS) atomically: if any
/// registration fails, the already-added routes are removed again.
///
/// The allocator and `std.Io` are explicit: they are the owner's, and are
/// carried in the mounted state so concurrent executions reuse exactly the
/// same resources instead of reaching for a process-wide default.
pub fn mount(
    allocator: Allocator,
    io: std.Io,
    router: *routerMod.Router,
    schema: Schema,
    cfg: HandlerConfig,
) !void {
    {
        var scratch: [4096]u8 = undefined;
        const issue = z.checkFirst(HandlerConfigSchema, cfg, &scratch, .{}) catch
            return error.InvalidConfig;
        if (issue != null) return error.InvalidConfig;
    }
    if (router.hasConflict(.POST, cfg.endpoint) or
        router.hasConflict(.GET, cfg.endpoint) or
        router.hasConflict(.OPTIONS, cfg.endpoint))
    {
        return error.DuplicateRoute;
    }

    const state = try allocator.create(ServerState);
    state.* = .{ .allocator = allocator, .io = io, .schema = schema, .cfg = cfg };
    errdefer allocator.destroy(state);

    try router.add(.POST, cfg.endpoint, &handlePost, .{ .userData = state });
    errdefer _ = router.remove(.POST, cfg.endpoint);
    try router.add(.GET, cfg.endpoint, &handleGet, .{ .userData = state });
    errdefer _ = router.remove(.GET, cfg.endpoint);
    try router.add(.OPTIONS, cfg.endpoint, &handleOptions, .{ .userData = state });
}

/// Removes the GraphQL routes and frees the mounted state.
pub fn unmount(router: *routerMod.Router, cfg: HandlerConfig) void {
    var state: ?*ServerState = null;
    for (router.entries()) |entry| {
        if (entry.userData) |userData| {
            if (!std.mem.eql(u8, entry.path, cfg.endpoint)) continue;
            if (entry.handler == &handlePost or entry.handler == &handleGet or entry.handler == &handleOptions) {
                state = @ptrCast(@alignCast(userData));
                break;
            }
        }
    }
    _ = router.remove(.POST, cfg.endpoint);
    _ = router.remove(.GET, cfg.endpoint);
    _ = router.remove(.OPTIONS, cfg.endpoint);
    if (state) |mounted| mounted.allocator.destroy(mounted);
}

fn handleOptions(ctx: *Context) anyerror!Response {
    const st = try getState(ctx);
    return .{
        .status = 204,
        .body = "",
        .headers = if (st.cfg.cors) &preflightHeaders else &.{},
    };
}

fn handleGet(ctx: *Context) anyerror!Response {
    const st = try getState(ctx);
    if (!st.cfg.allowGet) {
        return .{ .status = 405, .contentType = st.cfg.responseContentType, .body = try errorsBody(ctx.allocator, "GraphQL GET requests are disabled") };
    }

    const queryString = if (ctx.query.len > 0)
        ctx.query
    else if (std.mem.indexOfScalar(u8, ctx.path, '?')) |idx|
        ctx.path[idx + 1 ..]
    else
        "";

    const query = try formValue(ctx.allocator, queryString, "query");
    const variables = try formValue(ctx.allocator, queryString, "variables");
    const operationName = try formValue(ctx.allocator, queryString, "operationName");

    if (query == null or query.?.len == 0) {
        return respondError(st, ctx, 400, "Missing 'query' parameter in GET request");
    }
    return execute(ctx, st, query.?, variables, operationName);
}

fn handlePost(ctx: *Context) anyerror!Response {
    const st = try getState(ctx);
    if (ctx.body.len == 0) return respondError(st, ctx, 400, "Empty GraphQL request body");
    if (ctx.body.len > st.cfg.maxBodySize) {
        return respondError(st, ctx, 413, "GraphQL request body exceeds size limit");
    }

    var typeBuf: [96]u8 = undefined;
    const contentType = ctx.header("Content-Type");
    const mediaType = if (contentType) |value| jsonMod.normalize(&typeBuf, value) else "";

    // An omitted Content-Type is tolerated for existing clients. A supplied
    // but malformed or unsupported value is rejected below with 415.
    if (contentType == null or jsonMod.isJsonMediaType(contentType.?)) {
        return executeJson(ctx, st);
    }
    if (std.mem.eql(u8, mediaType, "application/graphql")) {
        return execute(ctx, st, ctx.body, null, null);
    }
    if (std.mem.eql(u8, mediaType, mediaTypeMod.formUrlEncoded)) {
        const query = try formValue(ctx.allocator, ctx.body, "query");
        const variables = try formValue(ctx.allocator, ctx.body, "variables");
        const operationName = try formValue(ctx.allocator, ctx.body, "operationName");
        if (query == null or query.?.len == 0) {
            return respondError(st, ctx, 400, "Missing 'query' field in form-encoded request");
        }
        return execute(ctx, st, query.?, variables, operationName);
    }

    return respondError(
        st,
        ctx,
        415,
        "Unsupported Media Type: expected a JSON media type, application/graphql, or application/x-www-form-urlencoded",
    );
}

fn executeJson(ctx: *Context, st: *ServerState) anyerror!Response {
    const parsed = jsonMod.parse(ctx.allocator, ctx.body) catch {
        return respondError(st, ctx, 400, "Invalid JSON payload in GraphQL request body");
    };
    if (parsed != .object) {
        return respondError(st, ctx, 400, "GraphQL JSON payload must be an object");
    }

    const object = parsed.object;
    const query = jsonMod.getString(&object, "query") orelse
        return respondError(st, ctx, 400, "GraphQL request object is missing the 'query' field");
    if (query.len == 0) {
        return respondError(st, ctx, 400, "'query' must be a non-empty string");
    }

    var variablesJson: ?[]const u8 = null;
    if (object.get("variables")) |variables| {
        if (variables != .null) {
            variablesJson = std.json.Stringify.valueAlloc(ctx.allocator, variables, .{}) catch
                return respondError(st, ctx, 500, "Failed to serialize GraphQL variables");
        }
    }

    const operationName = jsonMod.getString(&object, "operationName");
    if (operationName) |name| {
        if (name.len == 0) {
            return respondError(st, ctx, 400, "'operationName' must be a non-empty string when present");
        }
    }

    return execute(ctx, st, query, variablesJson, operationName);
}

fn execute(
    ctx: *Context,
    st: *ServerState,
    query: []const u8,
    variablesJson: ?[]const u8,
    operationName: ?[]const u8,
) anyerror!Response {
    const result = st.schema.executeRequest(ctx.allocator, query, variablesJson, operationName, null) catch |err| {
        return respondError(st, ctx, 500, @errorName(err));
    };
    return .{
        .status = 200,
        .contentType = st.cfg.responseContentType,
        .body = result,
        .headers = if (st.cfg.cors) &corsHeaders else &.{},
    };
}

fn respondError(st: *ServerState, ctx: *Context, status: u16, message: []const u8) anyerror!Response {
    return .{
        .status = status,
        .contentType = st.cfg.responseContentType,
        .body = try errorsBody(ctx.allocator, message),
        .headers = if (st.cfg.cors) &corsHeaders else &.{},
    };
}

fn errorsBody(allocator: Allocator, message: []const u8) Allocator.Error![]u8 {
    const Error = struct { message: []const u8 };
    return std.json.Stringify.valueAlloc(allocator, .{ .errors = [_]Error{.{ .message = message }} }, .{});
}

/// Reads a `name=value` pair out of a query string or form body and returns
/// the percent-decoded value. JSON keys inside the value are preserved.
fn formValue(allocator: Allocator, encoded: []const u8, name: []const u8) !?[]const u8 {
    var it = std.mem.splitScalar(u8, encoded, '&');
    while (it.next()) |pair| {
        if (pair.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (!std.mem.eql(u8, pair[0..eq], name)) continue;
        return try parseMod.percentDecodeStrict(allocator, pair[eq + 1 ..], .{ .plus_as_space = true });
    }
    return null;
}

test "form values are percent-decoded and keys preserved" {
    const testing = std.testing;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();

    const encoded = "query=%7B%20me%20%7B%20id%20%7D%20%7D&variables=%7B%22user-name%22%3A%22fiaz%22%7D";
    const query = (try formValue(arena.allocator(), encoded, "query")).?;
    try testing.expectEqualStrings("{ me { id } }", query);
    const variables = (try formValue(arena.allocator(), encoded, "variables")).?;
    try testing.expectEqualStrings("{\"user-name\":\"fiaz\"}", variables);
    try testing.expect(try formValue(arena.allocator(), encoded, "operationName") == null);
}

/// WebSocket subprotocol identifier for GraphQL subscriptions (`graphql-transport-ws`).
pub const SUBPROTOCOL = "graphql-transport-ws";

/// Response frame(s) produced by `handleSubscriptionMessage`.
pub const SubscriptionReply = struct {
    allocator: Allocator,
    frames: [][]u8,

    pub fn deinit(self: *SubscriptionReply) void {
        for (self.frames) |f| self.allocator.free(f);
        self.allocator.free(self.frames);
    }
};

/// Handles a single `graphql-transport-ws` JSON text message (`connection_init`,
/// `ping`, `subscribe`, `complete`) and returns zero or more outbound protocol frames.
pub fn handleSubscriptionMessage(allocator: Allocator, schema: *const Schema, msgText: []const u8) !SubscriptionReply {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, msgText, .{}) catch {
        const frames = try allocator.alloc([]u8, 0);
        return .{ .allocator = allocator, .frames = frames };
    };
    defer parsed.deinit();
    if (parsed.value != .object) {
        const frames = try allocator.alloc([]u8, 0);
        return .{ .allocator = allocator, .frames = frames };
    }
    const obj = parsed.value.object;
    const msgType = if (obj.get("type")) |v| switch (v) {
        .string => |s| s,
        else => "",
    } else "";

    if (std.mem.eql(u8, msgType, "connection_init")) {
        const frames = try allocator.alloc([]u8, 1);
        frames[0] = try allocator.dupe(u8, "{\"type\":\"connection_ack\"}");
        return .{ .allocator = allocator, .frames = frames };
    }
    if (std.mem.eql(u8, msgType, "ping")) {
        const frames = try allocator.alloc([]u8, 1);
        frames[0] = try allocator.dupe(u8, "{\"type\":\"pong\"}");
        return .{ .allocator = allocator, .frames = frames };
    }
    if (std.mem.eql(u8, msgType, "subscribe")) {
        const id = if (obj.get("id")) |v| switch (v) {
            .string => |s| s,
            else => "1",
        } else "1";
        const payloadObj = if (obj.get("payload")) |p| switch (p) {
            .object => |o| o,
            else => return .{ .allocator = allocator, .frames = try allocator.alloc([]u8, 0) },
        } else return .{ .allocator = allocator, .frames = try allocator.alloc([]u8, 0) };
        const query = if (payloadObj.get("query")) |q| switch (q) {
            .string => |s| s,
            else => "",
        } else "";
        const opName: ?[]const u8 = if (payloadObj.get("operationName")) |on| switch (on) {
            .string => |s| s,
            else => null,
        } else null;
        const varsJson: ?[]u8 = if (payloadObj.get("variables")) |v|
            try std.json.Stringify.valueAlloc(allocator, v, .{})
        else
            null;
        defer if (varsJson) |vj| allocator.free(vj);

        var execArena = std.heap.ArenaAllocator.init(allocator);
        defer execArena.deinit();
        const resultJson = try schema.executeRequest(execArena.allocator(), query, varsJson, opName, null);

        const idJson = try std.json.Stringify.valueAlloc(allocator, id, .{});
        defer allocator.free(idJson);

        const frames = try allocator.alloc([]u8, 2);
        errdefer allocator.free(frames);
        frames[0] = try std.fmt.allocPrint(allocator, "{{\"id\":{s},\"type\":\"next\",\"payload\":{s}}}", .{ idJson, resultJson });
        errdefer allocator.free(frames[0]);
        frames[1] = try std.fmt.allocPrint(allocator, "{{\"id\":{s},\"type\":\"complete\"}}", .{idJson});
        return .{ .allocator = allocator, .frames = frames };
    }
    return .{ .allocator = allocator, .frames = try allocator.alloc([]u8, 0) };
}

test "graphql-transport-ws handles connection_init, ping, subscribe with JSON-escaped id, and complete" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const dummySchema = Schema.init(a, io, .{
        .query = .{ .name = "Query", .fields = &.{} },
    });
    var ack = try handleSubscriptionMessage(a, &dummySchema, "{\"type\":\"connection_init\"}");
    defer ack.deinit();
    try std.testing.expectEqual(@as(usize, 1), ack.frames.len);
    try std.testing.expectEqualStrings("{\"type\":\"connection_ack\"}", ack.frames[0]);

    var pong = try handleSubscriptionMessage(a, &dummySchema, "{\"type\":\"ping\"}");
    defer pong.deinit();
    try std.testing.expectEqual(@as(usize, 1), pong.frames.len);
    try std.testing.expectEqualStrings("{\"type\":\"pong\"}", pong.frames[0]);

    // Regression test: quotes/backslashes in subscription id must be JSON-escaped, never injected raw.
    var sub = try handleSubscriptionMessage(a, &dummySchema, "{\"id\":\"a\\\"b\\\\c\",\"type\":\"subscribe\",\"payload\":{\"query\":\"{ __typename }\"}}");
    defer sub.deinit();
    try std.testing.expectEqual(@as(usize, 2), sub.frames.len);
    var parsedNext = try std.json.parseFromSlice(std.json.Value, a, sub.frames[0], .{});
    defer parsedNext.deinit();
    try std.testing.expectEqualStrings("a\"b\\c", parsedNext.value.object.get("id").?.string);
}

test "error bodies are valid GraphQL error envelopes" {
    const testing = std.testing;
    const body = try errorsBody(testing.allocator, "boom");
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("{\"errors\":[{\"message\":\"boom\"}]}", body);
}
