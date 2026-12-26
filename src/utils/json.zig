//! JSON support shared by the REST and GraphQL layers.
//!
//! Three concerns live here and nowhere else:
//!
//! 1. **Media types.** [`classifyMediaType`] validates Content-Type syntax and
//!    distinguishes JSON documents, JSON5, line-delimited JSON, and JSON text
//!    sequences. [`isJsonMediaType`] is intentionally limited to document
//!    formats that Zig's standard JSON parser can consume as a single value.
//!
//! 2. **Arbitrary keys.** [`Object`] helpers read keys that are not valid Zig
//!    identifiers (`user-name`, `@context`, `Content-Type`, `123user`)
//!    directly, because JSON keys are arbitrary strings and are preserved
//!    exactly as received.
//!
//! 3. **Exact struct typing.** [`decode`] and [`encode`] use the Zig field
//!    names verbatim. Any JSON key is representable as a struct field through
//!    Zig's quoted identifiers, so no key-mapping layer is needed:
//!
//!    ```zig
//!    const User = struct {
//!        @"user-name": []const u8,
//!        @"@context": []const u8,
//!        @"123user": []const u8,
//!    };
//!    const user = try httpx.json.decode(User, arena, body);
//!    const wire = try httpx.json.encode(allocator, user);
//!    ```
//!
//!    Optional fields accept `null` and absence, fields with Zig defaults are
//!    optional on input, and unknown JSON keys are ignored so a producer can
//!    add fields without breaking consumers.

const std = @import("std");
const Allocator = std.mem.Allocator;
const parseMod = @import("../common/parse.zig");

pub const Value = std.json.Value;
pub const Object = std.json.ObjectMap;
pub const Array = std.json.Array;

/// Canonical request/response media type used when nothing else is asked for.
pub const applicationJson = "application/json";
/// Canonical value, including the charset parameter every JSON body implies.
pub const applicationJsonUtf8 = "application/json; charset=utf-8";

/// Detected JSON media format.
pub const MediaKind = enum { document, json5, lineDelimited, sequence, unsupported };

fn validParameters(value: []const u8) bool {
    var i: usize = 0;
    while (i < value.len) {
        while (i < value.len and (value[i] == ' ' or value[i] == '\t')) : (i += 1) {}
        if (i == value.len or value[i] != ';') return false;
        i += 1;
        while (i < value.len and (value[i] == ' ' or value[i] == '\t')) : (i += 1) {}
        const name_start = i;
        while (i < value.len and parseMod.isTokenChar(value[i])) : (i += 1) {}
        if (i == name_start) return false;
        while (i < value.len and (value[i] == ' ' or value[i] == '\t')) : (i += 1) {}
        if (i == value.len or value[i] != '=') return false;
        i += 1;
        while (i < value.len and (value[i] == ' ' or value[i] == '\t')) : (i += 1) {}
        if (i == value.len) return false;
        if (value[i] == '"') {
            i += 1;
            var closed = false;
            while (i < value.len) : (i += 1) {
                const c = value[i];
                if (c == '"') {
                    i += 1;
                    closed = true;
                    break;
                }
                if (c == '\\') {
                    i += 1;
                    if (i == value.len or value[i] < 0x20 or value[i] == 0x7f) return false;
                } else if ((c < 0x20 and c != '\t') or c == 0x7f) return false;
            }
            if (!closed) return false;
        } else {
            const start = i;
            while (i < value.len and parseMod.isTokenChar(value[i])) : (i += 1) {}
            if (i == start) return false;
        }
        while (i < value.len and (value[i] == ' ' or value[i] == '\t')) : (i += 1) {}
        if (i < value.len and value[i] != ';') return false;
    }
    return true;
}

/// Normalizes a syntactically valid `Content-Type` to its lowercased
/// type/subtype. Invalid type tokens or parameters return `""`.
pub fn normalize(buf: []u8, contentType: []const u8) []const u8 {
    const value = std.mem.trim(u8, contentType, " \t");
    var i: usize = 0;
    while (i < value.len and value[i] != ';') : (i += 1) {}
    const media = std.mem.trimEnd(u8, value[0..i], " \t");
    if (media.len == 0 or media.len > buf.len or !validParameters(value[i..])) return "";
    const slash = std.mem.indexOfScalar(u8, media, '/') orelse return "";
    if (slash == 0 or slash + 1 >= media.len or std.mem.indexOfScalar(u8, media[slash + 1 ..], '/') != null) return "";
    for (media, 0..) |c, index| {
        if (index == slash) continue;
        if (!parseMod.isTokenChar(c)) return "";
    }
    return std.ascii.lowerString(buf, media);
}

/// True for a valid single-document JSON media type, including structured
/// syntax suffixes and legacy aliases. Formats requiring a different parser
/// are available through `classifyMediaType` but intentionally return false.
pub fn classifyMediaType(contentType: []const u8) MediaKind {
    var buf: [96]u8 = undefined;
    const mt = normalize(&buf, contentType);
    if (mt.len == 0) return .unsupported;

    const slash = std.mem.indexOfScalar(u8, mt, '/') orelse return .unsupported;
    if (slash == 0 or slash + 1 >= mt.len) return .unsupported;
    const sub = mt[slash + 1 ..];

    if (std.mem.eql(u8, mt, "application/json") or std.mem.eql(u8, mt, "text/json") or
        std.mem.eql(u8, mt, "application/x-json") or std.mem.eql(u8, mt, "application/csp-report") or
        std.mem.endsWith(u8, sub, "+json")) return .document;
    if (std.mem.eql(u8, mt, "application/json5") or std.mem.eql(u8, mt, "text/json5")) return .json5;
    if (std.mem.eql(u8, mt, "application/jsonl") or std.mem.eql(u8, mt, "application/ndjson") or
        std.mem.eql(u8, mt, "application/x-ndjson") or std.mem.eql(u8, mt, "text/ndjson")) return .lineDelimited;
    if (std.mem.eql(u8, mt, "application/json-seq") or std.mem.eql(u8, mt, "text/json-seq")) return .sequence;
    return .unsupported;
}

/// Reports whether JSON Media Type.
pub fn isJsonMediaType(contentType: []const u8) bool {
    return classifyMediaType(contentType) == .document;
}

/// Parses a JSON document into a dynamically typed value. The returned value
/// borrows `arena`; keys stay exactly as written in the document.
pub fn parse(arena: Allocator, source: []const u8) DecodeError!Value {
    return std.json.parseFromSliceLeaky(Value, arena, source, .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidJson,
    };
}

/// Errors returned when decoding JSON input.
pub const DecodeError = Allocator.Error || error{
    InvalidJson,
    UnexpectedToken,
    MissingField,
    InvalidValue,
    UnsupportedType,
};

fn mapDecodeError(err: anyerror) DecodeError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.MissingField => error.MissingField,
        error.UnexpectedToken, error.UnknownField => error.UnexpectedToken,
        error.InvalidNumber,
        error.Overflow,
        error.InvalidCharacter,
        error.InvalidEnumTag,
        => error.InvalidValue,
        else => error.InvalidJson,
    };
}

/// Decodes a JSON document into `T` using the exact Zig field names.
/// Backed by `std.json.parseFromSliceLeaky`: unknown fields are ignored,
/// optional fields accept `null` or absence, and Zig defaults fill missing
/// fields. Processes scalar/string/int/float/enum/bool/struct fields through
/// the standard library's typed decoder.
pub fn decode(comptime T: type, arena: Allocator, source: []const u8) DecodeError!T {
    return std.json.parseFromSliceLeaky(T, arena, source, .{
        .ignore_unknown_fields = true,
        .duplicate_field_behavior = .use_last,
    }) catch |err| return mapDecodeError(err);
}

/// Serializes any Zig value to compact JSON using its exact field names.
/// Backed directly by `std.json.Stringify.valueAlloc`.
pub fn encode(allocator: Allocator, value: anytype) DecodeError![]u8 {
    const T = @TypeOf(value);
    if (T == Object) return encode(allocator, Value{ .object = value });
    if (T == Array) return encode(allocator, Value{ .array = value });
    return std.json.Stringify.valueAlloc(allocator, value, .{}) catch error.OutOfMemory;
}

pub const encodeAny = encode;

/// Looks up a key exactly as received, including keys that are not valid Zig
/// identifiers (`user-name`, `@context`, `Content-Type`, `123user`).
pub fn get(object: *const Object, key: []const u8) ?Value {
    return object.get(key);
}

/// Case-insensitive lookup, useful for header-style keys (`Content-Type`).
pub fn getIgnoreCase(object: *const Object, key: []const u8) ?Value {
    for (object.keys(), 0..) |candidate, i| {
        if (std.ascii.eqlIgnoreCase(candidate, key)) return object.values()[i];
    }
    return null;
}

/// Returns string.
pub fn getString(object: *const Object, key: []const u8) ?[]const u8 {
    const v = object.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        .integer, .float, .number_string, .bool => null,
        else => null,
    };
}

/// Returns int.
pub fn getInt(object: *const Object, key: []const u8) ?i64 {
    const v = object.get(key) orelse return null;
    return switch (v) {
        .integer => |i| i,
        .number_string => |s| std.fmt.parseInt(i64, s, 10) catch null,
        else => null,
    };
}

/// Returns float.
pub fn getFloat(object: *const Object, key: []const u8) ?f64 {
    const v = object.get(key) orelse return null;
    return switch (v) {
        .float => |f| f,
        .integer => |i| @floatFromInt(i),
        .number_string => |s| std.fmt.parseFloat(f64, s) catch null,
        else => null,
    };
}

/// Returns bool.
pub fn getBool(object: *const Object, key: []const u8) ?bool {
    const v = object.get(key) orelse return null;
    return switch (v) {
        .bool => |b| b,
        else => null,
    };
}

/// Returns object.
pub fn getObject(object: *const Object, key: []const u8) ?Object {
    const v = object.get(key) orelse return null;
    return switch (v) {
        .object => |o| o,
        else => null,
    };
}

/// Returns array.
pub fn getArray(object: *const Object, key: []const u8) ?Array {
    const v = object.get(key) orelse return null;
    return switch (v) {
        .array => |a| a,
        else => null,
    };
}

test "classifies JSON media types precisely and validates Content-Type syntax" {
    const testing = std.testing;
    const accepted = [_][]const u8{
        "application/json",
        "APPLICATION/JSON; charset=utf-8",
        " text/json ",
        "application/x-json",
        "application/csp-report",
        "application/problem+json",
        "application/vnd.api+json",
        "application/prs.example+json",
        "application/x.example+json",
        "application/not-yet-registered+json; charset=utf-8",
    };
    for (accepted) |ct| try testing.expect(isJsonMediaType(ct));

    try testing.expectEqual(MediaKind.json5, classifyMediaType("application/json5"));
    try testing.expectEqual(MediaKind.lineDelimited, classifyMediaType("application/x-ndjson"));
    try testing.expectEqual(MediaKind.sequence, classifyMediaType("application/json-seq"));
    try testing.expect(!isJsonMediaType("application/json5"));
    try testing.expect(!isJsonMediaType("application/jsonl"));
    try testing.expect(!isJsonMediaType("application/ndjson"));
    try testing.expect(!isJsonMediaType("application/x-ndjson"));
    try testing.expect(!isJsonMediaType("application/json-seq"));

    const rejected = [_][]const u8{
        "",
        "   ",
        "text/plain",
        "application/xml",
        "application/octet-stream",
        "multipart/form-data; boundary=x",
        "application/x-www-form-urlencoded",
        "application/graphql",
        "text/html; charset=utf-8",
        "application/jsonx",
        "application/jsonx+jsonx",
        "application/not-json",
        "text/plain-json",
        "application/json/extra",
        "application /json",
        "application/json; charset=",
        "application/json; charset=\"utf-8",
        "application/json; charset=utf-8 garbage",
    };
    for (rejected) |ct| try testing.expect(!isJsonMediaType(ct));
}

/// Custom serializer interface for type `T`.
pub fn Serializer(comptime T: type) type {
    return struct {
        encodeFn: *const fn (allocator: Allocator, value: T) anyerror![]u8,

        /// Encodes `value` into an owned byte slice using `encodeFn`.
        pub fn encode(self: @This(), allocator: Allocator, value: T) anyerror![]u8 {
            return self.encodeFn(allocator, value);
        }
    };
}

/// Custom deserializer interface for type `T`.
pub fn Deserializer(comptime T: type) type {
    return struct {
        decodeFn: *const fn (allocator: Allocator, bytes: []const u8) anyerror!T,

        /// Decodes `bytes` into `T` using `decodeFn`.
        pub fn decode(self: @This(), allocator: Allocator, bytes: []const u8) anyerror!T {
            return self.decodeFn(allocator, bytes);
        }
    };
}

/// Streams a slice of values as newline-delimited JSON (NDJSON / JSON Lines) into `writer`.
pub fn writeNdjson(allocator: Allocator, comptime T: type, items: []const T, writer: anytype) !void {
    for (items) |item| {
        const line = try std.json.Stringify.valueAlloc(allocator, item, .{});
        defer allocator.free(line);
        try writer.writeAll(line);
        try writer.writeAll("\n");
    }
}

/// Incremental NDJSON (newline-delimited JSON) stream deserializer.
/// Feeds arbitrary byte chunks and invokes `onItem` for each complete JSON record.
pub fn NdjsonStream(comptime T: type) type {
    return struct {
        allocator: Allocator,
        buf: std.ArrayList(u8) = .empty,

        pub fn init(allocator: Allocator) @This() {
            return .{ .allocator = allocator };
        }

        pub fn deinit(self: *@This()) void {
            self.buf.deinit(self.allocator);
        }

        pub fn feed(
            self: *@This(),
            chunk: []const u8,
            ctx: ?*anyopaque,
            onItem: *const fn (ctx: ?*anyopaque, value: T) anyerror!void,
        ) !void {
            if (chunk.len > 0) try self.buf.appendSlice(self.allocator, chunk);
            var start: usize = 0;
            while (std.mem.indexOfScalarPos(u8, self.buf.items, start, '\n')) |nl| {
                const rawLine = std.mem.trim(u8, self.buf.items[start..nl], " \t\r");
                start = nl + 1;
                if (rawLine.len == 0) continue;
                var parsed = try std.json.parseFromSlice(T, self.allocator, rawLine, .{ .ignore_unknown_fields = true });
                defer parsed.deinit();
                try onItem(ctx, parsed.value);
            }
            if (start > 0) {
                const rem = self.buf.items.len - start;
                if (rem > 0) std.mem.copyForwards(u8, self.buf.items[0..rem], self.buf.items[start..]);
                self.buf.items.len = rem;
            }
        }

        pub fn finish(
            self: *@This(),
            ctx: ?*anyopaque,
            onItem: *const fn (ctx: ?*anyopaque, value: T) anyerror!void,
        ) !void {
            const rawLine = std.mem.trim(u8, self.buf.items, " \t\r\n");
            if (rawLine.len == 0) return;
            var parsed = try std.json.parseFromSlice(T, self.allocator, rawLine, .{ .ignore_unknown_fields = true });
            defer parsed.deinit();
            self.buf.items.len = 0;
            try onItem(ctx, parsed.value);
        }
    };
}

test "NDJSON streaming serialization/deserialization and custom Serializer/Deserializer" {
    const a = std.testing.allocator;
    const Item = struct { id: u32, name: []const u8 };

    var wire = std.ArrayList(u8).empty;
    defer wire.deinit(a);
    var lw = std.Io.Writer.Allocating.fromArrayList(a, &wire);
    defer wire = lw.toArrayList();
    try writeNdjson(a, Item, &.{ .{ .id = 1, .name = "one" }, .{ .id = 2, .name = "two" } }, &lw.writer);

    var stream = NdjsonStream(Item).init(a);
    defer stream.deinit();
    var sum: u32 = 0;
    const cb = struct {
        fn on(ctx: ?*anyopaque, val: Item) anyerror!void {
            const s: *u32 = @ptrCast(@alignCast(ctx.?));
            s.* += val.id;
        }
    }.on;
    // Feed in small arbitrary chunks across line boundaries.
    const written = lw.written();
    var pos: usize = 0;
    while (pos < written.len) {
        const step = @min(5, written.len - pos);
        try stream.feed(written[pos .. pos + step], &sum, cb);
        pos += step;
    }
    try stream.finish(&sum, cb);
    try std.testing.expectEqual(@as(u32, 3), sum);

    const ser = Serializer(u32){
        .encodeFn = struct {
            fn enc(alloc: Allocator, v: u32) anyerror![]u8 {
                return std.fmt.allocPrint(alloc, "v:{d}", .{v});
            }
        }.enc,
    };
    const de = Deserializer(u32){
        .decodeFn = struct {
            fn dec(_: Allocator, bytes: []const u8) anyerror!u32 {
                if (!std.mem.startsWith(u8, bytes, "v:")) return error.InvalidFormat;
                return std.fmt.parseInt(u32, bytes[2..], 10);
            }
        }.dec,
    };
    const encoded = try ser.encode(a, 99);
    defer a.free(encoded);
    try std.testing.expectEqual(@as(u32, 99), try de.decode(a, encoded));
}

test "reads arbitrary JSON keys that are not Zig identifiers" {
    const testing = std.testing;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();

    const body =
        \\{
        \\  "user-name": "Example User",
        \\  "user_name": "Example User",
        \\  "user.name": "Example User",
        \\  "user name": "Example User",
        \\  "user@email": "user@example.com",
        \\  "user/id": 123,
        \\  "123user": "Example User",
        \\  "@context": "https://schema.org",
        \\  "$schema": "https://example.com/schema",
        \\  "Content-Type": "application/json",
        \\  "X-API-Key": "secret",
        \\  "HTTP/2": true,
        \\  "snake_case": true,
        \\  "camelCase": true,
        \\  "PascalCase": true
        \\}
    ;
    const parsed = try parse(arena.allocator(), body);
    const obj = parsed.object;

    try testing.expectEqualStrings("Example User", getString(&obj, "user-name").?);
    try testing.expectEqualStrings("Example User", getString(&obj, "user.name").?);
    try testing.expectEqualStrings("Example User", getString(&obj, "user name").?);
    try testing.expectEqualStrings("user@example.com", getString(&obj, "user@email").?);
    try testing.expectEqual(@as(i64, 123), getInt(&obj, "user/id").?);
    try testing.expectEqualStrings("Example User", getString(&obj, "123user").?);
    try testing.expectEqualStrings("https://schema.org", getString(&obj, "@context").?);
    try testing.expectEqualStrings("https://example.com/schema", getString(&obj, "$schema").?);
    try testing.expectEqualStrings("application/json", getString(&obj, "Content-Type").?);
    try testing.expectEqualStrings("secret", getString(&obj, "X-API-Key").?);
    try testing.expect(getBool(&obj, "HTTP/2").?);

    const encoded = try encode(testing.allocator, obj);
    defer testing.allocator.free(encoded);
    const roundTrip = try parse(arena.allocator(), encoded);
    for ([_][]const u8{ "user-name", "user_name", "user.name", "user name", "user@email", "user/id", "123user", "@context", "$schema", "Content-Type", "X-API-Key", "HTTP/2", "snake_case", "camelCase", "PascalCase" }) |key| {
        try testing.expect(roundTrip.object.contains(key));
    }

    // Case-insensitive helper resolves header-style keys.
    try testing.expect(getIgnoreCase(&obj, "CONTENT-TYPE") != null);
}

test "quoted identifiers decode and encode every arbitrary JSON key" {
    const testing = std.testing;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();

    const User = struct {
        @"user-name": []const u8,
        user_name: []const u8,
        @"user.name": []const u8,
        @"user name": []const u8,
        @"user@email": []const u8,
        @"user/id": u32,
        @"123user": []const u8,
        @"@context": []const u8,
        @"$schema": []const u8,
        @"Content-Type": []const u8,
        @"X-API-Key": []const u8,
        @"HTTP/2": bool,
        snake_case: bool,
        camelCase: bool,
        PascalCase: bool,
    };

    const body =
        \\{
        \\  "user-name": "Fiaz",
        \\  "user_name": "Fiaz",
        \\  "user.name": "Fiaz",
        \\  "user name": "Fiaz",
        \\  "user@email": "fiaz@example.com",
        \\  "user/id": 123,
        \\  "123user": "Fiaz",
        \\  "@context": "https://schema.org",
        \\  "$schema": "https://example.com/schema",
        \\  "Content-Type": "application/json",
        \\  "X-API-Key": "secret",
        \\  "HTTP/2": true,
        \\  "snake_case": true,
        \\  "camelCase": true,
        \\  "PascalCase": true
        \\}
    ;

    const user = try decode(User, arena.allocator(), body);
    try testing.expectEqualStrings("Fiaz", user.@"user-name");
    try testing.expectEqualStrings("Fiaz", user.user_name);
    try testing.expectEqualStrings("Fiaz", user.@"user.name");
    try testing.expectEqualStrings("Fiaz", user.@"user name");
    try testing.expectEqualStrings("fiaz@example.com", user.@"user@email");
    try testing.expectEqual(@as(u32, 123), user.@"user/id");
    try testing.expectEqualStrings("Fiaz", user.@"123user");
    try testing.expectEqualStrings("https://schema.org", user.@"@context");
    try testing.expectEqualStrings("https://example.com/schema", user.@"$schema");
    try testing.expectEqualStrings("application/json", user.@"Content-Type");
    try testing.expectEqualStrings("secret", user.@"X-API-Key");
    try testing.expect(user.@"HTTP/2");
    try testing.expect(user.snake_case);
    try testing.expect(user.camelCase);
    try testing.expect(user.PascalCase);

    // Encoding uses the exact same quoted field names.
    const encoded = try encode(testing.allocator, user);
    defer testing.allocator.free(encoded);
    try testing.expect(std.mem.indexOf(u8, encoded, "\"user-name\":\"Fiaz\"") != null);
    try testing.expect(std.mem.indexOf(u8, encoded, "\"user/id\":123") != null);
    try testing.expect(std.mem.indexOf(u8, encoded, "\"@context\":\"https://schema.org\"") != null);
    try testing.expect(std.mem.indexOf(u8, encoded, "\"HTTP/2\":true") != null);
}

test "missing required fields and wrong tokens are reported" {
    const testing = std.testing;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();

    const User = struct { name: []const u8 };
    try testing.expectError(error.MissingField, decode(User, arena.allocator(), "{}"));
    try testing.expectError(error.UnexpectedToken, decode(User, arena.allocator(), "[]"));
    try testing.expectError(error.InvalidJson, decode(User, arena.allocator(), "{"));
}

test "round-trips nested structures, enums, and slices" {
    const testing = std.testing;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();

    const Role = enum { admin, member };
    const Address = struct { city: []const u8, zip: []const u8 };
    const Profile = struct {
        name: []const u8,
        role: Role,
        active: bool,
        score: f64,
        tags: []const []const u8,
        address: Address,
    };

    const profile = Profile{
        .name = "Example User",
        .role = .admin,
        .active = true,
        .score = 9.5,
        .tags = &.{ "one", "two" },
        .address = .{ .city = "Lahore", .zip = "54000" },
    };

    const encoded = try encode(arena.allocator(), profile);
    const decoded = try decode(Profile, arena.allocator(), encoded);
    try testing.expectEqualStrings("Example User", decoded.name);
    try testing.expectEqual(Role.admin, decoded.role);
    try testing.expect(decoded.active);
    try testing.expectEqual(@as(f64, 9.5), decoded.score);
    try testing.expectEqual(@as(usize, 2), decoded.tags.len);
    try testing.expectEqualStrings("Lahore", decoded.address.city);
}

test "std-backed decode maps errors and preserves permissive options" {
    const testing = std.testing;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const Config = struct {
        name: []const u8,
        count: u32 = 7,
        mode: enum { fast, safe } = .safe,
    };
    const parsed = try decode(Config, a, "{\"name\":\"first\",\"name\":\"last\",\"extra\":true}");
    try testing.expectEqualStrings("last", parsed.name);
    try testing.expectEqual(@as(u32, 7), parsed.count);
    try testing.expectEqual(@as(@TypeOf(parsed.mode), .safe), parsed.mode);

    try testing.expectError(error.InvalidValue, decode(Config, a, "{\"name\":\"x\",\"count\":\"bad\"}"));
    try testing.expectError(error.InvalidValue, decode(Config, a, "{\"name\":\"x\",\"mode\":\"other\"}"));
    try testing.expectError(error.InvalidValue, decode(struct { n: u8 }, a, "{\"n\":999}"));
    try testing.expectError(error.InvalidJson, decode(Config, a, "{\"name\":"));
    try testing.expectError(error.InvalidJson, parse(a, "[1,"));
}

test "json encode and decode clean up on allocation failure" {
    const testing = std.testing;
    const User = struct { name: []const u8, tags: []const []const u8 };
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(allocator: Allocator) !void {
            var arena = std.heap.ArenaAllocator.init(allocator);
            defer arena.deinit();
            const user = try decode(User, arena.allocator(), "{\"name\":\"fiaz\",\"tags\":[\"a\",\"b\"]}");
            const encoded = try encode(allocator, user);
            defer allocator.free(encoded);
            try std.testing.expect(std.mem.indexOf(u8, encoded, "fiaz") != null);
        }
    }.run, .{});
}
