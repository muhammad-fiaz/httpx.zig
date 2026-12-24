//! Case-insensitive HTTP header collection with injection protection.
//!
//! Shared by client, server, protocol, and web layers. Header names are
//! validated as RFC 9110 tokens and values as visible ASCII, SP, or HTAB;
//! CRLF injection and null bytes are rejected at the API boundary.

const std = @import("std");
const z = @import("zigantic");
const Allocator = std.mem.Allocator;
const parseMod = @import("../parse.zig");

/// Canonical wire names for commonly shared HTTP fields. Names remain
/// strings because HTTP field names are extensible and case-insensitive.
pub const names = struct {
    /// Wire name for the `Accept` request header.
    pub const accept = "Accept";
    /// Wire name for the `Accept-Charset` request header.
    pub const acceptCharset = "Accept-Charset";
    /// Wire name for the `Accept-Encoding` request header.
    pub const acceptEncoding = "Accept-Encoding";
    /// Wire name for the `Accept-Language` request header.
    pub const acceptLanguage = "Accept-Language";
    /// Wire name for the `Cache-Control` header.
    pub const cacheControl = "Cache-Control";
    /// Wire name for the `Content-Disposition` header.
    pub const contentDisposition = "Content-Disposition";
    /// Wire name for the `Content-Encoding` header.
    pub const contentEncoding = "Content-Encoding";
    /// Wire name for the `Content-Language` header.
    pub const contentLanguage = "Content-Language";
    /// Wire name for the `Content-Length` header.
    pub const contentLength = "Content-Length";
    /// Wire name for the `Content-Range` header.
    pub const contentRange = "Content-Range";
    /// Wire name for the `Content-Transfer-Encoding` header.
    pub const contentTransferEncoding = "Content-Transfer-Encoding";
    /// Wire name for the `Content-Type` header.
    pub const contentType = "Content-Type";
    /// Wire name for the `ETag` header.
    pub const etag = "ETag";
    /// Wire name for the `Last-Modified` header.
    pub const lastModified = "Last-Modified";
    /// Wire name for the `Location` header.
    pub const location = "Location";
    /// Wire name for the `Trailer` header.
    pub const trailer = "Trailer";
    /// Wire name for the `Transfer-Encoding` header.
    pub const transferEncoding = "Transfer-Encoding";
    /// Wire name for the `Vary` header.
    pub const vary = "Vary";
};

/// Validation schema for `Header`.
pub const HeaderSchema = z.objectOf(.{
    .name = z.string(.{ .min = 1 }),
    .value = z.string(.{}),
}, .{});
/// Single HTTP header name/value pair shared by client, router, and protocol code.
pub const Header = HeaderSchema.Value;

/// Case-insensitive lookup in a header slice. Returns the first match.
pub fn findValue(headers: []const Header, name: []const u8) ?[]const u8 {
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

/// Allocator-owned, ordered collection of HTTP headers with case-insensitive lookup.
pub const Headers = struct {
    /// Allocator used for header names, values, and the entry list.
    allocator: Allocator,
    entries: std.ArrayList(Header) = .empty,

    /// Initializes an empty header collection bound to `allocator`.
    pub fn init(allocator: Allocator) Headers {
        return .{ .allocator = allocator };
    }

    /// Frees all header names, values, and the entry list; the value becomes invalid.
    pub fn deinit(self: *Headers) void {
        for (self.entries.items) |h| {
            self.allocator.free(h.name);
            self.allocator.free(h.value);
        }
        self.entries.deinit(self.allocator);
        self.* = undefined;
    }

    /// Sets `name` to `value`, replacing the first case-insensitive match or appending.
    /// Fails with `error.InvalidHeader` for invalid names or values.
    pub fn set(self: *Headers, name: []const u8, value: []const u8) !void {
        try validateName(name);
        try validateValue(value);
        for (self.entries.items) |*h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) {
                // Allocate before freeing: a failed allocation must leave the
                // existing entry intact instead of dangling.
                const fresh = try self.allocator.dupe(u8, value);
                self.allocator.free(h.value);
                h.value = fresh;
                return;
            }
        }
        try self.append(name, value);
    }

    /// Appends a header without replacing duplicates; validates the name and value.
    pub fn append(self: *Headers, name: []const u8, value: []const u8) !void {
        try validateName(name);
        try validateValue(value);
        const name_copy = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(name_copy);
        const value_copy = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(value_copy);
        try self.entries.append(self.allocator, .{ .name = name_copy, .value = value_copy });
    }

    /// Case-insensitive lookup; returns first match.
    pub fn get(self: *const Headers, name: []const u8) ?[]const u8 {
        for (self.entries.items) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    /// Removes all entries matching `name` case-insensitively and frees their storage.
    /// Returns true when at least one entry was removed.
    pub fn remove(self: *Headers, name: []const u8) bool {
        var removed = false;
        var i: usize = 0;
        while (i < self.entries.items.len) {
            if (std.ascii.eqlIgnoreCase(self.entries.items[i].name, name)) {
                const h = self.orderedRemove(i);
                self.allocator.free(h.name);
                self.allocator.free(h.value);
                removed = true;
            } else {
                i += 1;
            }
        }
        return removed;
    }

    fn orderedRemove(self: *Headers, i: usize) Header {
        const old = self.entries.items[i];
        _ = self.entries.orderedRemove(i);
        return old;
    }

    /// Reports whether a header with `name` exists, ignoring case.
    pub fn contains(self: *const Headers, name: []const u8) bool {
        return self.get(name) != null;
    }

    /// Returns the number of stored header entries, including duplicates.
    pub fn count(self: *const Headers) usize {
        return self.entries.items.len;
    }

    /// Frees every stored entry and keeps the collection allocated for reuse.
    pub fn clear(self: *Headers) void {
        for (self.entries.items) |h| {
            self.allocator.free(h.name);
            self.allocator.free(h.value);
        }
        self.entries.clearRetainingCapacity();
    }
};

// Validates that a header name is a non-empty RFC 9110 token of at most 256 bytes.
fn validateName(name: []const u8) !void {
    if (name.len == 0 or name.len > 256 or !parseMod.isToken(name)) return error.InvalidHeader;
}

// Validates field-value bytes (no CTL except HTAB, no DEL) and an 8192-byte cap.
fn validateValue(value: []const u8) !void {
    if (value.len > 8192) return error.InvalidHeader;
    for (value) |c| {
        if (!parseMod.isFieldValueChar(c)) return error.InvalidHeader;
    }
}

/// Validates one HTTP field name and value using the same limits as `Headers`.
/// Use this when serializing borrowed header pairs that did not pass through
/// the owning collection API.
pub fn validate(name: []const u8, value: []const u8) !void {
    try validateName(name);
    try validateValue(value);
}

// Tests

test "set and get header case-insensitive" {
    const a = std.testing.allocator;
    var h = Headers.init(a);
    defer h.deinit();

    try h.set("Content-Type", "application/json");
    try std.testing.expectEqualStrings("application/json", h.get("content-type").?);
    try std.testing.expectEqualStrings("application/json", h.get("CONTENT-TYPE").?);
}

test "set replaces existing header" {
    const a = std.testing.allocator;
    var h = Headers.init(a);
    defer h.deinit();

    try h.set("X-Custom", "first");
    try h.set("x-custom", "second");
    try std.testing.expectEqualStrings("second", h.get("X-Custom").?);
    try std.testing.expectEqual(@as(usize, 1), h.count());
}

test "rejects CRLF injection in header value" {
    const a = std.testing.allocator;
    var h = Headers.init(a);
    defer h.deinit();

    try std.testing.expectError(error.InvalidHeader, h.set("X-Bad", "value\r\nInjected: true"));
    try std.testing.expectError(error.InvalidHeader, h.set("X-Bad", "value\nInjected"));
    try std.testing.expectError(error.InvalidHeader, h.set("X-Bad", "value\x00null"));
}

test "validate rejects invalid borrowed header names and values" {
    var oversized: [8193]u8 = undefined;
    @memset(&oversized, 'a');
    try std.testing.expectError(error.InvalidHeader, validate("Bad Name", "value"));
    try std.testing.expectError(error.InvalidHeader, validate("x-test", "ok\r\nInjected: yes"));
    try std.testing.expectError(error.InvalidHeader, validate("x-test", &oversized));
    try validate("X-Test", "safe\tvalue");
}

test "remove header" {
    const a = std.testing.allocator;
    var h = Headers.init(a);
    defer h.deinit();

    try h.set("X-Remove-Me", "gone");
    try std.testing.expect(h.contains("X-Remove-Me"));
    _ = h.remove("x-remove-me");
    try std.testing.expect(!h.contains("X-Remove-Me"));
}

fn headersAllocationFailureImpl(allocator: Allocator) !void {
    var h = Headers.init(allocator);
    defer h.deinit();
    try h.append("X-One", "1");
    try h.set("X-One", "one");
    try h.set("X-Two", "2");
    try h.set("X-Two", "two");
    _ = h.remove("X-One");
    try h.append("X-Three", "3");
    try std.testing.expectEqual(@as(usize, 2), h.count());
}

test "header mutations release memory when an allocation fails" {
    // Exercises every allocation point in append/set/remove and proves the
    // old value is not freed before its replacement exists.
    try std.testing.checkAllAllocationFailures(std.testing.allocator, headersAllocationFailureImpl, .{});
}
