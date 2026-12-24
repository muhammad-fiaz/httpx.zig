//! Library identity and default documentation metadata.
//!
//! The schema defaults are the single source of truth for generated API
//! documentation and the client `User-Agent`.

const std = @import("std");
const z = @import("zigantic");

// Default metadata for generated API docs and client identity headers.
const InfoSchema = z.objectOf(.{
    .title = z.withDefault(z.string(.{ .min = 1 }), "HTTPX API"),
    .version = z.withDefault(z.string(.{ .min = 1 }), "0.2.7"),
    .description = z.withDefault(z.string(.{}), "A Fast, High-Performance HTTP Client and Server Library for Zig."),
}, .{});
/// Library identity information: title, version, and description.
pub const Info = InfoSchema.Value;

/// Schema defaults used wherever the library identifies itself.
pub const defaultInfo: Info = .{};

test "version identity" {
    try std.testing.expectEqualStrings("HTTPX API", defaultInfo.title);
    try std.testing.expectEqualStrings("0.2.7", defaultInfo.version);
}
