//! Native JWT (RFC 7519) signing/verification and RBAC policy evaluation.

const std = @import("std");
const httpx = @import("httpx");

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    const secret = "example-hmac-signing-key-32bytes";
    const claimsJson = "{\"iss\":\"httpx-demo\",\"sub\":\"alice\",\"aud\":\"api\",\"exp\":4102444800}";

    const token = try httpx.auth.jwt.sign(allocator, .hs256, claimsJson, secret);
    defer allocator.free(token);

    var verified = try httpx.auth.jwt.verify(allocator, io, token, .hs256, secret, .{
        .expectedIssuer = "httpx-demo",
        .expectedAudience = "api",
        .requireExp = true,
    });
    defer verified.deinit();

    const policy: httpx.auth.rbac.Policy = .{
        .roles = &.{
            .{ .name = "viewer", .permissions = &.{"posts:read"} },
            .{ .name = "editor", .permissions = &.{"posts:*"} },
        },
    };

    std.debug.print("JWT subject: {s}\n", .{verified.claims.sub.?});
    std.debug.print("editor can write posts: {}\n", .{policy.allows(&.{"editor"}, "posts:write")});
    std.debug.print("viewer can write posts: {}\n", .{policy.allows(&.{"viewer"}, "posts:write")});
}
