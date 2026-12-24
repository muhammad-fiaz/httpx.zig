//! OAuth 2.0 authorization URL construction (with PKCE S256).

const std = @import("std");
const httpx = @import("httpx");

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const authUrl = try httpx.auth.oauth2.buildAuthorizationUrl(
        allocator,
        "https://auth.example.com/oauth/authorize",
        "demo-client-id",
        "https://app.example.com/callback",
        "openid profile email",
        "csrf-state-123",
        "pkce-s256-challenge",
    );
    defer allocator.free(authUrl);

    std.debug.print("Authorization URL: {s}\n", .{authUrl});
}
