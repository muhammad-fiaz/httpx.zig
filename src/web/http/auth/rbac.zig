//! Role-Based Access Control (RBAC) and HTTP authorization helpers.
//!
//! Evaluates role-to-permission grants (including `"*"` and `"prefix:*"` wildcards)
//! and integrates directly with `httpx.router.Context` to enforce authorization
//! policies inside middleware or route handlers.

const std = @import("std");
const routerMod = @import("../router/root.zig").router;
const Context = routerMod.Context;
const Response = routerMod.Response;
const NextFn = routerMod.NextFn;

/// A named role and its granted permission strings (e.g. `"posts:read"`, `"admin:*"`).
pub const Role = struct {
    name: []const u8,
    permissions: []const []const u8,
};

/// Declarative RBAC policy mapping role names to granted permissions.
pub const Policy = struct {
    roles: []const Role,

    /// Returns true if `granted` matches `required` (exact, `"*"`, or `"prefix:*"`).
    pub fn permissionMatches(granted: []const u8, required: []const u8) bool {
        if (std.mem.eql(u8, granted, "*") or std.mem.eql(u8, granted, required)) return true;
        if (std.mem.endsWith(u8, granted, ":*")) {
            const prefix = granted[0 .. granted.len - 1]; // keep trailing ':'
            return std.mem.startsWith(u8, required, prefix);
        }
        return false;
    }

    /// Returns true if any role in `assignedRoles` grants `requiredPermission`.
    pub fn allows(self: Policy, assignedRoles: []const []const u8, requiredPermission: []const u8) bool {
        for (assignedRoles) |roleName| {
            for (self.roles) |role| {
                if (!std.mem.eql(u8, role.name, roleName)) continue;
                for (role.permissions) |perm| {
                    if (permissionMatches(perm, requiredPermission)) return true;
                }
            }
        }
        return false;
    }

    /// Returns true if `assignedRoles` contains at least one role in `allowedRoles`.
    pub fn hasAnyRole(assignedRoles: []const []const u8, allowedRoles: []const []const u8) bool {
        for (assignedRoles) |assigned| {
            for (allowedRoles) |allowed| {
                if (std.mem.eql(u8, assigned, allowed)) return true;
            }
        }
        return false;
    }
};

/// Extracts comma/space-separated roles from a request header (e.g. `"X-Roles"`)
/// into `outBuf` and returns the populated slice.
pub fn parseRolesHeader(headerVal: []const u8, outBuf: [][]const u8) []const []const u8 {
    var count: usize = 0;
    var it = std.mem.tokenizeAny(u8, headerVal, ", \t");
    while (it.next()) |tok| {
        if (count >= outBuf.len) break;
        outBuf[count] = tok;
        count += 1;
    }
    return outBuf[0..count];
}

/// Authorization middleware helper: checks `policy.allows(assignedRoles, requiredPermission)`.
/// Returns `401 Unauthorized` if `assignedRoles` is empty, `403 Forbidden` if denied,
/// or delegates to `next(ctx)` when authorized.
pub fn enforcePermission(
    ctx: *Context,
    next: NextFn,
    policy: Policy,
    assignedRoles: []const []const u8,
    requiredPermission: []const u8,
) anyerror!Response {
    if (assignedRoles.len == 0) {
        return .{ .status = 401, .body = "Unauthorized", .contentType = "text/plain; charset=utf-8" };
    }
    if (!policy.allows(assignedRoles, requiredPermission)) {
        return .{ .status = 403, .body = "Forbidden", .contentType = "text/plain; charset=utf-8" };
    }
    return next(ctx);
}

test "RBAC Policy evaluates exact, wildcard, and multi-role permissions" {
    const policy: Policy = .{
        .roles = &.{
            .{ .name = "viewer", .permissions = &.{"posts:read"} },
            .{ .name = "editor", .permissions = &.{ "posts:*", "comments:read" } },
            .{ .name = "admin", .permissions = &.{"*"} },
        },
    };

    try std.testing.expect(policy.allows(&.{"viewer"}, "posts:read"));
    try std.testing.expect(!policy.allows(&.{"viewer"}, "posts:write"));
    try std.testing.expect(policy.allows(&.{"editor"}, "posts:write"));
    try std.testing.expect(policy.allows(&.{"editor"}, "posts:delete"));
    try std.testing.expect(!policy.allows(&.{"editor"}, "users:delete"));
    try std.testing.expect(policy.allows(&.{"admin"}, "users:delete"));
    try std.testing.expect(Policy.hasAnyRole(&.{ "viewer", "editor" }, &.{"editor"}));
    try std.testing.expect(!Policy.hasAnyRole(&.{"viewer"}, &.{ "editor", "admin" }));

    var buf: [8][]const u8 = undefined;
    const parsed = parseRolesHeader(" viewer, editor ", &buf);
    try std.testing.expectEqual(@as(usize, 2), parsed.len);
    try std.testing.expectEqualStrings("viewer", parsed[0]);
    try std.testing.expectEqualStrings("editor", parsed[1]);
}
