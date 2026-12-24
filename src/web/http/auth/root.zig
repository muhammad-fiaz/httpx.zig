//! HTTP authentication helpers: Basic, Bearer, and Digest schemes.

pub const basicAuth = @import("basic.zig");
pub const bearerAuth = @import("bearer.zig");
pub const digestAuth = @import("digest.zig");
pub const webhookAuth = @import("webhook.zig");
pub const jwtAuth = @import("jwt.zig");
pub const rbacAuth = @import("rbac.zig");

pub const basic = basicAuth;
pub const bearer = bearerAuth;
pub const digest = digestAuth;
pub const webhook = webhookAuth;
pub const jwt = jwtAuth;
pub const rbac = rbacAuth;

test {
    _ = basicAuth;
    _ = bearerAuth;
    _ = digestAuth;
    _ = webhookAuth;
    _ = jwtAuth;
    _ = rbacAuth;
}
