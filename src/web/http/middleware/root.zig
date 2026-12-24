//! Built-in middleware: CORS, security headers, recovery, logging, CSRF,
//! and rate limiting.

pub const rateLimiter = @import("ratelimit.zig");
pub const securityHeaders = @import("security.zig");
pub const reverseProxy = @import("proxy.zig");

pub const RateLimiter = securityHeaders.RateLimiter;
pub const RateLimitResult = securityHeaders.RateLimitResult;
pub const RateLimitDimension = securityHeaders.RateLimitDimension;
pub const ReverseProxy = reverseProxy.ReverseProxy;
pub const ReverseProxyConfig = reverseProxy.Config;
pub const rateLimit = rateLimiter;

test {
    _ = rateLimiter;
    _ = securityHeaders;
    _ = reverseProxy;
}
