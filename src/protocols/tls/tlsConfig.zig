//! Production-grade TLS configuration for Client and Server (RFC 8446, RFC 6066, RFC 7301).
//!
//! Shared TLS policy enums. Version selection belongs to the transport:
//! the native TLS engine is TLS 1.3, while the standard-library HTTPS/1.1
//! client negotiates TLS 1.2 or 1.3 without a version-pinning option.

const std = @import("std");

pub const ClientAuthMode = enum {
    disabled,
    optional,
    required,
};

test "TLS client-auth modes" {
    try std.testing.expect(ClientAuthMode.disabled != ClientAuthMode.required);
}
