//! Unified TLS server entry point.
//!
//! Exposes native TLS 1.2 (RFC 5246) and TLS 1.3 (RFC 8446) through a single
//! `Server` API controlled by `minVersion`/`maxVersion`. When both versions
//! are enabled, a single listening socket dispatches each incoming
//! `ClientHello` to native TLS 1.3 (when offered) or native TLS 1.2.

const tls13Server = @import("tls13/server.zig");
const errorsMod = @import("errors.zig");

pub const ClientAuthMode = tls13Server.ClientAuthMode;
pub const Error = tls13Server.Error;
pub const Server = tls13Server.Server;
pub const Version = errorsMod.Version;
pub const VersionConfig = errorsMod.VersionConfig;
