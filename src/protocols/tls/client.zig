//! Unified TLS client entry point.
//!
//! Exposes native TLS 1.2 (RFC 5246) and TLS 1.3 (RFC 8446) through a single
//! `Client` API controlled by `VersionConfig` (`minVersion`/`maxVersion`).
//! Defaults to native TLS 1.3; set `minVersion = .tls12` / `maxVersion = .tls12`
//! to negotiate native TLS 1.2.

const tls13Client = @import("tls13/client.zig");
const errorsMod = @import("errors.zig");

pub const Error = tls13Client.Error;
pub const Client = tls13Client.Client;
pub const Version = errorsMod.Version;
pub const VersionConfig = errorsMod.VersionConfig;
