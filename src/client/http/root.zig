//! HTTP client public API: client owner and request/response types.

const clientMod = @import("core.zig");
const requestMod = @import("request.zig");

/// Pooled HTTP/1.0, HTTP/1.1, HTTP/2, and HTTP/3 client.
pub const Client = clientMod.Client;
/// Initializes a reusable HTTP client.
pub const init = clientMod.init;
/// HTTP client error set.
pub const Error = clientMod.Error;
/// Address family preference for DNS resolution.
pub const AddressFamilyPreference = clientMod.AddressFamilyPreference;
/// Resolved remote addresses for a host.
pub const ResolvedAddresses = clientMod.ResolvedAddresses;
/// Fluent request builder type.
pub const Builder = clientMod.Client.RequestBuilder;
/// Prepared HTTP request type.
pub const Request = requestMod.Request;
/// HTTP response type.
pub const Response = requestMod.Response;
/// Fully buffered response type.
pub const FullResponse = requestMod.FullResponse;
/// Streaming response body type.
pub const ResponseStream = requestMod.ResponseStream;
/// HTTP header entry.
pub const Header = requestMod.Header;
/// Request body source kind.
pub const BodyKind = requestMod.BodyKind;
/// HTTP protocol version type.
pub const HttpVersion = requestMod.HttpVersion;
/// TLS client configuration.
pub const TlsOptions = requestMod.TlsOptions;
/// TLS early-data options.
pub const EarlyDataOptions = requestMod.EarlyDataOptions;

test {
    _ = clientMod;
    _ = requestMod;
}
