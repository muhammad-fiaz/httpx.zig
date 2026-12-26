//! HTTP status codes with reason phrases.
//!
//! Status codes are grouped into five classes per RFC 9110 Section 15.
//! Each code maps to a standard reason phrase used in the HTTP/1.1
//! status line. This module provides both typed constants and a
//! lookup function for reason phrases.
//!
//! References:
//!   - RFC 9110 Section 15 — Response Status Codes
//!   - RFC 9110 Section 15.1 — Overview (1xx Informational … 5xx Server Error)
//!   - RFC 9110 Section 15.2 — 1xx Informational
//!   - RFC 9110 Section 15.3 — 2xx Successful
//!   - RFC 9110 Section 15.4 — 3xx Redirection
//!   - RFC 9110 Section 15.5 — 4xx Client Error
//!   - RFC 9110 Section 15.6 — 5xx Server Error

const std = @import("std");

/// HTTP status code paired with its standard reason phrase.
pub const Status = struct {
    /// Numeric three-digit status code.
    code: u16,
    /// Standard reason phrase for `code`.
    reason: []const u8,

    /// 200 OK: the request succeeded.
    pub const ok: Status = .{ .code = 200, .reason = "OK" };
    /// 201 Created: a new resource was created.
    pub const created: Status = .{ .code = 201, .reason = "Created" };
    /// 202 Accepted: the request was accepted for later processing.
    pub const accepted: Status = .{ .code = 202, .reason = "Accepted" };
    /// 204 No Content: the request succeeded with no response body.
    pub const noContent: Status = .{ .code = 204, .reason = "No Content" };
    /// 400 Bad Request: the client request is malformed.
    pub const badRequest: Status = .{ .code = 400, .reason = "Bad Request" };
    /// 401 Unauthorized: authentication is required or failed.
    pub const unauthorized: Status = .{ .code = 401, .reason = "Unauthorized" };
    /// 403 Forbidden: the server refuses to authorize the request.
    pub const forbidden: Status = .{ .code = 403, .reason = "Forbidden" };
    /// 404 Not Found: the target resource does not exist.
    pub const notFound: Status = .{ .code = 404, .reason = "Not Found" };
    /// 500 Internal Server Error: the server hit an unexpected condition.
    pub const internalServerError: Status = .{ .code = 500, .reason = "Internal Server Error" };

    /// Creates a status value from a numeric code and looks up its standard reason phrase.
    pub fn fromCode(c: u16) Status {
        return .{ .code = c, .reason = reasonPhrase(c) };
    }

    /// True for 1xx informational responses.
    pub fn isInformational(self: Status) bool {
        return self.code >= 100 and self.code < 200;
    }
    /// True for 2xx successful responses.
    pub fn isSuccess(self: Status) bool {
        return self.code >= 200 and self.code < 300;
    }
    /// True for 3xx redirection responses.
    pub fn isRedirect(self: Status) bool {
        return self.code >= 300 and self.code < 400;
    }
    /// True for any 4xx or 5xx error response.
    pub fn isError(self: Status) bool {
        return self.code >= 400;
    }
    /// True for 4xx client error responses.
    pub fn isClientError(self: Status) bool {
        return self.code >= 400 and self.code < 500;
    }
    /// True for 5xx server error responses.
    pub fn isServerError(self: Status) bool {
        return self.code >= 500;
    }
};

/// Numeric code for 200 OK.
pub const OK: u16 = 200;
/// Numeric code for 201 created.
pub const CREATED: u16 = 201;
/// Numeric code for 202 accepted.
pub const ACCEPTED: u16 = 202;
/// Numeric code for 204 No Content.
pub const NO_CONTENT: u16 = 204;
/// Numeric code for 206 Partial Content.
pub const PARTIAL_CONTENT: u16 = 206;
/// Numeric code for 301 Moved Permanently.
pub const MOVED_PERMANENTLY: u16 = 301;
/// Numeric code for 302 found.
pub const FOUND: u16 = 302;
/// Numeric code for 303 See Other.
pub const SEE_OTHER: u16 = 303;
/// Numeric code for 304 Not Modified.
pub const NOT_MODIFIED: u16 = 304;
/// Numeric code for 307 Temporary Redirect.
pub const TEMPORARY_REDIRECT: u16 = 307;
/// Numeric code for 308 Permanent Redirect.
pub const PERMANENT_REDIRECT: u16 = 308;
/// Numeric code for 400 Bad Request.
pub const BAD_REQUEST: u16 = 400;
/// Numeric code for 401 unauthorized.
pub const UNAUTHORIZED: u16 = 401;
/// Numeric code for 403 forbidden.
pub const FORBIDDEN: u16 = 403;
/// Numeric code for 404 Not Found.
pub const NOT_FOUND: u16 = 404;
/// Numeric code for 405 Method Not Allowed.
pub const METHOD_NOT_ALLOWED: u16 = 405;
/// Numeric code for 406 Not Acceptable.
pub const NOT_ACCEPTABLE: u16 = 406;
/// Numeric code for 408 Request Timeout.
pub const REQUEST_TIMEOUT: u16 = 408;
/// Numeric code for 409 conflict.
pub const CONFLICT: u16 = 409;
/// Numeric code for 411 Length Required.
pub const LENGTH_REQUIRED: u16 = 411;
/// Numeric code for 413 Payload Too Large.
pub const PAYLOAD_TOO_LARGE: u16 = 413;
/// Numeric code for 414 URI Too Long.
pub const URI_TOO_LONG: u16 = 414;
/// Numeric code for 415 Unsupported Media Type.
pub const UNSUPPORTED_MEDIA_TYPE: u16 = 415;
/// Numeric code for 417 Expectation Failed.
pub const EXPECTATION_FAILED: u16 = 417;
/// Numeric code for 418 I'm a teapot.
pub const IM_A_TEAPOT: u16 = 418;
/// Numeric code for 422 Unprocessable Entity.
pub const UNPROCESSABLE_ENTITY: u16 = 422;
/// Numeric code for 426 Upgrade Required.
pub const UPGRADE_REQUIRED: u16 = 426;
/// Numeric code for 429 Too Many Requests.
pub const TOO_MANY_REQUESTS: u16 = 429;
/// Numeric code for 431 Request Header Fields Too Large.
pub const REQUEST_HEADER_FIELDS_TOO_LARGE: u16 = 431;
/// Numeric code for 500 Internal Server Error.
pub const INTERNAL_SERVER_ERROR: u16 = 500;
/// Numeric code for 501 Not Implemented.
pub const NOT_IMPLEMENTED: u16 = 501;
/// Numeric code for 502 Bad Gateway.
pub const BAD_GATEWAY: u16 = 502;
/// Numeric code for 503 Service Unavailable.
pub const SERVICE_UNAVAILABLE: u16 = 503;
/// Numeric code for 504 Gateway Timeout.
pub const GATEWAY_TIMEOUT: u16 = 504;
/// Numeric code for 505 HTTP Version Not Supported.
pub const HTTP_VERSION_NOT_SUPPORTED: u16 = 505;

/// Returns the standard reason phrase for an HTTP status code (RFC 9110).
pub fn reasonPhrase(code: u16) []const u8 {
    return switch (code) {
        // 1xx Informational
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        // 2xx Successful
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        // 3xx Redirection
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        // 4xx Client Error
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        // 5xx Server Error
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        else => "Unknown",
    };
}

test "reason phrase lookup" {
    try std.testing.expectEqualStrings("OK", reasonPhrase(200));
    try std.testing.expectEqualStrings("Not Found", reasonPhrase(404));
    try std.testing.expectEqualStrings("Partial Content", reasonPhrase(206));
    try std.testing.expectEqualStrings("I'm a teapot", reasonPhrase(418));
    try std.testing.expectEqualStrings("HTTP Version Not Supported", reasonPhrase(505));
    try std.testing.expectEqualStrings("Unknown", reasonPhrase(999));
    try std.testing.expectEqualStrings("Continue", reasonPhrase(100));
    try std.testing.expectEqualStrings("Non-Authoritative Information", reasonPhrase(203));
    try std.testing.expectEqualStrings("Found", reasonPhrase(302));
    try std.testing.expectEqualStrings("Gateway Timeout", reasonPhrase(504));
    try std.testing.expectEqualStrings("Unknown", reasonPhrase(1000));
}
