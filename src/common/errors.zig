//! Unified error taxonomy for the entire httpx library.
//!
//! Subsystems map their failures into this shared error set so callers can
//! distinguish network, TLS, protocol, routing, validation, resource, and
//! I/O failures.

/// Shared error set used by httpx operations and helpers.
pub const Error = error{
    // DNS
    /// DNS resolution failed.
    DnsFailure,
    /// DNS resolution timed out.
    DnsTimeout,
    /// The requested host could not be found.
    HostNotFound,

    // Connection
    /// The peer refused the connection.
    ConnectionRefused,
    /// The connection was reset by the peer.
    ConnectionReset,
    /// The connection closed unexpectedly.
    ConnectionClosed,
    /// Establishing the connection timed out.
    ConnectTimeout,
    /// The connection could not be established.
    ConnectionFailed,

    // TLS
    /// TLS handshake negotiation failed.
    TlsHandshakeFailed,
    /// The peer certificate failed validation.
    CertificateInvalid,
    /// The peer certificate is expired.
    CertificateExpired,
    /// The certificate hostname does not match the request target.
    HostnameMismatch,
    /// The certificate names do not match the requested host.
    CertificateHostMismatch,
    /// The certificate issuer is not trusted.
    CertificateIssuerMismatch,
    /// The certificate validity period has not started.
    CertificateNotYetValid,
    /// The certificate signature could not be verified.
    CertificateSignatureInvalid,
    /// The certificate chain was not verified.
    TlsCertificateNotVerified,
    /// The peer sent a TLS alert.
    TlsAlert,
    /// TLS record decoding failed.
    TlsDecodeError,
    /// The peer violated the TLS protocol.
    TlsProtocolError,

    // HTTP protocol
    /// The HTTP request is malformed.
    MalformedRequest,
    /// The HTTP response is malformed.
    MalformedResponse,
    /// An HTTP header name or value is invalid.
    InvalidHeader,
    /// Content-Length is malformed or inconsistent.
    InvalidContentLength,
    /// Transfer-Encoding is malformed or unsupported.
    InvalidTransferEncoding,
    /// The HTTP version is not supported.
    UnsupportedHttpVersion,
    /// A request or response body exceeds the configured limit.
    BodyTooLarge,
    /// Request headers exceed the configured limit.
    HeaderTooLarge,

    // Routing
    /// No route matched the request path.
    RouteNotFound,
    /// The route exists but does not allow the HTTP method.
    MethodNotAllowed,
    /// A route with the same pattern is already registered.
    DuplicateRoute,
    /// The route pattern syntax is invalid.
    InvalidRoutePattern,
    /// The referenced route name does not exist.
    UnknownRoute,
    /// A required route parameter is missing.
    MissingRouteParam,

    // Validation
    /// Input failed validation rules.
    ValidationFailed,

    // Auth
    /// Authentication is required or failed.
    Unauthorized,
    /// The authenticated caller lacks permission.
    Forbidden,

    // Resources
    /// Memory allocation failed.
    OutOfMemory,
    /// A configured resource limit was exceeded.
    ResourceLimitExceeded,
    /// A queue is full.
    QueueFull,
    /// No pooled resource is available.
    PoolExhausted,

    // Timeouts / lifecycle
    /// An operation timed out.
    Timeout,
    /// A deadline expired before the operation completed.
    DeadlineExceeded,
    /// The operation was cancelled.
    Cancelled,
    /// The owner is shutting down and rejects new work.
    ShutdownInProgress,

    // I/O
    /// Reading from a transport or file failed.
    ReadFailed,
    /// Writing to a transport or file failed.
    WriteFailed,
    /// The requested file does not exist.
    FileNotFound,
    /// Access to the resource was denied.
    PermissionDenied,

    // Parsing
    /// JSON input is malformed.
    InvalidJson,
    /// Multipart input is malformed.
    InvalidMultipart,
    /// URI input is malformed.
    InvalidUri,
    /// Input is not valid UTF-8.
    InvalidUtf8,

    // Generic
    /// An unexpected internal failure occurred.
    InternalError,
    /// The requested capability is not implemented.
    NotImplemented,
};
