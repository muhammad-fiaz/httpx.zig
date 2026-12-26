//! TLS 1.3 (RFC 8446) wire-code enums owned by httpx.zig.

/// TLS record content types (RFC 8446 Section 5.1).
pub const ContentType = enum(u8) {
    invalid = 0,
    change_cipher_spec = 20,
    alert = 21,
    handshake = 22,
    application_data = 23,
    _,
};

/// TLS handshake message types (RFC 8446 Section 4).
pub const HandshakeType = enum(u8) {
    client_hello = 1,
    server_hello = 2,
    new_session_ticket = 4,
    end_of_early_data = 5,
    encrypted_extensions = 8,
    certificate = 11,
    certificate_request = 13,
    certificate_verify = 15,
    finished = 20,
    key_update = 24,
    compressed_certificate = 25,
    message_hash = 254,
    _,
};

/// TLS extension types (RFC 8446 Section 4.2, RFC 6066, RFC 7301, RFC 8879, RFC 9001).
pub const ExtensionType = enum(u16) {
    server_name = 0,
    status_request = 5,
    supported_groups = 10,
    signature_algorithms = 13,
    application_layer_protocol_negotiation = 16,
    signed_certificate_timestamp = 18,
    compress_certificate = 27,
    pre_shared_key = 41,
    early_data = 42,
    supported_versions = 43,
    psk_key_exchange_modes = 45,
    post_handshake_auth = 49,
    key_share = 51,
    quic_transport_parameters = 57,
    _,
};

/// TLS named key-exchange groups (RFC 8446 Section 4.2.7, RFC 10024, draft-ietf-tls-ecdhe-mlkem).
pub const NamedGroup = enum(u16) {
    secp256r1 = 0x0017,
    secp384r1 = 0x0018,
    x25519 = 0x001d,
    secp256r1_ml_kem768 = 0x11eb,
    x25519_ml_kem768 = 0x11ec,
    _,
};

/// TLS signature schemes (RFC 8446 Section 4.2.3).
pub const SignatureScheme = enum(u16) {
    ecdsa_secp256r1_sha256 = 0x0403,
    ecdsa_secp384r1_sha384 = 0x0503,
    rsa_pss_rsae_sha256 = 0x0804,
    rsa_pss_rsae_sha384 = 0x0805,
    rsa_pss_rsae_sha512 = 0x0806,
    ed25519 = 0x0807,
    _,
};

/// TLS 1.3 cipher suites (RFC 8446 Appendix B.4).
pub const CipherSuite = enum(u16) {
    AES_128_GCM_SHA256 = 0x1301,
    AES_256_GCM_SHA384 = 0x1302,
    CHACHA20_POLY1305_SHA256 = 0x1303,
    _,
};
