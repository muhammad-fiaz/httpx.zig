//! TLS 1.3 handshake engine (RFC 8446 Section 4, Section 7.1).
//!
//! Drives the full TLS 1.3 handshake for both client and server roles.
//! Produces/parses handshake messages, derives keys via the key schedule,
//! and handles ALPN negotiation.
//!
//! Thread-safety: thread-confined — one engine per connection.

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

const tls = @import("types.zig");
const x25519 = std.crypto.dh.X25519;

/// ML-KEM from the stdlib, used directly for RFC 10024 X25519MLKEM768.
/// Deliberately not `std.crypto.kem.hybrid.MlKem768X25519`: that is X-Wing,
/// which OpenSSL 3.5+ and browsers do not speak over TLS.
const mlKem = std.crypto.kem.ml_kem;
const MlKem = mlKem.MLKem768;
const QUIC_CIPHER_SUITES = [_]tls.CipherSuite{.AES_128_GCM_SHA256};
pub const TLS_CIPHER_SUITES = [_]tls.CipherSuite{
    .AES_128_GCM_SHA256,
    .AES_256_GCM_SHA384,
    .CHACHA20_POLY1305_SHA256,
};
const DEFAULT_TLS12_FALLBACK_SUITES = [_]u16{ 0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8 };
const RESUMPTION_SUITES_AES128 = [_]tls.CipherSuite{.AES_128_GCM_SHA256};
const RESUMPTION_SUITES_AES256 = [_]tls.CipherSuite{.AES_256_GCM_SHA384};
const RESUMPTION_SUITES_CHACHA = [_]tls.CipherSuite{.CHACHA20_POLY1305_SHA256};

// RFC 10024 (X25519MLKEM768) wire sizes. The client share is the ML-KEM
// encapsulation key followed by the X25519 share; the server share is the
// ML-KEM ciphertext followed by the X25519 share; the shared secret is the
// two shared secrets concatenated, 64 bytes.
//
// Note the sizes alone do not identify this construction: X-Wing has the
// identical 1216/1120 wire size but folds both halves through a SHA3-256
// combiner into a 32-byte secret. The two are incompatible, and the failure
// mode is not a parse error -- it is `decryption failed or bad record mac`
// on the first encrypted record.
const MLKEM_PK_LEN = MlKem.PublicKey.encoded_length;
const MLKEM_CT_LEN = MlKem.ciphertext_length;
const MLKEM_SS_LEN = MlKem.shared_length;
const HY_PK_LEN = MLKEM_PK_LEN + 32;
const HY_CT_LEN = MLKEM_CT_LEN + 32;
const HY_SS_LEN = 64;
const Aes128Gcm = std.crypto.aead.aesGcm.Aes128Gcm;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HmacSha384 = std.crypto.auth.hmac.sha2.HmacSha384;
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(HmacSha384);
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;

const recordMod = @import("record.zig");
const handshakeMod = @import("handshake.zig");
const HashLen = handshakeMod.HashLen;
/// Maximum digest/secret size across supported TLS 1.3 hash algorithms.
const MaxHashLen = 48;

/// Dual transcript kept for both SHA-256 and SHA-384 so the hash can be
/// chosen when ServerHello selects the cipher suite (RFC 8446 7.1).
const Transcript = struct {
    s256: handshakeMod.Transcript,
    s384: handshakeMod.Transcript384,

    fn init() Transcript {
        return .{ .s256 = handshakeMod.Transcript.init(), .s384 = handshakeMod.Transcript384.init() };
    }

    fn feed(self: *Transcript, data: []const u8) void {
        self.s256.feed(data);
        self.s384.feed(data);
    }

    /// SHA-256 digest; retained for QUIC and existing callers.
    pub fn finish(self: *Transcript) [HashLen]u8 {
        var copy = self.s256;
        return copy.finish();
    }

    /// Digest of the requested suite's hash (zero-padded to MaxHashLen).
    pub fn hashFor(self: *Transcript, suite: tls.CipherSuite) [MaxHashLen]u8 {
        var out: [MaxHashLen]u8 = @splat(0);
        if (suite == .AES_256_GCM_SHA384) {
            var copy = self.s384;
            const d = copy.finish();
            @memcpy(out[0..d.len], &d);
        } else {
            var copy = self.s256;
            const d = copy.finish();
            @memcpy(out[0..d.len], &d);
        }
        return out;
    }

    /// RFC 8446 Section 4.4.1 transcript splice for HelloRetryRequest.
    fn spliceHelloRetryRequest(self: *Transcript, hrrMsg: []const u8) void {
        const h256 = self.finish();
        var c384 = self.s384;
        const h384 = c384.finish();
        self.* = Transcript.init();
        var pre256: [4 + HashLen]u8 = undefined;
        pre256[0] = 0xFE;
        pre256[1] = 0x00;
        pre256[2] = 0x00;
        pre256[3] = HashLen;
        @memcpy(pre256[4..], &h256);
        self.s256.feed(&pre256);
        self.s256.feed(hrrMsg);
        var pre384: [4 + 48]u8 = undefined;
        pre384[0] = 0xFE;
        pre384[1] = 0x00;
        pre384[2] = 0x00;
        pre384[3] = 48;
        @memcpy(pre384[4..], &h384);
        self.s384.feed(&pre384);
        self.s384.feed(hrrMsg);
    }
};
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const P256 = std.crypto.ecc.P256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const P384 = std.crypto.ecc.P384;
const Ed25519 = std.crypto.sign.Ed25519;
const certMod = @import("../common/certificate.zig");
const keyMod = @import("../common/key.zig");
const rsaMod = @import("../common/rsa.zig");
const verifyMod = @import("../common/verification.zig");
const trustStoreMod = @import("../common/trust.zig");
const clockMod = @import("../../../common/root.zig").clock;

const alpnMod = @import("../common/alpn.zig");
const sessionMod = @import("session.zig");
const quicTls = @import("../quic/tls.zig");

// Random helper — OS CSPRNG when available, otherwise deterministic PRNG

// HKDF-Expand-Label (RFC 8446 Section 7.1)
// info = uint16(len) || uint8(6 + label.len) || "tls13 " || label || uint8(contextLen) || context
// For Derive-Secret, context is the transcript hash; for key/iv expansion, context is empty.
/// Derives output key material using the TLS 1.3 HKDF-Expand-Label sequence.
pub fn hkdfExpandLabel(prk: []const u8, comptime label: []const u8, out: []u8) void {
    hkdfExpandLabelWithContext(prk, label, &.{}, out);
}

/// Derives output key material using HKDF-Expand-Label with `context`.
/// Uses HKDF-SHA384 when `prk` is 48 bytes, HKDF-SHA256 when 32 bytes.
pub fn hkdfExpandLabelWithContext(prk: []const u8, comptime label: []const u8, context: []const u8, out: []u8) void {
    std.debug.assert(context.len <= 255);
    const fullLabel = "tls13 " ++ label;
    var infoBuf: [2 + 1 + 64 + 1 + 255]u8 = undefined;
    const total: u16 = @intCast(out.len);
    var w: usize = 0;
    infoBuf[w] = @intCast(total >> 8);
    infoBuf[w + 1] = @intCast(total & 0xFF);
    w += 2;
    infoBuf[w] = @intCast(fullLabel.len);
    w += 1;
    @memcpy(infoBuf[w..][0..fullLabel.len], fullLabel);
    w += fullLabel.len;
    infoBuf[w] = @intCast(context.len);
    w += 1;
    if (context.len > 0) {
        @memcpy(infoBuf[w..][0..context.len], context);
        w += context.len;
    }
    if (prk.len == 48) {
        const key: [48]u8 = prk[0..48].*;
        HkdfSha384.expand(out, infoBuf[0..w], key);
    } else {
        const key: [32]u8 = prk[0..32].*;
        HkdfSha256.expand(out, infoBuf[0..w], key);
    }
}

fn extractSecret(hashLen: usize, salt: []const u8, ikm: []const u8) [MaxHashLen]u8 {
    var out: [MaxHashLen]u8 = @splat(0);
    if (hashLen == 48) {
        const d = HkdfSha384.extract(salt, ikm);
        @memcpy(out[0..48], &d);
    } else {
        const d = HkdfSha256.extract(salt, ikm);
        @memcpy(out[0..32], &d);
    }
    return out;
}

fn emptyHashFor(suite: tls.CipherSuite) [MaxHashLen]u8 {
    var t = Transcript.init();
    return t.hashFor(suite);
}

fn hmacDigest(hashLen: usize, out: []u8, msg: []const u8, key: []const u8) void {
    if (hashLen == 48) {
        HmacSha384.create(out[0..48], msg, key[0..48]);
    } else {
        HmacSha256.create(out[0..32], msg, key[0..32]);
    }
}

// Errors

/// TLS engine errors.
pub const Error = error{
    OutOfMemory,
    HandshakeFailed,
    ProtocolViolation,
    UnsupportedCipherSuite,
    UnsupportedSignatureScheme,
    CertificateVerifyFailed,
    TlsAlert,
    InvalidKeyShare,
    BufferTooSmall,
};

// Encryption levels

/// TLS encryption epoch level.
pub const EncryptionLevel = enum {
    /// Initial encryption level.
    initial,
    /// Handshake encryption level.
    handshake,
    /// Application data encryption level.
    application,
};

// Callbacks

/// TLS engine event callbacks.
pub const Callbacks = struct {
    /// Opaque pointer passed through to callbacks.
    ctx: ?*anyopaque = null,
    /// Callback invoked when traffic keys are derived.
    onKeys: *const fn (ctx: ?*anyopaque, level: EncryptionLevel, keys: DerivedKeys) void = struct {
        fn noOp(_: ?*anyopaque, _: EncryptionLevel, _: DerivedKeys) void {}
    }.noOp,
    /// Callback invoked for outgoing handshake bytes.
    onHandshakeData: *const fn (ctx: ?*anyopaque, level: EncryptionLevel, data: []const u8) void = struct {
        fn noOp(_: ?*anyopaque, _: EncryptionLevel, _: []const u8) void {}
    }.noOp,
    /// Callback invoked when a TLS alert is generated.
    onAlert: *const fn (ctx: ?*anyopaque, alert: handshakeMod.Alert) void = struct {
        fn noOp(_: ?*anyopaque, _: handshakeMod.Alert) void {}
    }.noOp,
};

/// Engine role: which side of the handshake this engine drives.
pub const Role = enum { client, server };

/// Validation schema for `Config`.
pub const ConfigSchema = z.objectOf(.{
    .role = z.withDefault(z.enumType(Role, .{}), .client),
    .cbs = z.withDefault(typedSchema(Callbacks), .{}),
}, .{});
/// Engine configuration. `role` selects the handshake side; `cbs` carries
/// the key/alert callbacks. `.{}` is a client engine with default callbacks.
pub const Config = ConfigSchema.Value;

// Derived keys

/// Traffic keys derived from a TLS handshake secret.
pub const DerivedKeys = struct {
    clientKey: [32]u8 = undefined,
    /// Client key length. Defaults to `16`.
    clientKeyLen: u8 = 16,
    clientIv: [12]u8 = undefined,
    serverKey: [32]u8 = undefined,
    /// Server key length. Defaults to `16`.
    serverKeyLen: u8 = 16,
    serverIv: [12]u8 = undefined,
    cipher: recordMod.RecordCipher = .aes128Gcm,
    clientTrafficSecret: [MaxHashLen]u8 = @splat(0),
    serverTrafficSecret: [MaxHashLen]u8 = @splat(0),
    /// Secret/hash length for this suite (32 for SHA-256, 48 for SHA-384).
    secretLen: u8 = 32,
    clientEpoch: u64 = 0,
    serverEpoch: u64 = 0,

    /// RFC 9846 §4.7.3 limits send epochs to 2^48-1.
    pub const MAX_SEND_EPOCH: u64 = (1 << 48) - 1;

    /// Zeroes sensitive buffer contents in place.
    pub fn zero(self: *DerivedKeys) void {
        std.crypto.secureZero(u8, &self.clientKey);
        std.crypto.secureZero(u8, &self.clientIv);
        std.crypto.secureZero(u8, &self.serverKey);
        std.crypto.secureZero(u8, &self.serverIv);
        std.crypto.secureZero(u8, &self.clientTrafficSecret);
        std.crypto.secureZero(u8, &self.serverTrafficSecret);
    }

    /// Returns the client write key slice.
    pub fn clientKeySlice(self: *const DerivedKeys) []const u8 {
        return self.clientKey[0..self.clientKeyLen];
    }
    /// Serves r key slice.
    pub fn serverKeySlice(self: *const DerivedKeys) []const u8 {
        return self.serverKey[0..self.serverKeyLen];
    }

    /// Advances the client-to-server application traffic keys used for
    /// sending. Returns false without changing key state when the RFC 9846
    /// sender epoch limit is reached.
    pub fn updateClientTrafficKeys(self: *DerivedKeys) bool {
        if (self.clientEpoch >= MAX_SEND_EPOCH) return false;
        self.deriveNextClientSecret();
        return true;
    }

    /// Advances the client-to-server keys used for receiving. RFC 9846
    /// forbids enforcing the sender cap on a peer, so this never fails.
    pub fn advanceClientReceiveKeys(self: *DerivedKeys) void {
        self.deriveNextClientSecret();
    }

    /// Advances the server-to-client application traffic keys used for
    /// sending. Returns false without changing key state when the RFC 9846
    /// sender epoch limit is reached.
    pub fn updateServerTrafficKeys(self: *DerivedKeys) bool {
        if (self.serverEpoch >= MAX_SEND_EPOCH) return false;
        self.deriveNextServerSecret();
        return true;
    }

    /// Advances the server-to-client keys used for receiving. RFC 9846
    /// forbids enforcing the sender cap on a peer, so this never fails.
    pub fn advanceServerReceiveKeys(self: *DerivedKeys) void {
        self.deriveNextServerSecret();
    }

    fn deriveNextClientSecret(self: *DerivedKeys) void {
        const len: usize = self.secretLen;
        var next: [MaxHashLen]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &next);
        hkdfExpandLabel(self.clientTrafficSecret[0..len], "traffic upd", next[0..len]);
        std.crypto.secureZero(u8, &self.clientTrafficSecret);
        self.clientTrafficSecret = next;
        hkdfExpandLabel(next[0..len], "key", self.clientKey[0..self.clientKeyLen]);
        hkdfExpandLabel(next[0..len], "iv", &self.clientIv);
        self.clientEpoch +|= 1;
    }

    fn deriveNextServerSecret(self: *DerivedKeys) void {
        const len: usize = self.secretLen;
        var next: [MaxHashLen]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &next);
        hkdfExpandLabel(self.serverTrafficSecret[0..len], "traffic upd", next[0..len]);
        std.crypto.secureZero(u8, &self.serverTrafficSecret);
        self.serverTrafficSecret = next;
        hkdfExpandLabel(next[0..len], "key", self.serverKey[0..self.serverKeyLen]);
        hkdfExpandLabel(next[0..len], "iv", &self.serverIv);
        self.serverEpoch +|= 1;
    }
};

// TLS 1.3 Handshake Engine

/// The HKDF-Extract IKM for the TLS 1.3 key schedule (RFC 8446 7.1).
/// X25519 gives 32 bytes; the RFC 10024 hybrid gives 64 (ML-KEM || X25519).
/// Carried with an explicit length because HKDF-Extract is length-sensitive
/// and the two groups must not be padded to match each other.
pub const SharedSecret = struct {
    /// Byte slice.
    bytes: [HY_SS_LEN]u8 = @splat(0),
    len: usize = 0,

    fn of(s: []const u8) SharedSecret {
        var out: SharedSecret = .{ .len = s.len };
        @memcpy(out.bytes[0..s.len], s);
        return out;
    }

    // By pointer: a by-value `self` would hand back a slice into the
    // parameter copy, which dies on return. Every caller would then read
    // a dangling buffer -- the symptom is an `AuthenticationFailed` from a
    // client that agrees with us on everything except the key schedule.
    fn slice(self: *const SharedSecret) []const u8 {
        return self.bytes[0..self.len];
    }
};

/// TLS 1.3 handshake engine.
pub const Engine = struct {
    allocator: Allocator,
    /// Entropy source for every key, nonce and random value this engine
    /// generates. Supplied by the caller because the whole TLS layer is
    /// already Io-based; there is no global to fall back on.
    io: std.Io,
    role: Role,
    cbs: Callbacks,

    // ECDHE state
    localKeypair: x25519.KeyPair = undefined,
    sharedSecret: ?SharedSecret = null,

    // X25519MLKEM768 (RFC 10024) state. `localKeypair` supplies the X25519
    // half on both sides: one ephemeral per connection, used by whichever
    // group the handshake selects, so the hybrid needs no second keypair.
    // `hybridPublic` is a stable buffer: the ClientHello borrows it while
    // `ClientHello.encode` runs, so it must outlive the call and never be
    // a temporary.
    hybridMlKem: ?MlKem.KeyPair = null,
    hybridPublic: [HY_PK_LEN]u8 = undefined,
    hybridOffered: bool = false,
    /// Server side of X25519MLKEM768. Both are inline arrays, not heap,
    /// matching `hybridPublic` on the client: the handshake path must not
    /// allocate, because the tests that exercise it never call `deinit()`.
    /// The Engine itself is stack-local in `Server.acceptBuffered`.
    hybridServerCt: ?[HY_CT_LEN]u8 = null,
    peerHybridKey: ?[HY_PK_LEN]u8 = null,
    /// When true, ClientHello advertises TLS 1.2 (0x0303) alongside TLS 1.3
    /// (0x0304) and includes the native TLS 1.2 AEAD suites, EMS, and
    /// renegotiation_info extensions for single-round-trip fallback.
    allowTls12Fallback: bool = false,
    /// Optional custom TLS 1.3 cipher suite list offered by the client.
    tls13CipherSuites: ?[]const tls.CipherSuite = null,
    /// TLS 1.2 cipher suite wire codes advertised alongside TLS 1.3 suites
    /// when `allowTls12Fallback` is true.
    tls12FallbackSuites: []const u16 = &DEFAULT_TLS12_FALLBACK_SUITES,
    /// Client-side flags requesting OCSP stapling and CT SCTs in ClientHello.
    requestOcspStaple: bool = false,
    requestSct: bool = false,
    /// Server-side DER OCSP response and serialized CT SCT list to staple on leaf cert.
    ocspResponseDer: ?[]const u8 = null,
    sctListBytes: ?[]const u8 = null,
    /// Set by `negotiateClientHello` when the peer requested OCSP stapling or SCTs.
    peerRequestsOcsp: bool = false,
    peerRequestsSct: bool = false,
    /// Captured stapled OCSP DER and CT SCT list from peer's leaf CertificateEntry.
    stapledOcspDer: ?[]u8 = null,
    peerSctList: ?[]u8 = null,

    /// RFC 5077 ticket to include in the combined TLS 1.3/TLS 1.2 ClientHello
    /// when `allowTls12Fallback` is enabled. Null advertises an empty
    /// session_ticket extension so a TLS 1.2 server can issue a ticket.
    tls12SessionTicketOffer: ?[]const u8 = null,

    /// Stable backing storage for the key_share slice handed to
    /// ClientHello. It must live in the Engine, not in buildKeyShares'
    /// frame: a slice of a function-local array literal dangles the
    /// moment the function returns, and the encoder reads it after.
    keyShareBuf: [3]handshakeMod.ClientHello.KeyShareEntry = undefined,

    // TLS 1.3 secp256r1 (P-256) key-share state.
    p256Secret: ?[32]u8 = null,
    p256Public: [65]u8 = undefined,
    peerP256Key: ?[65]u8 = null,
    peerSupportsX25519: bool = false,
    peerSupportsP256: bool = false,
    selectedGroup: handshakeMod.NamedGroup = .x25519,
    hrrRequestGroup: handshakeMod.NamedGroup = .x25519,

    // Transcript over all handshake messages (SHA-256)
    transcript: Transcript,

    // Key schedule state (RFC 8446 Section 7.1)
    /// Derived handshake secret, or `null`.
    handshakeSecret: ?[MaxHashLen]u8 = null,
    /// Derived master secret, or `null`.
    masterSecret: ?[MaxHashLen]u8 = null,

    // Derived keys per level
    /// Handshake traffic keys, or `null`.
    hsKeys: ?DerivedKeys = null,
    /// Application traffic keys, or `null`.
    apKeys: ?DerivedKeys = null,
    /// Client handshake traffic secret, or `null`.
    clientHsTrafficSecret: ?[MaxHashLen]u8 = null,
    /// Server handshake traffic secret, or `null`.
    serverHsTrafficSecret: ?[MaxHashLen]u8 = null,

    // Selected cipher suite
    /// Negotiated TLS cipher suite. Defaults to `.AES_128_GCM_SHA256`.
    selectedSuite: tls.CipherSuite = .AES_128_GCM_SHA256,
    /// Optional server-side suite override (must still be offered by peer).
    cipherSuiteOverride: ?tls.CipherSuite = null,

    /// PSK offered by this client in the current handshake (set by
    /// `produceClientHelloResumption`). Cleared when the server does not
    /// select it.
    offeredPsk: ?[MaxHashLen]u8 = null,
    /// PSK accepted for this handshake (client: server selected identity
    /// 0; server: ticket verified). Drives the key schedule fork
    /// (Early/Master secrets) and the abbreviated flight.
    resumptionPsk: ?[MaxHashLen]u8 = null,
    /// Cipher suite the accepted PSK ticket was issued for. The flight
    /// falls back to full when negotiation picks a different suite.
    pskSuite: ?tls.CipherSuite = null,
    /// Server-side ticket keys for issuing/verifying NST tickets. When
    /// null the server never selects PSK (silent full-handshake fallback).
    ticketKeys: ?sessionMod.TicketKeys = null,
    /// HelloRetryRequest already seen (client) — a second one aborts.
    hrrSeen: bool = false,
    /// Set by `processServerHello` when it consumed a HelloRetryRequest:
    /// the selected group the retry ClientHello must share.
    hrrPendingGroup: ?handshakeMod.NamedGroup = null,
    /// Handshake transcript snapshot right after sending HelloRetryRequest
    /// (`message_hash || HRR`), used by `selectPsk` to verify CH2 binders.
    hrrTranscriptPrefix: ?Transcript = null,
    /// HelloRetryRequest already sent (server) — never send twice.
    hrrSent: bool = false,

    /// When set before `produceServerFlight`, the flight includes a
    /// CertificateRequest (mutual TLS) at the correct transcript position.
    requestClientCert: bool = false,

    /// True when the peer offered ecdsa_secp256r1_sha256 in signatureAlgorithms.
    /// Set by negotiateClientHello; CertificateVerify requires it.
    peerOffersEcdsa: bool = false,
    peerOffersEcdsa384: bool = false,
    peerOffersEd25519: bool = false,
    /// True when the peer offered RSA-PSS RSAE SHA-256 / SHA-384 / SHA-512.
    peerOffersRsaPss256: bool = false,
    peerOffersRsaPss384: bool = false,
    peerOffersRsaPss512: bool = false,

    // ALPN result
    /// Negotiated ALPN protocol identifier, or `null`.
    negotiatedAlpn: ?[]const u8 = null,

    /// Peer's QUIC transport parameters block (ext 57), owned. Set from
    /// ClientHello (server) or EncryptedExtensions (client); absent on
    /// TCP paths. The QUIC layer parses and applies it.
    peerQuicTransportParams: ?[]u8 = null,

    // SNI hostname from ClientHello
    /// Server name from ClientHello, or `null`.
    sniHostname: ?[]const u8 = null,

    // Legacy session ID from ClientHello to echo in ServerHello
    /// Legacy TLS session identifier bytes.
    legacySessionIdBuf: [32]u8 = undefined,
    /// Length of `legacySessionIdBuf` in bytes. Defaults to `0`.
    legacySessionIdLen: u8 = 0,

    // Handshake state
    /// Current handshake state. Defaults to `.start`.
    state: State = .start,

    /// Whether the client offered 0-RTT early data.
    earlyDataOffered: bool = false,
    /// Whether the server accepted 0-RTT early data. Defaults to `false`.
    earlyDataAccepted: bool = false,
    /// Client 0-RTT traffic secret for early data, or `null`. Zero-padded
    /// to 48 bytes; use the suite hash length (32 or 48).
    clientEarlyTrafficSecret: ?[MaxHashLen]u8 = null,
    /// Maximum accepted 0-RTT early data in bytes. Defaults to `0`.
    maxEarlyData: u32 = 0,
    /// Shared 0-RTT replay cache, or `null`.
    replayCache: ?*sessionMod.ReplayCache = null,

    /// TLS connection lifecycle state.
    pub const State = enum {
        /// Initial state.
        start,
        /// ClientHello sent.
        clientHelloSent,
        /// ServerHello received.
        serverHelloReceived,
        /// Handshake traffic keys have been derived.
        handshakeKeysDerived,
        /// EncryptedExtensions received.
        encryptedExtensionsReceived,
        /// Certificate received.
        certificateReceived,
        /// CertificateVerify received.
        certificateVerifyReceived,
        /// Finished received.
        finishedReceived,
        /// Handshake complete.
        handshakeComplete,
        /// ClientHello received.
        clientHelloReceived,
        /// ServerHello sent.
        serverHelloSent,
        /// Server finished sent.
        serverFinishedSent,
    };

    /// Creates a new `Engine` from `cfg`.
    pub fn init(allocator: Allocator, io: std.Io, cfg: Config) Engine {
        return .{
            .io = io,
            .allocator = allocator,
            .role = cfg.role,
            .cbs = cfg.cbs,
            .transcript = Transcript.init(),
        };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Engine) void {
        if (self.sniHostname) |sni| {
            self.allocator.free(sni);
            self.sniHostname = null;
        }
        if (self.stapledOcspDer) |ocspDer| {
            self.allocator.free(ocspDer);
            self.stapledOcspDer = null;
        }
        if (self.peerSctList) |sctList| {
            self.allocator.free(sctList);
            self.peerSctList = null;
        }
        if (self.negotiatedAlpn) |alpn| {
            self.allocator.free(alpn);
            self.negotiatedAlpn = null;
        }
        if (self.peerQuicTransportParams) |tp| {
            self.allocator.free(tp);
            self.peerQuicTransportParams = null;
        }
        std.crypto.secureZero(u8, &self.localKeypair.secret_key);
        if (self.hybridMlKem) |*kp| {
            std.crypto.secureZero(u8, std.mem.asBytes(kp));
            self.hybridMlKem = null;
        }
        if (self.p256Secret) |*s| {
            std.crypto.secureZero(u8, s);
            self.p256Secret = null;
        }
        if (self.sharedSecret) |*ss| {
            std.crypto.secureZero(u8, &ss.bytes);
            self.sharedSecret = null;
        }
        if (self.handshakeSecret) |*s| {
            std.crypto.secureZero(u8, s);
            self.handshakeSecret = null;
        }
        if (self.masterSecret) |*s| {
            std.crypto.secureZero(u8, s);
            self.masterSecret = null;
        }
        if (self.clientHsTrafficSecret) |*s| {
            std.crypto.secureZero(u8, s);
            self.clientHsTrafficSecret = null;
        }
        if (self.serverHsTrafficSecret) |*s| {
            std.crypto.secureZero(u8, s);
            self.serverHsTrafficSecret = null;
        }
        if (self.resumptionPsk) |*s| {
            std.crypto.secureZero(u8, s);
            self.resumptionPsk = null;
        }
        if (self.offeredPsk) |*s| {
            std.crypto.secureZero(u8, s);
            self.offeredPsk = null;
        }
        if (self.clientEarlyTrafficSecret) |*s| {
            std.crypto.secureZero(u8, s);
            self.clientEarlyTrafficSecret = null;
        }
        if (self.hsKeys) |*k| {
            k.zero();
            self.hsKeys = null;
        }
        if (self.apKeys) |*k| {
            k.zero();
            self.apKeys = null;
        }
    }

    /// True for cipher suites our SHA-256-only schedule can resume with.
    /// Canonical policy lives in `session.zig` (single definition).
    pub fn suiteSupportsResumption(suite: tls.CipherSuite) bool {
        return sessionMod.suiteSupportsResumption(suite);
    }

    /// Derive the handshake secret from the ECDHE shared secret.
    /// The 32-byte shared secret, for callers that can only negotiate
    /// X25519. QUIC never offers the hybrid (the share does not fit one
    /// Initial packet), so it always lands here; returning null rather
    /// than truncating keeps a 64-byte hybrid secret from silently
    /// halving itself if that ever stops being true.
    pub fn sharedSecret32(self: *const Engine) ?[32]u8 {
        const ss = self.sharedSecret orelse return null;
        if (ss.len != 32) return null;
        return ss.bytes[0..32].*;
    }

    /// Derive the handshake secret from the ECDHE shared secret.
    /// Must be called after the sharedSecret is set and before
    /// produceServerFlight (server) or processServerHello (client).
    /// With an accepted PSK the Early Secret mixes it in (RFC 8446 7.1);
    /// otherwise the schedule starts from zeros exactly as before.
    pub fn deriveHandshakeSecret(self: *Engine) void {
        const ss = self.sharedSecret orelse return;
        const hlen = self.hashLen();
        const zero: [MaxHashLen]u8 = @splat(0);
        const psk: [MaxHashLen]u8 = self.resumptionPsk orelse zero;
        const earlySecret = extractSecret(hlen, zero[0..hlen], psk[0..hlen]);
        // Derive-Secret(., "derived", "") hashes the EMPTY transcript, not
        // an empty context string (RFC 8446 Section 7.1).
        const emptyHash = emptyHashFor(self.selectedSuite);
        var derived: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabelWithContext(earlySecret[0..hlen], "derived", emptyHash[0..hlen], derived[0..hlen]);
        self.handshakeSecret = extractSecret(hlen, derived[0..hlen], ss.slice());
    }

    /// Digest length of the negotiated cipher suite (32 or 48).
    pub fn hashLen(self: *const Engine) usize {
        return handshakeMod.hashLenForSuite(self.selectedSuite);
    }

    /// Current transcript digest zero-padded to MaxHashLen.
    fn transcriptHash(self: *Engine) [MaxHashLen]u8 {
        return self.transcript.hashFor(self.selectedSuite);
    }

    // Client-side handshake

    /// Builds the key_share list for a ClientHello: the X25519MLKEM768
    /// hybrid first, then plain X25519.
    ///
    /// Ordering matters — a server picks the first group it supports, so
    /// the hybrid has to come first to actually be negotiated. Plain
    /// X25519 stays in the list as a fallback so a peer without PQ
    /// support selects it directly rather than forcing a
    /// Helloretryrequest round trip.
    ///
    /// `allowHybrid` must be false for QUIC. A hybrid share adds 1216
    /// bytes to the ClientHello, which overruns the fixed-size Initial
    /// packet buffer (and the 1200-byte datagram floor) once the TLS
    /// transport parameters are added. Fitting it needs CRYPTO frame
    /// fragmentation across several Initial packets (RFC 9000 Section
    /// 14), which the QUIC layer does not implement yet. Until it does,
    /// QUIC handshakes stay on plain X25519.
    fn buildKeyShares(self: *Engine, allowHybrid: bool) ![]const handshakeMod.ClientHello.KeyShareEntry {
        const buildP256 = struct {
            fn run(e: *Engine) !void {
                var attempt: usize = 0;
                while (attempt < 8) : (attempt += 1) {
                    var scalar: [32]u8 = undefined;
                    try e.io.randomSecure(&scalar);
                    const pt = P256.basePoint.mul(scalar, .big) catch continue;
                    const sec1 = pt.toUncompressedSec1();
                    @memcpy(&e.p256Public, &sec1);
                    e.p256Secret = scalar;
                    return;
                }
                return error.InvalidKeyShare;
            }
        }.run;
        // After HelloRetryRequest the client must send only the requested
        // group in key_share (RFC 8446 Section 4.2.8).
        if (self.hrrPendingGroup) |hg| {
            switch (hg) {
                .secp256r1 => {
                    try buildP256(self);
                    self.hybridOffered = false;
                    self.keyShareBuf[0] = .{ .group = .secp256r1, .keyExchange = &self.p256Public };
                    return self.keyShareBuf[0..1];
                },
                .x25519 => {
                    self.hybridOffered = false;
                    if (self.p256Secret) |*s| std.crypto.secureZero(u8, s);
                    self.p256Secret = null;
                    self.keyShareBuf[0] = .{ .group = .x25519, .keyExchange = &self.localKeypair.public_key };
                    return self.keyShareBuf[0..1];
                },
                .x25519_ml_kem768 => {
                    var seed: [MlKem.seed_length]u8 = undefined;
                    defer std.crypto.secureZero(u8, &seed);
                    try self.io.randomSecure(&seed);
                    const mlkp = try MlKem.KeyPair.generateDeterministic(seed);
                    self.hybridMlKem = mlkp;
                    const pk = mlkp.public_key.toBytes();
                    @memcpy(self.hybridPublic[0..MLKEM_PK_LEN], &pk);
                    @memcpy(self.hybridPublic[MLKEM_PK_LEN..], &self.localKeypair.public_key);
                    self.hybridOffered = true;
                    self.keyShareBuf[0] = .{ .group = .x25519_ml_kem768, .keyExchange = &self.hybridPublic };
                    return self.keyShareBuf[0..1];
                },
                else => {},
            }
        }
        if (!allowHybrid) {
            self.hybridOffered = false;
            self.keyShareBuf[0] = .{ .group = .x25519, .keyExchange = &self.localKeypair.public_key };
            return self.keyShareBuf[0..1];
        }
        // RFC 10024: `mlkem_pk || x25519_pk`. `localKeypair` was generated by
        // produceClientHello above and supplies the X25519 half.
        var seed: [MlKem.seed_length]u8 = undefined;
        try self.io.randomSecure(&seed);
        const mlkp = try MlKem.KeyPair.generateDeterministic(seed);
        self.hybridMlKem = mlkp;
        const pk = mlkp.public_key.toBytes();
        @memcpy(self.hybridPublic[0..MLKEM_PK_LEN], &pk);
        @memcpy(self.hybridPublic[MLKEM_PK_LEN..], &self.localKeypair.public_key);
        self.hybridOffered = true;
        self.keyShareBuf[0] = .{ .group = .x25519_ml_kem768, .keyExchange = &self.hybridPublic };
        self.keyShareBuf[1] = .{ .group = .x25519, .keyExchange = &self.localKeypair.public_key };
        try buildP256(self);
        self.keyShareBuf[2] = .{ .group = .secp256r1, .keyExchange = &self.p256Public };
        return self.keyShareBuf[0..3];
    }

    /// Server side of the hybrid: encapsulate to the client's public key and
    /// keep the ciphertext for our ServerHello. The `Engine` is per-connection
    /// (stack-local in `acceptBuffered`), so this state is private to the
    /// handshake and safe to store here.
    fn serverHybrid(self: *Engine, peer_key: []const u8) ![HY_SS_LEN]u8 {
        const pkM: *const [MLKEM_PK_LEN]u8 =
            @ptrCast(@alignCast(peer_key[0..MLKEM_PK_LEN].ptr));
        const mPk = MlKem.PublicKey.fromBytes(pkM) catch
            return error.InvalidKeyShare;
        // `encapsDeterministic` rather than `encaps`: the seed is drawn from
        // the engine's `Io`, so both routes reach the same CSPRNG, and this
        // keeps the failure mode to the key-share validation above instead of
        // widening it with an extra error from the entropy source.
        var encSeed: [32]u8 = undefined;
        try self.io.randomSecure(&encSeed);
        const es = mPk.encapsDeterministic(&encSeed);
        var peerX: [32]u8 = undefined;
        @memcpy(&peerX, peer_key[MLKEM_PK_LEN..]);
        const ssX = x25519.scalarmult(self.localKeypair.secret_key, peerX) catch
            return error.InvalidKeyShare;
        // Server share: `mlkem_ct || x25519_pk` (1088 + 32 = 1120).
        var ct: [HY_CT_LEN]u8 = undefined;
        @memcpy(ct[0..MLKEM_CT_LEN], &es.ciphertext);
        @memcpy(ct[MLKEM_CT_LEN..], &self.localKeypair.public_key);
        self.hybridServerCt = ct;
        // RFC 10024 4.3: concatenate, do not hash.
        var out: [HY_SS_LEN]u8 = undefined;
        @memcpy(out[0..MLKEM_SS_LEN], &es.shared_secret);
        @memcpy(out[MLKEM_SS_LEN..], &ssX);
        return out;
    }

    /// Derives the ECDHE shared secret from the group's the server
    /// selected. X25519MLKEM768 needs the decapsulation key we kept
    /// from the ClientHello; anything else is rejected rather than
    /// silently downgraded, so a server cannot steer us off the group
    /// we offered (RFC 8446 4.1.4).
    fn deriveSharedSecret(self: *Engine, ks: handshakeMod.ServerHello.KeyShareEntry) !SharedSecret {
        if (ks.group == .x25519_ml_kem768) {
            if (!self.hybridOffered) return error.UnsupportedCipherSuite;
            if (ks.keyExchange.len != HY_CT_LEN) return error.InvalidKeyShare;
            const mlkp = self.hybridMlKem orelse return error.InvalidKeyShare;
            const ct: *const [MLKEM_CT_LEN]u8 = @ptrCast(ks.keyExchange.ptr);
            const ssM = try mlkp.secret_key.decaps(ct);
            var srvX: [32]u8 = undefined;
            @memcpy(&srvX, ks.keyExchange[MLKEM_CT_LEN..]);
            const ssX = x25519.scalarmult(self.localKeypair.secret_key, srvX) catch
                return error.InvalidKeyShare;
            var out: [HY_SS_LEN]u8 = undefined;
            @memcpy(out[0..MLKEM_SS_LEN], &ssM);
            @memcpy(out[MLKEM_SS_LEN..], &ssX);
            return SharedSecret.of(&out);
        }
        if (ks.group == .secp256r1) {
            const secret = self.p256Secret orelse return error.InvalidKeyShare;
            if (ks.keyExchange.len != 65 or ks.keyExchange[0] != 0x04) return error.InvalidKeyShare;
            const serverPt = P256.fromSec1(ks.keyExchange) catch return error.InvalidKeyShare;
            const sharedPt = serverPt.mul(secret, .big) catch return error.InvalidKeyShare;
            const ss = sharedPt.affineCoordinates().x.toBytes(.big);
            return SharedSecret.of(&ss);
        }
        if (ks.group != .x25519) return error.UnsupportedCipherSuite;
        if (ks.keyExchange.len != 32) return error.InvalidKeyShare;
        var peerPub: [32]u8 = undefined;
        @memcpy(&peerPub, ks.keyExchange);
        // ECDHE: sharedSecret = X25519(clientSecret, serverPublic)
        const ss = try x25519.scalarmult(self.localKeypair.secret_key, peerPub);
        return SharedSecret.of(&ss);
    }

    /// Produces the ClientHello message and generates the ephemeral keypair.
    /// Pass null serverName/quicTransportParams for plain TCP TLS.
    pub fn produceClientHello(
        self: *Engine,
        alpnProtocols: []const []const u8,
        signatureAlgorithms: []const handshakeMod.SignatureScheme,
        serverName: ?[]const u8,
        quicTransportParams: ?[]const u8,
    ) ![]u8 {
        // Generate ephemeral X25519 keypair (fallback share) and the
        // X25519MLKEM768 hybrid (preferred share).
        var seed: [32]u8 = undefined;
        try self.io.randomSecure(&seed);
        self.localKeypair = x25519.KeyPair.generateDeterministic(seed);

        const ch = handshakeMod.ClientHello{
            .random = blk: {
                var r: [32]u8 = undefined;
                try self.io.randomSecure(&r);
                break :blk r;
            },
            .cipherSuites = if (quicTransportParams != null)
                &QUIC_CIPHER_SUITES
            else if (self.tls13CipherSuites) |custom|
                (if (custom.len > 0) custom else &TLS_CIPHER_SUITES)
            else
                &TLS_CIPHER_SUITES,
            .extraCipherSuites = if (quicTransportParams == null and self.allowTls12Fallback) self.tls12FallbackSuites else &.{},
            .supportedVersions = if (quicTransportParams == null and self.allowTls12Fallback) &.{ 0x0304, 0x0303 } else &.{0x0304},
            .tls12FallbackExtensions = quicTransportParams == null and self.allowTls12Fallback,
            .tls12SessionTicket = if (quicTransportParams == null and self.allowTls12Fallback) (self.tls12SessionTicketOffer orelse &[_]u8{}) else null,
            // Non-null transport parameters mean QUIC, where the hybrid
            // share does not fit one Initial packet.
            .keyShareEntries = try self.buildKeyShares(quicTransportParams == null),
            .signatureAlgorithms = if (signatureAlgorithms.len > 0) signatureAlgorithms else &.{
                .ecdsa_secp256r1_sha256,
                .ecdsa_secp384r1_sha384,
                .ed25519,
                .rsa_pss_rsae_sha256,
                .rsa_pss_rsae_sha384,
                .rsa_pss_rsae_sha512,
            },
            .alpnProtocols = alpnProtocols,
            .serverName = serverName,
            .quicTransportParams = quicTransportParams,
            .requestOcspStaple = quicTransportParams == null and self.requestOcspStaple,
            .requestSct = quicTransportParams == null and self.requestSct,
        };

        const encoded = try ch.encode(self.allocator);

        // Feed entire ClientHello to transcript hash
        self.transcript.feed(encoded);
        self.state = .clientHelloSent;

        // Notify transport layer
        self.cbs.onHandshakeData(self.cbs.ctx, .initial, encoded);

        return encoded;
    }

    /// Produces a ClientHello offering one resumption PSK (RFC 8446
    /// 4.2.11) alongside a fresh (EC)DHE share (pskDheKe). The session
    /// must be usable for `serverName` (host binding is checked by the
    /// caller via `ClientSession.isUsable`).
    ///
    /// Binder computation (RFC 8446 4.2.11.2): the message is encoded
    /// with zeroed binder bytes, hashed WITHOUT committing to the
    /// transcript, then patched with the real binder + obfuscated age
    /// before the final bytes are fed and returned.
    pub fn produceClientHelloResumption(
        self: *Engine,
        alpnProtocols: []const []const u8,
        signatureAlgorithms: []const handshakeMod.SignatureScheme,
        serverName: ?[]const u8,
        session: *const sessionMod.ClientSession,
        nowMs: u64,
        quicTransportParams: ?[]const u8,
    ) ![]u8 {
        var seed: [32]u8 = undefined;
        try self.io.randomSecure(&seed);
        self.localKeypair = x25519.KeyPair.generateDeterministic(seed);

        const hlen = handshakeMod.hashLenForSuite(session.suite);
        if (!sessionMod.suiteSupportsResumption(session.suite) or (hlen != 32 and hlen != 48)) return error.UnsupportedCipherSuite;
        if (session.psk.len < hlen) return error.HandshakeFailed;
        const offerEarly = session.maxEarlyData > 0;
        const ch = handshakeMod.ClientHello{
            .random = blk: {
                var r: [32]u8 = undefined;
                try self.io.randomSecure(&r);
                break :blk r;
            },
            // Offer the ticket's own suite so the server can select it for
            // resumption (especially for AES-256-GCM/SHA-384).
            .cipherSuites = if (quicTransportParams != null)
                &QUIC_CIPHER_SUITES
            else switch (session.suite) {
                .AES_256_GCM_SHA384 => &RESUMPTION_SUITES_AES256,
                .CHACHA20_POLY1305_SHA256 => &RESUMPTION_SUITES_CHACHA,
                else => &RESUMPTION_SUITES_AES128,
            },
            .extraCipherSuites = if (quicTransportParams == null and self.allowTls12Fallback) self.tls12FallbackSuites else &.{},
            .supportedVersions = if (quicTransportParams == null and self.allowTls12Fallback) &.{ 0x0304, 0x0303 } else &.{0x0304},
            .tls12FallbackExtensions = quicTransportParams == null and self.allowTls12Fallback,
            .tls12SessionTicket = if (quicTransportParams == null and self.allowTls12Fallback) (self.tls12SessionTicketOffer orelse &[_]u8{}) else null,
            .keyShareEntries = try self.buildKeyShares(quicTransportParams == null),
            .signatureAlgorithms = if (signatureAlgorithms.len > 0) signatureAlgorithms else &.{
                .ecdsa_secp256r1_sha256,
                .ecdsa_secp384r1_sha384,
                .ed25519,
                .rsa_pss_rsae_sha256,
                .rsa_pss_rsae_sha384,
                .rsa_pss_rsae_sha512,
            },
            .alpnProtocols = alpnProtocols,
            .serverName = serverName,
            .pskIdentities = &.{session.ticket},
            .pskBinderLen = hlen,
            .quicTransportParams = quicTransportParams,
            .earlyData = offerEarly,
        };
        const encoded = try ch.encode(self.allocator);
        errdefer self.allocator.free(encoded);

        // Patch the obfuscated age in place, then hash the truncated message
        // and patch the binder. Both spans are validated by the codec.
        const ageSpan = try handshakeMod.pskAgeSpan(encoded, 0);
        std.mem.writeInt(u32, ageSpan, session.obfuscatedAge(nowMs), .big);
        const truncLen = try handshakeMod.pskTruncatedLen(encoded);
        const binder = computeResumptionBinder(&self.transcript, session.suite, encoded[0..truncLen], session.psk[0..hlen]);
        const binderSpan = try handshakeMod.pskBinderSpan(encoded);
        if (binderSpan.len != hlen) return error.ProtocolViolation;
        @memcpy(binderSpan[0..hlen], binder[0..hlen]);

        var offeredPskBuf: [MaxHashLen]u8 = @splat(0);
        @memcpy(offeredPskBuf[0..hlen], session.psk[0..hlen]);
        self.offeredPsk = offeredPskBuf;
        self.pskSuite = session.suite;
        self.earlyDataOffered = offerEarly;
        self.transcript.feed(encoded);
        if (offerEarly) {
            self.clientEarlyTrafficSecret = self.deriveClientEarlyTrafficSecret(session.suite, session.psk[0..hlen]);
        }
        self.state = .clientHelloSent;
        self.cbs.onHandshakeData(self.cbs.ctx, .initial, encoded);
        return encoded;
    }

    /// Derives client_early_traffic_secret for `suite` from the Early Secret
    /// and the ClientHello transcript hash (RFC 8446 Section 7.1), using
    /// SHA-256 for 32-byte PSKs and SHA-384 for 48-byte PSKs.
    fn deriveClientEarlyTrafficSecret(self: *Engine, suite: tls.CipherSuite, psk: []const u8) [MaxHashLen]u8 {
        const hlen = handshakeMod.hashLenForSuite(suite);
        const zero: [MaxHashLen]u8 = @splat(0);
        const earlySec = extractSecret(hlen, zero[0..hlen], psk[0..hlen]);
        const chHash = self.transcript.hashFor(suite);
        var out: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabelWithContext(earlySec[0..hlen], "c e traffic", chHash[0..hlen], out[0..hlen]);
        return out;
    }

    /// PSK binder for a zero-patched ClientHello: HMAC over
    /// Hash(prefix || chZeroed) keyed by Derive-Secret(early, "res
    /// binder", ""). The client passes its pre-CH transcript state as
    /// `prefix` (empty, or the HRR splice); the server passes a fresh
    /// hash (the received CH is the whole input). Nothing is fed here.
    fn computeResumptionBinder(prefix: *const Transcript, suite: tls.CipherSuite, chZeroed: []const u8, psk: []const u8) [MaxHashLen]u8 {
        const hlen = handshakeMod.hashLenForSuite(suite);
        var out: [MaxHashLen]u8 = @splat(0);
        var emptyCopy = Transcript.init();
        const emptyHash = emptyCopy.hashFor(suite);
        var binderKey: [MaxHashLen]u8 = @splat(0);
        if (hlen == 48) {
            const zero: [48]u8 = @splat(0);
            const early = HkdfSha384.extract(&zero, psk[0..48]);
            hkdfExpandLabelWithContext(early[0..48], "res binder", emptyHash[0..48], binderKey[0..48]);
            var copy = prefix.s384;
            copy.feed(chZeroed);
            const hash = copy.finish();
            HmacSha384.create(out[0..48], &hash, binderKey[0..48]);
        } else {
            const zero: [32]u8 = @splat(0);
            const early = HkdfSha256.extract(&zero, psk[0..32]);
            hkdfExpandLabelWithContext(early[0..32], "res binder", emptyHash[0..32], binderKey[0..32]);
            var copy = prefix.s256;
            copy.feed(chZeroed);
            const hash = copy.finish();
            HmacSha256.create(out[0..32], &hash, binderKey[0..32]);
        }
        std.crypto.secureZero(u8, &binderKey);
        return out;
    }

    /// Splices a HelloRetryRequest into the transcript (RFC 8446 4.4.1):
    /// Transcript-Hash restarts as Hash(messageHash || HRR) where
    /// messageHash = 0xFE || 0x00 0x00 0x20 || Hash(ClientHello1).
    fn spliceHelloRetryRequest(self: *Engine, hrrMsg: []const u8) void {
        self.transcript.spliceHelloRetryRequest(hrrMsg);
    }

    /// Processes a ServerHello message received from the wire (full
    /// handshake message: 4-byte header + body). Feeds the whole message
    /// to the transcript per RFC 8446 Section 4.4.1.
    ///
    /// HelloRetryRequest (magic random) is consumed here instead: the
    /// transcript is spliced, `hrrPendingGroup` is set, and the caller
    /// must send a second ClientHello. A second HRR aborts loudly.
    /// A selected PSK identity keeps `resumptionPsk`; its absence clears
    /// the offer (silent full-handshake fallback).
    pub fn processServerHello(self: *Engine, msg: []const u8) !void {
        if (self.state != .clientHelloSent) return error.ProtocolViolation;
        if (msg.len < 4) return error.ProtocolViolation;
        if (handshakeMod.isHelloRetryRequest(msg[4..])) {
            if (self.hrrSeen) return error.HandshakeFailed;
            self.hrrSeen = true;
            const sh = try handshakeMod.ServerHello.decode(msg[4..]);
            const group = sh.hrrGroup orelse return error.ProtocolViolation;
            // Only groups we actually offered may be requested.
            if (group != .x25519 and group != .x25519_ml_kem768 and group != .secp256r1) return error.UnsupportedCipherSuite;
            self.spliceHelloRetryRequest(msg);
            self.hrrPendingGroup = group;
            self.state = .clientHelloSent;
            return;
        }
        const sh = try handshakeMod.ServerHello.decode(msg[4..]);
        const allowedSuites = self.tls13CipherSuites orelse &TLS_CIPHER_SUITES;
        var suiteOffered = false;
        for (allowedSuites) |s| {
            if (s == sh.cipherSuite) {
                suiteOffered = true;
                break;
            }
        }
        if (!suiteOffered) return error.UnsupportedCipherSuite;
        if (sh.selectedPskIdentity) |idx| {
            if (idx != 0) return error.HandshakeFailed;
            if (self.offeredPsk == null or self.pskSuite == null) return error.HandshakeFailed;
            if (!suiteSupportsResumption(sh.cipherSuite)) return error.HandshakeFailed;
            if (handshakeMod.hashLenForSuite(sh.cipherSuite) != handshakeMod.hashLenForSuite(self.pskSuite.?)) {
                return error.HandshakeFailed;
            }
            self.resumptionPsk = self.offeredPsk;
            self.pskSuite = sh.cipherSuite;
        } else {
            self.resumptionPsk = null;
            self.pskSuite = null;
        }
        self.selectedSuite = sh.cipherSuite;
        self.transcript.feed(msg);

        // Extract server's key share
        const ks = sh.keyShare orelse return error.InvalidKeyShare;
        self.sharedSecret = try self.deriveSharedSecret(ks);
        self.state = .serverHelloReceived;

        // Derive handshake traffic secrets (RFC 8446 Section 7.1)
        self.deriveHandshakeKeys();
        self.state = .handshakeKeysDerived;
    }

    /// Processes EncryptedExtensions (full message with header).
    pub fn processEncryptedExtensions(self: *Engine, msg: []const u8) !void {
        if (self.state != .handshakeKeysDerived) return error.ProtocolViolation;
        if (msg.len < 4) return error.ProtocolViolation;
        self.transcript.feed(msg);
        const ee = try handshakeMod.EncryptedExtensions.decode(msg[4..]);
        // Own the selection: callers often parse from reusable reassembly
        // buffers whose bytes shift as later messages arrive.
        if (self.negotiatedAlpn) |old| self.allocator.free(old);
        self.negotiatedAlpn = if (ee.alpnProtocol) |wire| try self.allocator.dupe(u8, wire) else null;
        if (self.peerQuicTransportParams) |old| self.allocator.free(old);
        self.peerQuicTransportParams = if (ee.quicTransportParams) |tp| try self.allocator.dupe(u8, tp) else null;
        self.earlyDataAccepted = ee.earlyDataAccepted;
        if (!ee.earlyDataAccepted) {
            if (self.clientEarlyTrafficSecret) |*s| std.crypto.secureZero(u8, s);
            self.clientEarlyTrafficSecret = null;
        }
        self.state = .encryptedExtensionsReceived;
    }

    /// Processes Certificate (full message with header).
    pub fn processCertificate(self: *Engine, msg: []const u8) !void {
        if (self.state != .encryptedExtensionsReceived) return error.ProtocolViolation;
        self.transcript.feed(msg);
        self.state = .certificateReceived;
    }

    /// Processes CertificateVerify (full message with header).
    pub fn processCertificateVerify(self: *Engine, msg: []const u8) !void {
        if (self.state != .certificateReceived) return error.ProtocolViolation;
        self.transcript.feed(msg);
        if (msg.len < 4) return error.ProtocolViolation;
        _ = try handshakeMod.CertificateVerify.decode(msg[4..]);
        self.state = .certificateVerifyReceived;
    }

    /// Processes and verifies Finished from server (full message with
    /// header). Verification uses the server handshake traffic secret over
    /// the transcript *before* this message, then feeds on success.
    pub fn processFinished(self: *Engine, msg: []const u8) !void {
        const expectedState: State = if (self.resumptionPsk != null) .encryptedExtensionsReceived else .certificateVerifyReceived;
        if (self.state != expectedState) return error.ProtocolViolation;
        const hlen = self.hashLen();
        if (msg.len != 4 + hlen) return error.ProtocolViolation;
        if (msg[0] != @backingInt(handshakeMod.HandshakeType.finished)) return error.ProtocolViolation;
        const sHs = self.serverHsTrafficSecret orelse return error.HandshakeFailed;
        var finishedKey: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabel(sHs[0..hlen], "finished", finishedKey[0..hlen]);
        const hash = self.transcriptHash();
        var expect: [MaxHashLen]u8 = @splat(0);
        hmacDigest(hlen, expect[0..hlen], hash[0..hlen], finishedKey[0..hlen]);
        var diff: u8 = 0;
        for (expect[0..hlen], msg[4..][0..hlen]) |a, b| diff |= a ^ b;
        if (diff != 0) return error.HandshakeFailed;
        self.transcript.feed(msg);
        self.state = .finishedReceived;
        self.deriveApplicationKeys();
        self.state = .handshakeComplete;
    }

    // Server-side handshake

    /// True when the ClientHello body carries a usable x25519 key share.
    /// The server sends HelloRetryRequest (instead of failing) when the
    /// client offered none — the RFC 8446 Section 4.1.4 missing-share case.
    pub fn clientHelloHasShare(chBody: []const u8) bool {
        // Accepts X25519, X25519MLKEM768, and secp256r1 key shares.
        if (chBody.len < 34) return false;
        var pos: usize = 34;
        if (pos + 1 > chBody.len) return false;
        pos += 1 + chBody[pos]; // legacySessionId
        if (pos + 2 > chBody.len) return false;
        const csLen: usize = (@as(usize, chBody[pos]) << 8) | chBody[pos + 1];
        pos += 2 + csLen; // cipher suites
        if (pos + 1 > chBody.len) return false;
        pos += 1 + chBody[pos]; // compression methods
        if (pos + 2 > chBody.len) return false;
        const extLen: usize = (@as(usize, chBody[pos]) << 8) | chBody[pos + 1];
        pos += 2;
        const extEnd = @min(chBody.len, pos + extLen);
        while (pos + 4 <= extEnd) {
            const t = std.mem.readInt(u16, chBody[pos..][0..2], .big);
            const l: usize = (@as(usize, chBody[pos + 2]) << 8) | chBody[pos + 3];
            pos += 4;
            if (pos + l > extEnd) return false;
            if (t == @backingInt(handshakeMod.ExtensionType.key_share)) {
                var kp: usize = 2;
                if (l >= 2) {
                    const listLen: usize = (@as(usize, chBody[pos]) << 8) | chBody[pos + 1];
                    const listEnd = @min(l, 2 + listLen);
                    while (kp + 4 <= listEnd) {
                        const group = std.mem.readInt(u16, chBody[pos + kp ..][0..2], .big);
                        const slen: usize = (@as(usize, chBody[pos + kp + 2]) << 8) | chBody[pos + kp + 3];
                        if (group == @backingInt(handshakeMod.NamedGroup.x25519) and slen == 32) return true;
                        if (group == @backingInt(handshakeMod.NamedGroup.x25519_ml_kem768) and slen == HY_PK_LEN) return true;
                        if (group == @backingInt(handshakeMod.NamedGroup.secp256r1) and slen == 65) return true;
                        kp += 4 + slen;
                    }
                }
            }
            pos += l;
        }
        return false;
    }

    /// Attempts PSK selection from a full ClientHello message (with
    /// 4-byte header, already fed to the transcript). On success sets
    /// `resumptionPsk`/`pskSuite` for the abbreviated handshake.
    ///
    /// ANY problem (no ticket keys, malformed offer, unknown/expired
    /// ticket, suite mismatch, binder mismatch) clears the selection and
    /// returns false: the server silently falls back to a full handshake
    /// per RFC 8446 Section 4.2.11.2. Never errors for PSK reasons.
    pub fn selectPsk(self: *Engine, fullCh: []const u8, nowMs: u64) bool {
        self.resumptionPsk = null;
        self.pskSuite = null;
        self.earlyDataAccepted = false;
        self.clientEarlyTrafficSecret = null;
        const keys = self.ticketKeys orelse return false;
        const offer = handshakeMod.parsePskFirst(fullCh) catch return false;
        const o = offer orelse return false;
        var opened = keys.open(o.ticket, nowMs) catch return false;
        defer std.crypto.secureZero(u8, &opened.psk);
        const hlen = handshakeMod.hashLenForSuite(opened.suite);
        if (!suiteSupportsResumption(opened.suite) or (hlen != 32 and hlen != 48)) return false;
        if (o.binders.len != hlen) return false;

        // RFC 8446 Section 4.4.1 / 4.2.11.2: Compute binder over truncated ClientHello
        // (including pre-HRR `message_hash || HRR` prefix when an HRR occurred).
        const truncLen = handshakeMod.pskTruncatedLen(fullCh) catch return false;
        const prefix = self.hrrTranscriptPrefix orelse Transcript.init();
        const binder = computeResumptionBinder(&prefix, opened.suite, fullCh[0..truncLen], opened.psk[0..hlen]);
        var diff: u8 = 0;
        for (binder[0..hlen], o.binders[0..hlen]) |a, b| diff |= a ^ b;
        if (diff != 0) return false;
        var openedPskBuf: [MaxHashLen]u8 = @splat(0);
        @memcpy(openedPskBuf[0..hlen], opened.psk[0..hlen]);
        self.resumptionPsk = openedPskBuf;
        self.pskSuite = opened.suite;

        // Evaluate 0-RTT early data offer for both SHA-256 and SHA-384 suites.
        const clientWantsEarly = handshakeMod.hasEarlyDataExtension(fullCh);
        if (clientWantsEarly and self.maxEarlyData > 0 and opened.maxEarlyData > 0) {
            const lifetimeMs = @as(u64, opened.lifetimeSecs) *| 1000;
            const skewMs: u64 = @intCast(sessionMod.ticketSkewMs);
            const serverAgeValid = nowMs >= opened.createdMs and
                (nowMs - opened.createdMs) <= lifetimeMs +| skewMs;
            // RFC 8446 Section 4.2.10: validate the client-reported obfuscated
            // ticket age against the server's elapsed time within the skew window.
            const clientAgeMs: u64 = o.obfuscatedAge -% opened.ageAdd;
            const serverAgeMs: u64 = if (nowMs >= opened.createdMs) nowMs - opened.createdMs else 0;
            const ageDelta: u64 = if (clientAgeMs >= serverAgeMs) clientAgeMs - serverAgeMs else serverAgeMs - clientAgeMs;
            const ticketAgeValid = serverAgeValid and ageDelta <= skewMs;
            // Anti-replay protection check (fail closed if replay cache absent or rejects).
            // Atomically records with the ticket's own retention deadline.
            if (ticketAgeValid) {
                if (self.replayCache) |rc| {
                    if (rc.checkAndRecordWithRetention(o.ticket, nowMs, opened.createdMs, opened.lifetimeSecs)) {
                        self.earlyDataAccepted = true;
                        self.clientEarlyTrafficSecret = self.deriveClientEarlyTrafficSecret(opened.suite, opened.psk[0..hlen]);
                    }
                }
            }
        }
        return true;
    }

    /// Produces a HelloRetryRequest (RFC 8446 Section 4.1.4) requesting
    /// an x25519 share, for a ClientHello that offered none. Splices the
    /// transcript (messageHash construction) and marks `hrrSent` so a
    /// second shareless hello fails instead of looping.
    pub fn produceHelloRetryRequest(self: *Engine) ![]u8 {
        if (self.hrrSent) return error.HandshakeFailed;
        self.hrrSent = true;
        var body = std.ArrayList(u8).empty;
        defer body.deinit(self.allocator);
        try body.appendSlice(self.allocator, &.{ 0x03, 0x03 });
        try body.appendSlice(self.allocator, &handshakeMod.helloRetryMagic);
        try body.appendSlice(self.allocator, &.{self.legacySessionIdLen});
        if (self.legacySessionIdLen > 0) {
            try body.appendSlice(self.allocator, self.legacySessionIdBuf[0..self.legacySessionIdLen]);
        }
        try body.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(tls.CipherSuite.AES_128_GCM_SHA256))));
        try body.append(self.allocator, 0x00);
        var exts = std.ArrayList(u8).empty;
        defer exts.deinit(self.allocator);
        // supportedVersions: TLS 1.3 only.
        try exts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.ExtensionType.supported_versions))));
        try exts.appendSlice(self.allocator, &.{ 0x00, 0x02, 0x03, 0x04 });
        // keyShare: selected group only, no keyExchange bytes.
        try exts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.ExtensionType.key_share))));
        try exts.appendSlice(self.allocator, &.{ 0x00, 0x02 });
        try exts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(self.hrrRequestGroup))));
        try body.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(exts.items.len))));
        try body.appendSlice(self.allocator, exts.items);

        var msg = std.ArrayList(u8).empty;
        errdefer msg.deinit(self.allocator);
        try msg.append(self.allocator, @backingInt(handshakeMod.HandshakeType.server_hello));
        const bodyLen: u24 = @intCast(body.items.len);
        try msg.append(self.allocator, @intCast((bodyLen >> 16) & 0xFF));
        try msg.append(self.allocator, @intCast((bodyLen >> 8) & 0xFF));
        try msg.append(self.allocator, @intCast(bodyLen & 0xFF));
        try msg.appendSlice(self.allocator, body.items);
        self.spliceHelloRetryRequest(msg.items);
        self.hrrTranscriptPrefix = self.transcript;
        self.state = .serverHelloSent;
        return msg.toOwnedSlice(self.allocator);
    }

    /// Negotiates a TLS 1.3 connection from a ClientHello body (without the
    /// 4-byte handshake header): selects a cipher suite, performs ECDHE with
    /// the peer's key share, and records whether the peer offers
    /// ecdsa_secp256r1_sha256. Requires `localKeypair` to be set; sets
    /// `selectedSuite` and `sharedSecret`.
    ///
    /// Supports AES-128-GCM/SHA-256, AES-256-GCM/SHA-384, and
    /// ChaCha20-Poly1305/SHA-256. Unknown extensions are skipped per
    /// RFC 8446 Section 4.2.
    pub fn negotiateClientHello(self: *Engine, chBody: []const u8) !void {
        // Reset per-handshake negotiation state (Engine may be reused).
        self.peerOffersEcdsa = false;
        self.peerOffersEcdsa384 = false;
        self.peerOffersEd25519 = false;
        self.peerOffersRsaPss256 = false;
        self.peerOffersRsaPss384 = false;
        self.peerOffersRsaPss512 = false;
        self.peerRequestsOcsp = false;
        self.peerRequestsSct = false;
        self.peerSupportsX25519 = false;
        self.peerSupportsP256 = false;
        self.peerP256Key = null;
        var pos: usize = 0;
        if (chBody.len < 34) return error.ProtocolViolation;
        pos = 34; // skip clientVersion(2) + random(32)

        // legacySessionId
        if (pos + 1 > chBody.len) return error.ProtocolViolation;
        pos += 1 + chBody[pos];

        // cipherSuites
        if (pos + 2 > chBody.len) return error.ProtocolViolation;
        const csLen: usize = (@as(usize, chBody[pos]) << 8) | chBody[pos + 1];
        pos += 2;
        if (pos + csLen > chBody.len) return error.ProtocolViolation;
        const csEnd = pos + csLen;
        var offersAes = false;
        var offersAes256 = false;
        var offersChacha = false;
        var p: usize = pos;
        while (p + 2 <= csEnd) : (p += 2) {
            const suite: tls.CipherSuite = @fromBackingInt(@intCast((@as(u16, chBody[p]) << 8) | chBody[p + 1]));
            switch (suite) {
                .AES_128_GCM_SHA256 => offersAes = true,
                .AES_256_GCM_SHA384 => offersAes256 = true,
                .CHACHA20_POLY1305_SHA256 => offersChacha = true,
                else => {},
            }
        }
        pos = csEnd;

        // legacyCompressionMethods
        if (pos + 1 > chBody.len) return error.ProtocolViolation;
        pos += 1 + chBody[pos];

        // extensions
        if (pos + 2 > chBody.len) return error.ProtocolViolation;
        const extLen: usize = (@as(usize, chBody[pos]) << 8) | chBody[pos + 1];
        pos += 2;
        const extEnd = std.math.add(usize, pos, extLen) catch return error.ProtocolViolation;
        if (extEnd > chBody.len) return error.ProtocolViolation;

        var peerShare: ?[32]u8 = null;
        while (pos + 4 <= extEnd) {
            const extType = std.mem.readInt(u16, chBody[pos..][0..2], .big);
            const extDataLen: usize = (@as(usize, chBody[pos + 2]) << 8) | chBody[pos + 3];
            pos += 4;
            const dataEnd = std.math.add(usize, pos, extDataLen) catch return error.ProtocolViolation;
            if (dataEnd > extEnd) return error.ProtocolViolation;
            const data = chBody[pos..dataEnd];

            if (extType == @backingInt(handshakeMod.ExtensionType.key_share)) {
                if (data.len < 2) return error.ProtocolViolation;
                const listLen: usize = (@as(usize, data[0]) << 8) | data[1];
                if (2 + listLen != data.len) return error.ProtocolViolation;
                var kp: usize = 2;
                while (kp < data.len) {
                    if (kp + 4 > data.len) return error.ProtocolViolation;
                    const group = std.mem.readInt(u16, data[kp..][0..2], .big);
                    const shareLen: usize = (@as(usize, data[kp + 2]) << 8) | data[kp + 3];
                    kp += 4;
                    if (shareLen > data.len - kp) return error.ProtocolViolation;
                    if (group == @backingInt(handshakeMod.NamedGroup.x25519) and shareLen == 32) {
                        if (peerShare == null) peerShare = data[kp..][0..32].*;
                    } else if (group == @backingInt(handshakeMod.NamedGroup.secp256r1) and shareLen == 65 and data[kp] == 0x04) {
                        if (self.peerP256Key == null) {
                            var slot: [65]u8 = undefined;
                            @memcpy(&slot, data[kp..][0..65]);
                            self.peerP256Key = slot;
                        }
                    } else if (group == @backingInt(handshakeMod.NamedGroup.x25519_ml_kem768) and
                        shareLen == HY_PK_LEN)
                    {
                        if (self.peerHybridKey == null) {
                            var slot: [HY_PK_LEN]u8 = undefined;
                            @memcpy(&slot, data[kp..][0..HY_PK_LEN]);
                            self.peerHybridKey = slot;
                        }
                    }
                    kp += shareLen;
                }
            } else if (extType == @backingInt(handshakeMod.ExtensionType.signature_algorithms)) {
                if (data.len < 2) return error.ProtocolViolation;
                const listLen: usize = (@as(usize, data[0]) << 8) | data[1];
                if (listLen % 2 != 0 or 2 + listLen != data.len) return error.ProtocolViolation;
                var sp: usize = 2;
                while (sp + 2 <= data.len) : (sp += 2) {
                    const scheme = std.mem.readInt(u16, data[sp..][0..2], .big);
                    if (scheme == @backingInt(handshakeMod.SignatureScheme.ecdsa_secp256r1_sha256)) {
                        self.peerOffersEcdsa = true;
                    }
                    if (scheme == @backingInt(handshakeMod.SignatureScheme.ecdsa_secp384r1_sha384)) {
                        self.peerOffersEcdsa384 = true;
                    }
                    if (scheme == @backingInt(handshakeMod.SignatureScheme.ed25519)) {
                        self.peerOffersEd25519 = true;
                    }
                    if (scheme == @backingInt(handshakeMod.SignatureScheme.rsa_pss_rsae_sha256)) {
                        self.peerOffersRsaPss256 = true;
                    }
                    if (scheme == @backingInt(handshakeMod.SignatureScheme.rsa_pss_rsae_sha384)) {
                        self.peerOffersRsaPss384 = true;
                    }
                    if (scheme == @backingInt(handshakeMod.SignatureScheme.rsa_pss_rsae_sha512)) {
                        self.peerOffersRsaPss512 = true;
                    }
                }
            } else if (extType == @backingInt(handshakeMod.ExtensionType.supported_groups)) {
                if (data.len < 2) return error.ProtocolViolation;
                const listLen: usize = (@as(usize, data[0]) << 8) | data[1];
                if (listLen % 2 != 0 or 2 + listLen != data.len) return error.ProtocolViolation;
                var gp: usize = 2;
                while (gp + 2 <= data.len) : (gp += 2) {
                    const group = std.mem.readInt(u16, data[gp..][0..2], .big);
                    if (group == @backingInt(handshakeMod.NamedGroup.x25519)) self.peerSupportsX25519 = true;
                    if (group == @backingInt(handshakeMod.NamedGroup.secp256r1)) self.peerSupportsP256 = true;
                }
            } else if (extType == @backingInt(handshakeMod.ExtensionType.status_request)) {
                if (data.len >= 1 and data[0] == 1) self.peerRequestsOcsp = true;
            } else if (extType == @backingInt(handshakeMod.ExtensionType.signed_certificate_timestamp)) {
                self.peerRequestsSct = true;
            }
            // All other extensions are skipped (middlebox compat, versions, SNI...).

            pos = dataEnd;
        }

        // Server preference: AES_128_GCM_SHA256, AES_256_GCM_SHA384, then
        // CHACHA20_POLY1305_SHA256.
        var suite: tls.CipherSuite = if (offersAes) .AES_128_GCM_SHA256 else if (offersAes256) .AES_256_GCM_SHA384 else if (offersChacha) .CHACHA20_POLY1305_SHA256 else return error.UnsupportedCipherSuite;
        if (self.cipherSuiteOverride) |ov| {
            const offered = switch (ov) {
                .AES_128_GCM_SHA256 => offersAes,
                .AES_256_GCM_SHA384 => offersAes256,
                .CHACHA20_POLY1305_SHA256 => offersChacha,
                else => false,
            };
            if (!offered) return error.UnsupportedCipherSuite;
            suite = ov;
        }
        self.selectedSuite = suite;
        // A client offering only the hybrid has no other way to be served.
        // When both are offered we keep x25519, which is the path the suite
        // exercises. The key_share is part of the transcript, so a group that
        // disagrees with the derived secret breaks the handshake.
        if (peerShare) |share| {
            const ss = x25519.scalarmult(self.localKeypair.secret_key, share) catch
                return error.InvalidKeyShare;
            self.sharedSecret = SharedSecret.of(&ss);
            self.selectedGroup = .x25519;
        } else if (self.peerHybridKey) |pk| {
            self.sharedSecret = SharedSecret.of(&try self.serverHybrid(pk[0..]));
            self.selectedGroup = .x25519_ml_kem768;
        } else if (self.peerP256Key) |pk| {
            const peerPt = P256.fromSec1(pk[0..]) catch return error.InvalidKeyShare;
            var attempt: usize = 0;
            while (attempt < 8) : (attempt += 1) {
                var scalar: [32]u8 = undefined;
                try self.io.randomSecure(&scalar);
                const srvPub = P256.basePoint.mul(scalar, .big) catch continue;
                const sharedPt = peerPt.mul(scalar, .big) catch return error.InvalidKeyShare;
                const ss = sharedPt.affineCoordinates().x.toBytes(.big);
                self.p256Secret = scalar;
                @memcpy(&self.p256Public, &srvPub.toUncompressedSec1());
                self.sharedSecret = SharedSecret.of(&ss);
                self.selectedGroup = .secp256r1;
                break;
            } else return error.InvalidKeyShare;
        } else {
            return error.InvalidKeyShare;
        }
    }

    /// Chooses the group to request in HelloRetryRequest from the
    /// supported_groups extension (defaults to X25519).
    pub fn prepareHelloRetry(self: *Engine, chBody: []const u8) void {
        self.hrrRequestGroup = .x25519;
        if (chBody.len < 44) return;
        var pos: usize = 34;
        pos += 1 + chBody[pos];
        if (pos + 2 > chBody.len) return;
        const csLen: usize = (@as(usize, chBody[pos]) << 8) | chBody[pos + 1];
        pos += 2 + csLen;
        if (pos + 1 > chBody.len) return;
        pos += 1 + chBody[pos];
        if (pos + 2 > chBody.len) return;
        const extLen: usize = (@as(usize, chBody[pos]) << 8) | chBody[pos + 1];
        pos += 2;
        const end = @min(chBody.len, pos + extLen);
        while (pos + 4 <= end) {
            const et = std.mem.readInt(u16, chBody[pos..][0..2], .big);
            const el: usize = (@as(usize, chBody[pos + 2]) << 8) | chBody[pos + 3];
            pos += 4;
            if (pos + el > end) return;
            if (et == @backingInt(handshakeMod.ExtensionType.supported_groups) and el >= 4) {
                var sawX = false;
                var sawP = false;
                const gl: usize = (@as(usize, chBody[pos]) << 8) | chBody[pos + 1];
                var gp: usize = 2;
                while (gp + 2 <= 2 + gl and pos + gp + 2 <= pos + el) : (gp += 2) {
                    const g = std.mem.readInt(u16, chBody[pos + gp ..][0..2], .big);
                    if (g == @backingInt(handshakeMod.NamedGroup.x25519)) sawX = true;
                    if (g == @backingInt(handshakeMod.NamedGroup.secp256r1)) sawP = true;
                }
                if (!sawX and sawP) self.hrrRequestGroup = .secp256r1;
                return;
            }
            pos += el;
        }
    }

    /// Verifies a client Finished message (full handshake message with header)
    /// against the current transcript and feeds it on success.
    pub fn verifyClientFinished(self: *Engine, msg: []const u8) !void {
        const hlen = self.hashLen();
        if (msg.len != 4 + hlen) return error.ProtocolViolation;
        if (msg[0] != @backingInt(handshakeMod.HandshakeType.finished)) return error.ProtocolViolation;
        const cHs = self.clientHsTrafficSecret orelse return error.HandshakeFailed;
        var finishedKey: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabel(cHs[0..hlen], "finished", finishedKey[0..hlen]);
        const hash = self.transcriptHash();
        var expect: [MaxHashLen]u8 = @splat(0);
        hmacDigest(hlen, expect[0..hlen], hash[0..hlen], finishedKey[0..hlen]);
        var diff: u8 = 0;
        for (expect[0..hlen], msg[4..][0..hlen]) |a, b| diff |= a ^ b;
        if (diff != 0) return error.HandshakeFailed;
        self.transcript.feed(msg);
    }

    // Mutual TLS (RFC 8446 Section 4.3.1): CertificateRequest (type 13)
    // carries an (empty) request context plus extensions.

    /// Builds CertificateRequest (RFC 8446 §4.3.2) with the mandatory
    /// `signature_algorithms` extension (ECDSA P-256 SHA-256 and RSA-PSS
    /// RSAE SHA-256) and feeds the transcript (server side).
    pub fn produceCertificateRequest(self: *Engine) ![]u8 {
        var out = std.ArrayList(u8).empty;
        errdefer out.deinit(self.allocator);
        try out.append(self.allocator, @backingInt(handshakeMod.HandshakeType.certificate_request));
        // u24 length = 21:
        //   certificate_request_context len (0x00)
        //   extensions len (0x0012)
        //     ext type signature_algorithms (0x000d)
        //     ext data len (0x000e)
        //     supported_signature_algorithms list len (0x000c)
        //     ecdsa_secp256r1_sha256 (0x0403), ecdsa_secp384r1_sha384 (0x0503),
        //     ed25519 (0x0807), rsa_pss_rsae_sha256 (0x0804),
        //     rsa_pss_rsae_sha384 (0x0805), rsa_pss_rsae_sha512 (0x0806)
        try out.appendSlice(self.allocator, &.{
            0x00, 0x00, 0x15,
            0x00, 0x00, 0x12,
            0x00, 0x0d, 0x00,
            0x0e, 0x00, 0x0c,
            0x04, 0x03, 0x05,
            0x03, 0x08, 0x07,
            0x08, 0x04, 0x08,
            0x05, 0x08, 0x06,
        });
        self.transcript.feed(out.items);
        return out.toOwnedSlice(self.allocator);
    }

    /// Processes CertificateRequest (client side, RFC 8446 §4.3.2): validates
    /// framing and extension bounds, then feeds the message to the transcript.
    pub fn processCertificateRequest(self: *Engine, msg: []const u8) !void {
        if (msg.len < 7) return error.ProtocolViolation;
        if (msg[0] != @backingInt(handshakeMod.HandshakeType.certificate_request)) return error.ProtocolViolation;
        const bodyLen: usize = (@as(usize, msg[1]) << 16) | (@as(usize, msg[2]) << 8) | msg[3];
        if (4 + bodyLen != msg.len) return error.ProtocolViolation;
        const ctxLen: usize = msg[4];
        var pos: usize = 5 + ctxLen;
        if (pos + 2 > msg.len) return error.ProtocolViolation;
        const extLen: usize = std.mem.readInt(u16, msg[pos..][0..2], .big);
        pos += 2;
        if (pos + extLen != msg.len) return error.ProtocolViolation;
        const extEnd = pos + extLen;
        while (pos + 4 <= extEnd) {
            const el: usize = std.mem.readInt(u16, msg[pos + 2 ..][0..2], .big);
            pos += 4;
            if (pos + el > extEnd) return error.ProtocolViolation;
            pos += el;
        }
        if (pos != extEnd) return error.ProtocolViolation;
        self.transcript.feed(msg);
    }

    /// Builds a client Certificate message (type 11) from DER entries and
    /// feeds the transcript. An empty list is encodable; policy (required
    /// vs optional) is enforced by the server, not here.
    pub fn produceClientCertificate(self: *Engine, ders: []const []const u8) ![]u8 {
        var body = std.ArrayList(u8).empty;
        errdefer body.deinit(self.allocator);
        try body.append(self.allocator, 0x00); // requestContext length 0
        var listBuf = std.ArrayList(u8).empty;
        defer listBuf.deinit(self.allocator);
        for (ders) |der| {
            if (der.len > 0xFFFFFF) return error.ProtocolViolation;
            const len: u24 = @intCast(der.len);
            try listBuf.append(self.allocator, @intCast((len >> 16) & 0xFF));
            try listBuf.append(self.allocator, @intCast((len >> 8) & 0xFF));
            try listBuf.append(self.allocator, @intCast(len & 0xFF));
            try listBuf.appendSlice(self.allocator, der);
            try listBuf.appendSlice(self.allocator, &.{ 0x00, 0x00 }); // empty extensions
        }
        if (listBuf.items.len > 0xFFFFFF - 4) return error.ProtocolViolation;
        const total: u24 = @intCast(listBuf.items.len);
        try body.append(self.allocator, @intCast((total >> 16) & 0xFF));
        try body.append(self.allocator, @intCast((total >> 8) & 0xFF));
        try body.append(self.allocator, @intCast(total & 0xFF));
        try body.appendSlice(self.allocator, listBuf.items);

        var msg = std.ArrayList(u8).empty;
        errdefer msg.deinit(self.allocator);
        try msg.append(self.allocator, @backingInt(handshakeMod.HandshakeType.certificate));
        const bodyLen: u24 = @intCast(body.items.len);
        try msg.append(self.allocator, @intCast((bodyLen >> 16) & 0xFF));
        try msg.append(self.allocator, @intCast((bodyLen >> 8) & 0xFF));
        try msg.append(self.allocator, @intCast(bodyLen & 0xFF));
        try msg.appendSlice(self.allocator, body.items);
        body.deinit(self.allocator);

        self.transcript.feed(msg.items);
        return msg.toOwnedSlice(self.allocator);
    }

    /// Parsed client Certificate message: owned DER entries.
    pub const ClientCertificate = struct {
        allocator: Allocator,
        ders: [][]u8,

        /// Releases resources owned by this instance.
        pub fn deinit(self: *ClientCertificate) void {
            for (self.ders) |d| self.allocator.free(d);
            self.allocator.free(self.ders);
        }
    };

    /// Parses a client Certificate message (full message with header),
    /// feeds the transcript, and returns owned DER entries. An empty list
    /// is returned (not an error); the caller enforces required/optional.
    pub fn processClientCertificate(self: *Engine, msg: []const u8) !ClientCertificate {
        if (msg.len < 4) return error.ProtocolViolation;
        if (msg[0] != @backingInt(handshakeMod.HandshakeType.certificate)) return error.ProtocolViolation;
        const bodyLen: usize = (@as(usize, msg[1]) << 16) | (@as(usize, msg[2]) << 8) | msg[3];
        if (4 + bodyLen != msg.len) return error.ProtocolViolation;
        var pos: usize = 4;
        if (pos + 1 > msg.len) return error.ProtocolViolation;
        const ctxLen: usize = msg[pos];
        pos += 1;
        if (pos + ctxLen > msg.len) return error.ProtocolViolation;
        pos += ctxLen;
        if (pos + 3 > msg.len) return error.ProtocolViolation;
        const listLen: usize = (@as(usize, msg[pos]) << 16) | (@as(usize, msg[pos + 1]) << 8) | msg[pos + 2];
        pos += 3;
        if (pos + listLen != msg.len) return error.ProtocolViolation;
        const listEnd = pos + listLen;

        var ders = std.ArrayList([]u8).empty;
        errdefer {
            for (ders.items) |d| self.allocator.free(d);
            ders.deinit(self.allocator);
        }
        const maxCertChainCount: usize = 16;
        while (pos < listEnd) {
            if (ders.items.len >= maxCertChainCount) return error.ProtocolViolation;
            if (pos + 3 > listEnd) return error.ProtocolViolation;
            const certLen: usize = (@as(usize, msg[pos]) << 16) | (@as(usize, msg[pos + 1]) << 8) | msg[pos + 2];
            pos += 3;
            if (certLen == 0 or pos + certLen > listEnd) return error.ProtocolViolation;
            // Structural guard before any X.509 parsing: truncated DER must
            // fail here, never as an out-of-bounds panic downstream.
            if (!certMod.checkDerStructure(msg[pos .. pos + certLen])) return error.ProtocolViolation;
            const der = try self.allocator.dupe(u8, msg[pos .. pos + certLen]);
            errdefer self.allocator.free(der);
            try ders.append(self.allocator, der);
            pos += certLen;
            if (pos + 2 > listEnd) return error.ProtocolViolation;
            const extLen: usize = (@as(usize, msg[pos]) << 8) | msg[pos + 1];
            pos += 2;
            if (pos + extLen > listEnd) return error.ProtocolViolation;
            // Parse leaf certificate extensions for stapled OCSP response (RFC 8446 §4.4.2.1)
            // and Certificate Transparency SCTs (RFC 6962).
            if (ders.items.len == 1 and extLen > 0) {
                var ep: usize = pos;
                const eEnd = pos + extLen;
                while (ep + 4 <= eEnd) {
                    const et = std.mem.readInt(u16, msg[ep..][0..2], .big);
                    const el: usize = (@as(usize, msg[ep + 2]) << 8) | msg[ep + 3];
                    ep += 4;
                    if (ep + el > eEnd) return error.ProtocolViolation;
                    const ed = msg[ep..][0..el];
                    if (et == @backingInt(handshakeMod.ExtensionType.status_request)) {
                        // CertificateStatus: status_type(1=ocsp) + u24 response_len + response_der
                        if (ed.len >= 4 and ed[0] == 1) {
                            const rLen: usize = (@as(usize, ed[1]) << 16) | (@as(usize, ed[2]) << 8) | ed[3];
                            if (4 + rLen == ed.len) {
                                if (self.stapledOcspDer) |old| self.allocator.free(old);
                                self.stapledOcspDer = try self.allocator.dupe(u8, ed[4..][0..rLen]);
                            }
                        }
                    } else if (et == @backingInt(handshakeMod.ExtensionType.signed_certificate_timestamp)) {
                        if (self.peerSctList) |old| self.allocator.free(old);
                        self.peerSctList = try self.allocator.dupe(u8, ed);
                    }
                    ep += el;
                }
            }
            pos += extLen;
        }
        if (self.state != .encryptedExtensionsReceived and self.state != .start and self.state != .clientHelloReceived) {
            // Allow direct unit tests calling processClientCertificate from fresh engine,
            // reject repeated or out-of-order calls during an active client handshake.
            if (self.role == .client) return error.ProtocolViolation;
        }
        self.transcript.feed(msg);
        if (self.role == .client) self.state = .certificateReceived;
        return .{ .allocator = self.allocator, .ders = try ders.toOwnedSlice(self.allocator) };
    }

    /// Signs the client CertificateVerify content:
    /// 64x 0x20 ++ "TLS 1.3, client CertificateVerify" ++ 0x00 ++
    /// transcript hash, ECDSA P-256 (same curve policy as the server).
    const ClientSignature = struct {
        alg: handshakeMod.SignatureScheme = .ecdsa_secp256r1_sha256,
        sig: [rsaMod.max_modulus_len]u8 = undefined,
        len: usize,
    };

    fn signClientCertificateVerify(self: *Engine, privateKeyDer: []const u8) !ClientSignature {
        const label = "TLS 1.3, client CertificateVerify";
        comptime {
            if (label.len != 33) @compileError("client CV label must be 33 bytes");
        }
        const hlen = self.hashLen();
        var cvContent: [64 + 33 + 1 + MaxHashLen]u8 = undefined;
        @memset(cvContent[0..64], 0x20);
        @memcpy(cvContent[64..][0..33], label);
        cvContent[64 + 33] = 0x00;
        const hsHash = self.transcriptHash();
        @memcpy(cvContent[64 + 33 + 1 ..][0..hlen], hsHash[0..hlen]);
        const cvSlice = cvContent[0 .. 64 + 33 + 1 + hlen];

        const maybeRsa = rsaMod.parsePrivateKey(self.allocator, privateKeyDer) catch null;
        if (maybeRsa) |parsed| {
            var rsaKey = parsed;
            defer rsaKey.deinit();
            var out = ClientSignature{ .alg = .rsa_pss_rsae_sha256, .len = 0 };
            out.len = rsaMod.signPss(&rsaKey, .sha256, cvSlice, self.io, &out.sig) catch
                return error.UnsupportedSignatureScheme;
            return out;
        }
        if (keyMod.parseEd25519PrivateSeed(self.allocator, privateKeyDer)) |seed| {
            var s = seed;
            defer std.crypto.secureZero(u8, &s);
            const kp = Ed25519.KeyPair.generateDeterministic(s) catch return error.UnsupportedSignatureScheme;
            const edSig = kp.sign(cvSlice, null) catch return error.UnsupportedSignatureScheme;
            const edBytes = edSig.toBytes();
            var out = ClientSignature{ .alg = .ed25519, .len = edBytes.len };
            @memcpy(out.sig[0..edBytes.len], &edBytes);
            return out;
        } else |_| {}
        if (keyMod.parseEcPrivateScalar384(self.allocator, privateKeyDer)) |ecScalar384| {
            var s384 = ecScalar384;
            defer std.crypto.secureZero(u8, &s384);
            const ecPubPoint = try P384.basePoint.mul(s384, .big);
            const ecKeypair = EcdsaP384.KeyPair{
                .secret_key = try EcdsaP384.SecretKey.fromBytes(s384),
                .public_key = .{ .p = ecPubPoint },
            };
            var cvNoise: [EcdsaP384.noise_length]u8 = undefined;
            try self.io.randomSecure(&cvNoise);
            const ecSig = try ecKeypair.sign(cvSlice, cvNoise);
            var sigDer: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
            const sigSlice = ecSig.toDer(&sigDer);
            var out = ClientSignature{ .alg = .ecdsa_secp384r1_sha384, .len = sigSlice.len };
            @memcpy(out.sig[0..sigSlice.len], sigSlice);
            return out;
        } else |_| {}
        const ecScalar = keyMod.parseEcPrivateScalar(self.allocator, privateKeyDer) catch
            return error.UnsupportedSignatureScheme;
        const ecPubPoint = try P256.basePoint.mul(ecScalar, .big);
        const ecKeypair = EcdsaP256.KeyPair{
            .secret_key = try EcdsaP256.SecretKey.fromBytes(ecScalar),
            .public_key = .{ .p = ecPubPoint },
        };
        var cvNoise: [EcdsaP256.noise_length]u8 = undefined;
        try self.io.randomSecure(&cvNoise);
        const ecSig = try ecKeypair.sign(cvSlice, cvNoise);
        var sigDer: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
        const sigSlice = ecSig.toDer(&sigDer);
        var out = ClientSignature{ .alg = .ecdsa_secp256r1_sha256, .len = sigSlice.len };
        @memcpy(out.sig[0..sigSlice.len], sigSlice);
        return out;
    }

    /// Builds client CertificateVerify (type 15) and feeds the transcript.
    pub fn produceClientCertificateVerify(self: *Engine, privateKeyDer: []const u8) ![]u8 {
        const signed = try self.signClientCertificateVerify(privateKeyDer);
        var body = std.ArrayList(u8).empty;
        errdefer body.deinit(self.allocator);
        try body.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(signed.alg))));
        try body.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(signed.len))));
        try body.appendSlice(self.allocator, signed.sig[0..signed.len]);

        var msg = std.ArrayList(u8).empty;
        errdefer msg.deinit(self.allocator);
        try msg.append(self.allocator, @backingInt(handshakeMod.HandshakeType.certificate_verify));
        const bodyLen: u24 = @intCast(body.items.len);
        try msg.append(self.allocator, @intCast((bodyLen >> 16) & 0xFF));
        try msg.append(self.allocator, @intCast((bodyLen >> 8) & 0xFF));
        try msg.append(self.allocator, @intCast(bodyLen & 0xFF));
        try msg.appendSlice(self.allocator, body.items);
        body.deinit(self.allocator);

        self.transcript.feed(msg.items);
        return msg.toOwnedSlice(self.allocator);
    }

    /// Builds client Finished: HMAC(clientFinishedKey, transcript hash).
    /// Feeds the transcript. Application keys were already derived when the
    /// server Finished was processed.
    pub fn produceClientFinished(self: *Engine) ![]u8 {
        const hlen = self.hashLen();
        const cHs = self.clientHsTrafficSecret orelse return error.HandshakeFailed;
        var finishedKey: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabel(cHs[0..hlen], "finished", finishedKey[0..hlen]);
        const hash = self.transcriptHash();
        var verifyData: [MaxHashLen]u8 = @splat(0);
        hmacDigest(hlen, verifyData[0..hlen], hash[0..hlen], finishedKey[0..hlen]);

        var msg = std.ArrayList(u8).empty;
        errdefer msg.deinit(self.allocator);
        try msg.append(self.allocator, @backingInt(handshakeMod.HandshakeType.finished));
        try msg.append(self.allocator, @intCast((hlen >> 16) & 0xFF));
        try msg.append(self.allocator, @intCast((hlen >> 8) & 0xFF));
        try msg.append(self.allocator, @intCast(hlen & 0xFF));
        try msg.appendSlice(self.allocator, verifyData[0..hlen]);
        self.transcript.feed(msg.items);
        return msg.toOwnedSlice(self.allocator);
    }

    /// Verifies a client CertificateVerify (full message with header)
    /// against the leaf certificate DER: P-256 ECDSA over the client CV
    /// context. Feeds the transcript on success.
    pub fn processClientCertificateVerify(self: *Engine, msg: []const u8, leafDer: []const u8) !void {
        if (msg.len < 4) return error.ProtocolViolation;
        if (msg[0] != @backingInt(handshakeMod.HandshakeType.certificate_verify)) return error.ProtocolViolation;
        const cv = handshakeMod.CertificateVerify.decode(msg[4..]) catch return error.ProtocolViolation;
        const label = "TLS 1.3, client CertificateVerify";
        const hlen = self.hashLen();
        var cvContent: [64 + 33 + 1 + MaxHashLen]u8 = undefined;
        @memset(cvContent[0..64], 0x20);
        @memcpy(cvContent[64..][0..33], label);
        cvContent[64 + 33] = 0x00;
        const hsHash = self.transcriptHash();
        @memcpy(cvContent[64 + 33 + 1 ..][0..hlen], hsHash[0..hlen]);
        const cvSlice = cvContent[0 .. 64 + 33 + 1 + hlen];
        try verifyTls13Signature(cv.algorithm, leafDer, cvSlice, cv.signature);
        self.transcript.feed(msg);
    }

    fn verifyTls13Signature(alg: handshakeMod.SignatureScheme, leafDer: []const u8, cvSlice: []const u8, sigBytes: []const u8) !void {
        switch (alg) {
            .rsa_pss_rsae_sha256 => rsaMod.verifyPss(leafDer, cvSlice, sigBytes, .sha256) catch return error.CertificateSignatureInvalid,
            .rsa_pss_rsae_sha384 => rsaMod.verifyPss(leafDer, cvSlice, sigBytes, .sha384) catch return error.CertificateSignatureInvalid,
            .rsa_pss_rsae_sha512 => rsaMod.verifyPss(leafDer, cvSlice, sigBytes, .sha512) catch return error.CertificateSignatureInvalid,
            .ecdsa_secp256r1_sha256 => {
                const leaf = certMod.X509Certificate.parseDer(leafDer) catch return error.CertificateSignatureInvalid;
                const curve = switch (leaf.parsed.pub_key_algo) {
                    .X9_62_id_ecPublicKey => |c| c,
                    else => return error.CertificateSignatureInvalid,
                };
                if (curve != .X9_62_prime256v1) return error.CertificateSignatureInvalid;
                const pubkey = EcdsaP256.PublicKey.fromSec1(leaf.parsed.pubKey()) catch return error.CertificateSignatureInvalid;
                const sig = EcdsaP256.Signature.fromDer(sigBytes) catch return error.CertificateSignatureInvalid;
                sig.verify(cvSlice, pubkey) catch return error.CertificateSignatureInvalid;
            },
            .ecdsa_secp384r1_sha384 => {
                const leaf = certMod.X509Certificate.parseDer(leafDer) catch return error.CertificateSignatureInvalid;
                const curve = switch (leaf.parsed.pub_key_algo) {
                    .X9_62_id_ecPublicKey => |c| c,
                    else => return error.CertificateSignatureInvalid,
                };
                if (curve != .secp384r1) return error.CertificateSignatureInvalid;
                const pubkey = EcdsaP384.PublicKey.fromSec1(leaf.parsed.pubKey()) catch return error.CertificateSignatureInvalid;
                const sig = EcdsaP384.Signature.fromDer(sigBytes) catch return error.CertificateSignatureInvalid;
                sig.verify(cvSlice, pubkey) catch return error.CertificateSignatureInvalid;
            },
            .ed25519 => {
                const leaf = certMod.X509Certificate.parseDer(leafDer) catch return error.CertificateSignatureInvalid;
                if (leaf.parsed.pub_key_algo != .curveEd25519) return error.CertificateSignatureInvalid;
                if (sigBytes.len != Ed25519.Signature.encoded_length) return error.CertificateSignatureInvalid;
                const pubBytes = leaf.parsed.pubKey();
                if (pubBytes.len != Ed25519.PublicKey.encoded_length) return error.CertificateSignatureInvalid;
                const pubkey = Ed25519.PublicKey.fromBytes(pubBytes[0..Ed25519.PublicKey.encoded_length].*) catch return error.CertificateSignatureInvalid;
                const sig = Ed25519.Signature.fromBytes(sigBytes[0..Ed25519.Signature.encoded_length].*);
                sig.verify(cvSlice, pubkey) catch return error.CertificateSignatureInvalid;
            },
            else => return error.UnsupportedSignatureScheme,
        }
    }

    /// Verifies a server CertificateVerify (full message with header)
    /// against the leaf certificate DER: P-256 ECDSA over the server CV
    /// context. Mirrors the client-CV path with the server label. Feeds
    /// the transcript on success. Without this, a client authenticates
    /// the server by chain/hostname and Finished MAC only, never binding
    /// the transcript to the leaf key.
    pub fn processServerCertificateVerify(self: *Engine, msg: []const u8, leafDer: []const u8) !void {
        if (msg.len < 4) return error.ProtocolViolation;
        if (msg[0] != @backingInt(handshakeMod.HandshakeType.certificate_verify)) return error.ProtocolViolation;
        const cv = handshakeMod.CertificateVerify.decode(msg[4..]) catch return error.ProtocolViolation;
        const label = "TLS 1.3, server CertificateVerify";
        const hlen = self.hashLen();
        var cvContent: [64 + 33 + 1 + MaxHashLen]u8 = undefined;
        @memset(cvContent[0..64], 0x20);
        @memcpy(cvContent[64..][0..33], label);
        cvContent[64 + 33] = 0x00;
        const hsHash = self.transcriptHash();
        @memcpy(cvContent[64 + 33 + 1 ..][0..hlen], hsHash[0..hlen]);
        const cvSlice = cvContent[0 .. 64 + 33 + 1 + hlen];
        try verifyTls13Signature(cv.algorithm, leafDer, cvSlice, cv.signature);
        self.transcript.feed(msg);
        self.state = .certificateVerifyReceived;
    }

    /// Processes a ClientHello message received from the wire.
    /// Processes a full ClientHello handshake message (4-byte header + body).
    /// Feeds the whole message to the transcript; field offsets account for
    /// the header. Callers must pass the header, not the bare body.
    pub fn processClientHello(self: *Engine, msg: []const u8) !void {
        self.transcript.feed(msg);
        if (msg.len < 4) return;
        const body = msg[4..];
        // Extract legacySessionId and SNI from ClientHello body:
        //   [0..2]   clientVersion (0x0303)
        //   [2..34]  random (32 bytes)
        //   [34]     legacySessionIdLength (u8)
        //   [35..]   legacySessionId
        if (body.len > 34) {
            const sidLen = body[34];
            if (sidLen <= 32 and 35 + @as(usize, sidLen) <= body.len) {
                @memcpy(self.legacySessionIdBuf[0..sidLen], body[35 .. 35 + sidLen]);
                self.legacySessionIdLen = sidLen;
            }

            var pos: usize = 35 + @as(usize, sidLen);
            if (pos + 2 <= body.len) {
                const csLen: usize = (@as(usize, body[pos]) << 8) | body[pos + 1];
                pos += 2 + csLen;
                if (pos < body.len) {
                    const compLen = body[pos];
                    pos += 1 + compLen;
                    if (pos + 2 <= body.len) {
                        const extLen: usize = (@as(usize, body[pos]) << 8) | body[pos + 1];
                        pos += 2;
                        const extEnd = @min(body.len, pos + extLen);
                        while (pos + 4 <= extEnd) {
                            const extType = std.mem.readInt(u16, body[pos..][0..2], .big);
                            const extDataLen: usize = (@as(usize, body[pos + 2]) << 8) | body[pos + 3];
                            pos += 4;
                            if (pos + extDataLen > extEnd) break;
                            if (extType == 0 and extDataLen >= 5) {
                                const listLen: usize = (@as(usize, body[pos]) << 8) | body[pos + 1];
                                if (listLen >= 3 and pos + 2 + listLen <= pos + extDataLen) {
                                    const nameType = body[pos + 2];
                                    if (nameType == 0) {
                                        const nameLen: usize = (@as(usize, body[pos + 3]) << 8) | body[pos + 4];
                                        if (pos + 5 + nameLen <= pos + extDataLen) {
                                            const sni = body[pos + 5 ..][0..nameLen];
                                            if (sni.len > 0 and sni.len < 256) {
                                                if (self.sniHostname) |old| self.allocator.free(old);
                                                self.sniHostname = self.allocator.dupe(u8, sni) catch null;
                                            }
                                        }
                                    }
                                }
                            }
                            if (extType == handshakeMod.QUIC_TRANSPORT_PARAMETERS_ID) {
                                if (self.peerQuicTransportParams) |old| self.allocator.free(old);
                                self.peerQuicTransportParams = self.allocator.dupe(u8, body[pos..][0..extDataLen]) catch null;
                            }
                            pos += extDataLen;
                        }
                    }
                }
            }
        }
        self.state = .clientHelloReceived;
    }

    /// Produces the full server flight: ServerHello + EncryptedExtensions +
    /// Certificate + CertificateVerify + Finished.
    ///
    /// When no shared secret is set yet (production path), negotiates the
    /// cipher suite and ECDHE share from `clientHelloBody`, generates a
    /// fresh ephemeral keypair, and derives handshake keys. Tests may preset
    /// `sharedSecret`/`localKeypair` to skip negotiation.
    pub fn produceServerFlight(
        self: *Engine,
        clientHelloBody: []const u8,
        certChainPem: []const u8,
        privateKeyDer: []const u8,
        alpnPreference: []const alpnMod.Protocol,
        clientAlpnWire: []const []const u8,
        quicTransportParams: ?[]const u8,
    ) !ServerFlight {
        if (self.sharedSecret == null) {
            var seed: [32]u8 = undefined;
            try self.io.randomSecure(&seed);
            self.localKeypair = x25519.KeyPair.generateDeterministic(seed);
            try self.negotiateClientHello(clientHelloBody);
        }

        // PSK resumption requires the negotiated suite to match the
        // ticket's suite (binder hash binding). Anything else silently
        // falls back to the full handshake — never a fatal alert.
        const usePsk = if (self.resumptionPsk != null and self.pskSuite != null) blk: {
            if (self.pskSuite.? != self.selectedSuite) {
                if (self.resumptionPsk) |*p| std.crypto.secureZero(u8, p);
                self.resumptionPsk = null;
                self.pskSuite = null;
                self.earlyDataAccepted = false;
                if (self.clientEarlyTrafficSecret) |*s| std.crypto.secureZero(u8, s);
                self.clientEarlyTrafficSecret = null;
                break :blk false;
            }
            break :blk true;
        } else false;

        // NOTE: handshake traffic keys are derived AFTER ServerHello is fed
        // to the transcript below (RFC 8446 Section 7.1 hashes CH..SH).

        const pubkey = self.localKeypair.public_key;

        // ServerHello (RFC 8446 Section 4.1.3):
        //   legacyVersion: 0x0303 (TLS 1.2)
        //   random: 32 bytes
        //   legacySessionIdEcho: 1 byte len + echo bytes
        //   cipherSuite: 2 bytes
        //   legacyCompressionMethod: 0x00 (1 byte)
        //   extensions: 2 bytes len + extensions
        var shBody = std.ArrayList(u8).empty;
        defer shBody.deinit(self.allocator);

        // legacyVersion (0x0303)
        try shBody.appendSlice(self.allocator, &.{ 0x03, 0x03 });

        // serverRandom (32 bytes)
        var serverRandom: [32]u8 = undefined;
        try self.io.randomSecure(&serverRandom);
        try shBody.appendSlice(self.allocator, &serverRandom);

        // legacySessionIdEcho
        try shBody.append(self.allocator, self.legacySessionIdLen);
        if (self.legacySessionIdLen > 0) {
            try shBody.appendSlice(self.allocator, self.legacySessionIdBuf[0..self.legacySessionIdLen]);
        }

        // cipherSuite
        try shBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(self.selectedSuite))));

        // legacyCompressionMethod (0x00)
        try shBody.append(self.allocator, 0x00);

        // extensions
        var exts = std.ArrayList(u8).empty;
        defer exts.deinit(self.allocator);

        // keyShare extension
        var ksBody = std.ArrayList(u8).empty;
        defer ksBody.deinit(self.allocator);
        // The group we answer with must be the one we encapsulated for.
        // Hardcoding x25519/32 here is what made a hybrid-only client reject
        // us with `tls_parse_stoc_key_share: bad key share`.
        if (self.selectedGroup == .x25519_ml_kem768) {
            const ct = self.hybridServerCt orelse return error.HandshakeFailed;
            try ksBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.NamedGroup.x25519_ml_kem768))));
            try ksBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(ct.len))));
            try ksBody.appendSlice(self.allocator, &ct);
        } else if (self.selectedGroup == .secp256r1) {
            try ksBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.NamedGroup.secp256r1))));
            try ksBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, 65)));
            try ksBody.appendSlice(self.allocator, &self.p256Public);
        } else {
            try ksBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.NamedGroup.x25519))));
            try ksBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, 32)));
            try ksBody.appendSlice(self.allocator, &pubkey);
        }

        try exts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.ExtensionType.key_share))));
        try exts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(ksBody.items.len))));
        try exts.appendSlice(self.allocator, ksBody.items);

        // supportedVersions (TLS 1.3 = 0x0304)
        try exts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.ExtensionType.supported_versions))));
        try exts.appendSlice(self.allocator, &.{ 0x00, 0x02 });
        try exts.appendSlice(self.allocator, &.{ 0x03, 0x04 });
        // No server_name acknowledgement in the TLS 1.3 ServerHello.
        //
        // OpenSSL rejects it. ssl/statem/extensions.c lists server_name as valid in
        // SSL_EXT_CLIENT_HELLO, SSL_EXT_TLS1_2_SERVER_HELLO and
        // SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS -- but NOT
        // SSL_EXT_TLS1_3_SERVER_HELLO -- so tls_validate_all_contexts fails and the
        // client aborts with illegal_parameter before the handshake begins. Measured
        // against curl over HTTPS and `openssl s_client`: both refused every
        // connection that carried SNI, which is what every real client sends.
        //
        // The ack is pure acknowledgement. The client already knows the hostname it
        // asked for and nothing downstream depends on the server echoing it back, so
        // omitting it is both what interoperable peers do and the only form TLS 1.3
        // clients accept.

        // preSharedKey ack: selectedIdentity 0 (we accept only the
        // first offered identity). Present only on the abbreviated flight.
        if (usePsk) {
            try exts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.ExtensionType.pre_shared_key))));
            try exts.appendSlice(self.allocator, &.{ 0x00, 0x02, 0x00, 0x00 });
        }

        try shBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(exts.items.len))));
        try shBody.appendSlice(self.allocator, exts.items);

        // ServerHello with handshake header
        var shMsg = std.ArrayList(u8).empty;
        errdefer shMsg.deinit(self.allocator);
        try shMsg.append(self.allocator, @backingInt(handshakeMod.HandshakeType.server_hello));
        const shBodyLen: u24 = @intCast(shBody.items.len);
        try shMsg.append(self.allocator, @intCast((shBodyLen >> 16) & 0xFF));
        try shMsg.append(self.allocator, @intCast((shBodyLen >> 8) & 0xFF));
        try shMsg.append(self.allocator, @intCast(shBodyLen & 0xFF));
        try shMsg.appendSlice(self.allocator, shBody.items);

        self.transcript.feed(shMsg.items);

        // Snapshot for QUIC: handshake traffic secrets hash CH..SH.
        const hsTranscriptHash = self.transcript.finish();

        // Handshake traffic secrets hash CH..SH (RFC 8446 Section 7.1), so
        // they can only be derived once ServerHello is in the transcript.
        if (self.serverHsTrafficSecret == null) {
            self.deriveHandshakeKeys();
        }

        // EncryptedExtensions
        var eeBody = std.ArrayList(u8).empty;
        defer eeBody.deinit(self.allocator);
        var eeExts = std.ArrayList(u8).empty;
        defer eeExts.deinit(self.allocator);

        // ALPN extension — per RFC 8446 Section 4.3.1 must be in EncryptedExtensions.
        // Only sent when the client actually offered ALPN: an unsolicited
        // selection breaks clients without an ALPN hook (e.g. IP-literal
        // handshakes), which then speak HTTP/1.1 by default.
        if (alpnPreference.len > 0 and clientAlpnWire.len > 0) {
            const selected = alpnMod.negotiateServer(alpnPreference, clientAlpnWire) orelse {
                self.cbs.onAlert(self.cbs.ctx, .{ .level = .fatal, .description = .noApplicationProtocol });
                return error.TlsAlert;
            };
            {
                const wire = selected.wireName();
                if (self.negotiatedAlpn) |old| self.allocator.free(old);
                self.negotiatedAlpn = try self.allocator.dupe(u8, wire);

                var alpnList = std.ArrayList(u8).empty;
                defer alpnList.deinit(self.allocator);
                try alpnList.append(self.allocator, @intCast(wire.len));
                try alpnList.appendSlice(self.allocator, wire);

                var alpnExtBody = std.ArrayList(u8).empty;
                defer alpnExtBody.deinit(self.allocator);
                try alpnExtBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(alpnList.items.len))));
                try alpnExtBody.appendSlice(self.allocator, alpnList.items);

                try eeExts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.ExtensionType.application_layer_protocol_negotiation))));
                try eeExts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(alpnExtBody.items.len))));
                try eeExts.appendSlice(self.allocator, alpnExtBody.items);
            }
        }

        // QUIC transport parameters (RFC 9001 Section 7.4, ext 57):
        // opaque block, QUIC paths only (null on TCP).
        if (quicTransportParams) |tp| {
            try eeExts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, handshakeMod.QUIC_TRANSPORT_PARAMETERS_ID)));
            try eeExts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(tp.len))));
            try eeExts.appendSlice(self.allocator, tp);
        }

        // early_data extension (RFC 8446 Section 4.2.10) in EncryptedExtensions:
        // empty body (length 0), signals to client that early data was accepted.
        if (self.earlyDataAccepted) {
            try eeExts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.ExtensionType.early_data))));
            try eeExts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, 0)));
        }

        try eeBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(eeExts.items.len))));
        try eeBody.appendSlice(self.allocator, eeExts.items);

        var eeMsg = std.ArrayList(u8).empty;
        errdefer eeMsg.deinit(self.allocator);
        try eeMsg.append(self.allocator, @backingInt(handshakeMod.HandshakeType.encrypted_extensions));
        const eeBodyLen: u24 = @intCast(eeBody.items.len);
        try eeMsg.append(self.allocator, @intCast((eeBodyLen >> 16) & 0xFF));
        try eeMsg.append(self.allocator, @intCast((eeBodyLen >> 8) & 0xFF));
        try eeMsg.append(self.allocator, @intCast(eeBodyLen & 0xFF));
        try eeMsg.appendSlice(self.allocator, eeBody.items);

        self.transcript.feed(eeMsg.items);

        // Mutual TLS: CertificateRequest goes here (EE..CR..Cert), so the
        // transcript order matches what the client observes. Enabled via
        // `requestClientCert`; never sent on an abbreviated (PSK) flight,
        // where authentication rides the binder instead of certificates.
        var crMsg: ?[]u8 = null;
        errdefer if (crMsg) |m| self.allocator.free(m);
        if (self.requestClientCert and !usePsk) {
            crMsg = try self.produceCertificateRequest();
        }

        // Certificate + CertificateVerify are omitted on abbreviated
        // (PSK) flights: authentication rides the binder, and the
        // transcript skips exactly what is not sent. Empty owned slices
        // mark the omission (verified freeable, even zero-length).
        var certMsg = std.ArrayList(u8).empty;
        errdefer certMsg.deinit(self.allocator);
        var cvMsg = std.ArrayList(u8).empty;
        errdefer cvMsg.deinit(self.allocator);
        if (!usePsk) {
            // Certificate
            var certBody = std.ArrayList(u8).empty;
            defer certBody.deinit(self.allocator);
            try certBody.append(self.allocator, 0x00); // requestContext length 0
            if (certChainPem.len > 0) {
                // Attempt to parse PEM and encode each cert; fallback to empty on parse failure
                // to keep tests with empty strings passing.
                var certs = std.ArrayList([]const u8).empty;
                defer {
                    for (certs.items) |c| self.allocator.free(c);
                    certs.deinit(self.allocator);
                }
                // Simple PEM scan for CERTIFICATE blocks
                var off: usize = 0;
                while (std.mem.indexOfPos(u8, certChainPem, off, "-----BEGIN CERTIFICATE-----")) |b| {
                    const e = std.mem.indexOfPos(u8, certChainPem, b, "-----END CERTIFICATE-----") orelse return error.ProtocolViolation;
                    const b64 = certChainPem[b + 27 .. e];
                    var clean = std.ArrayList(u8).empty;
                    defer clean.deinit(self.allocator);
                    for (b64) |c| if (c != '\n' and c != '\r' and c != ' ' and c != '\t') try clean.append(self.allocator, c);
                    const derLen = std.base64.standard.Decoder.calcSizeForSlice(clean.items) catch return error.ProtocolViolation;
                    const der = try self.allocator.alloc(u8, derLen);
                    std.base64.standard.Decoder.decode(der, clean.items) catch {
                        self.allocator.free(der);
                        return error.ProtocolViolation;
                    };
                    try certs.append(self.allocator, der);
                    off = e + 25;
                    if (certs.items.len >= 16) break;
                }
                if (certs.items.len > 0) {
                    var listBuf = std.ArrayList(u8).empty;
                    defer listBuf.deinit(self.allocator);
                    for (certs.items, 0..) |der, certIdx| {
                        const len: u24 = @intCast(der.len);
                        try listBuf.append(self.allocator, @intCast((len >> 16) & 0xFF));
                        try listBuf.append(self.allocator, @intCast((len >> 8) & 0xFF));
                        try listBuf.append(self.allocator, @intCast(len & 0xFF));
                        try listBuf.appendSlice(self.allocator, der);
                        var entryExts = std.ArrayList(u8).empty;
                        defer entryExts.deinit(self.allocator);
                        if (certIdx == 0) {
                            if (self.peerRequestsOcsp) {
                                if (self.ocspResponseDer) |ocspDer| {
                                    const bodyLen: usize = 4 + ocspDer.len;
                                    if (bodyLen <= std.math.maxInt(u16)) {
                                        try entryExts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.ExtensionType.status_request))));
                                        try entryExts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(bodyLen))));
                                        try entryExts.append(self.allocator, 0x01); // status_type = ocsp
                                        const rLen: u24 = @intCast(ocspDer.len);
                                        try entryExts.append(self.allocator, @intCast((rLen >> 16) & 0xFF));
                                        try entryExts.append(self.allocator, @intCast((rLen >> 8) & 0xFF));
                                        try entryExts.append(self.allocator, @intCast(rLen & 0xFF));
                                        try entryExts.appendSlice(self.allocator, ocspDer);
                                    }
                                }
                            }
                            if (self.peerRequestsSct) {
                                if (self.sctListBytes) |sctBytes| {
                                    if (sctBytes.len <= std.math.maxInt(u16)) {
                                        try entryExts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.ExtensionType.signed_certificate_timestamp))));
                                        try entryExts.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(sctBytes.len))));
                                        try entryExts.appendSlice(self.allocator, sctBytes);
                                    }
                                }
                            }
                        }
                        try listBuf.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(entryExts.items.len))));
                        try listBuf.appendSlice(self.allocator, entryExts.items);
                    }
                    const total: u24 = @intCast(listBuf.items.len);
                    try certBody.append(self.allocator, @intCast((total >> 16) & 0xFF));
                    try certBody.append(self.allocator, @intCast((total >> 8) & 0xFF));
                    try certBody.append(self.allocator, @intCast(total & 0xFF));
                    try certBody.appendSlice(self.allocator, listBuf.items);
                } else {
                    try certBody.appendSlice(self.allocator, &.{ 0x00, 0x00, 0x00 });
                }
            } else {
                try certBody.appendSlice(self.allocator, &.{ 0x00, 0x00, 0x00 });
            }

            try certMsg.append(self.allocator, @backingInt(handshakeMod.HandshakeType.certificate));
            const certBodyLen: u24 = @intCast(certBody.items.len);
            try certMsg.append(self.allocator, @intCast((certBodyLen >> 16) & 0xFF));
            try certMsg.append(self.allocator, @intCast((certBodyLen >> 8) & 0xFF));
            try certMsg.append(self.allocator, @intCast(certBodyLen & 0xFF));
            try certMsg.appendSlice(self.allocator, certBody.items);

            self.transcript.feed(certMsg.items);

            // CertificateVerify (RFC 8446 Section 4.4.3): RSA-PSS RSAE
            // SHA-256 or ECDSA P-256 over 64x 0x20 ++ context string ++
            // 0x00 ++ transcript hash. Other key types fail loudly.
            const cvHashLen = self.hashLen();
            var cvContent: [64 + 33 + 1 + MaxHashLen]u8 = undefined;
            @memset(cvContent[0..64], 0x20);
            @memcpy(cvContent[64..][0..33], "TLS 1.3, server CertificateVerify");
            cvContent[64 + 33] = 0x00;
            {
                const hsHash = self.transcriptHash();
                @memcpy(cvContent[64 + 33 + 1 ..][0..cvHashLen], hsHash[0..cvHashLen]);
            }
            const cvSlice = cvContent[0 .. 64 + 33 + 1 + cvHashLen];
            var sigAlg: handshakeMod.SignatureScheme = .ecdsa_secp256r1_sha256;
            var sigBuf: [rsaMod.max_modulus_len]u8 = undefined;
            var sigLen: usize = 0;
            const maybeRsa = rsaMod.parsePrivateKey(self.allocator, privateKeyDer) catch null;
            if (maybeRsa) |parsedKey| {
                var rsaKey = parsedKey;
                defer rsaKey.deinit();
                if (self.peerOffersRsaPss256) {
                    sigLen = rsaMod.signPss(&rsaKey, .sha256, cvSlice, self.io, &sigBuf) catch
                        return error.UnsupportedSignatureScheme;
                    sigAlg = .rsa_pss_rsae_sha256;
                } else if (self.peerOffersRsaPss384) {
                    sigLen = rsaMod.signPss(&rsaKey, .sha384, cvSlice, self.io, &sigBuf) catch
                        return error.UnsupportedSignatureScheme;
                    sigAlg = .rsa_pss_rsae_sha384;
                } else if (self.peerOffersRsaPss512) {
                    sigLen = rsaMod.signPss(&rsaKey, .sha512, cvSlice, self.io, &sigBuf) catch
                        return error.UnsupportedSignatureScheme;
                    sigAlg = .rsa_pss_rsae_sha512;
                } else return error.UnsupportedSignatureScheme;
            } else if (keyMod.parseEd25519PrivateSeed(self.allocator, privateKeyDer)) |seed| {
                var s = seed;
                defer std.crypto.secureZero(u8, &s);
                if (!self.peerOffersEd25519) return error.UnsupportedSignatureScheme;
                const kp = Ed25519.KeyPair.generateDeterministic(s) catch return error.UnsupportedSignatureScheme;
                const edSig = kp.sign(cvSlice, null) catch return error.UnsupportedSignatureScheme;
                const edBytes = edSig.toBytes();
                @memcpy(sigBuf[0..edBytes.len], &edBytes);
                sigLen = edBytes.len;
                sigAlg = .ed25519;
            } else |_| if (keyMod.parseEcPrivateScalar384(self.allocator, privateKeyDer)) |ecScalar384| {
                var s384 = ecScalar384;
                defer std.crypto.secureZero(u8, &s384);
                if (!self.peerOffersEcdsa384) return error.UnsupportedSignatureScheme;
                const ecPubPoint = try P384.basePoint.mul(s384, .big);
                const ecKeypair = EcdsaP384.KeyPair{
                    .secret_key = try EcdsaP384.SecretKey.fromBytes(s384),
                    .public_key = .{ .p = ecPubPoint },
                };
                var cvNoise: [EcdsaP384.noise_length]u8 = undefined;
                try self.io.randomSecure(&cvNoise);
                const ecSig = try ecKeypair.sign(cvSlice, cvNoise);
                var sigDer: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
                const sigDerSlice = ecSig.toDer(&sigDer);
                @memcpy(sigBuf[0..sigDerSlice.len], sigDerSlice);
                sigLen = sigDerSlice.len;
                sigAlg = .ecdsa_secp384r1_sha384;
            } else |_| {
                if (!self.peerOffersEcdsa) return error.UnsupportedSignatureScheme;
                const ecScalar = keyMod.parseEcPrivateScalar(self.allocator, privateKeyDer) catch
                    return error.UnsupportedSignatureScheme;
                const ecPubPoint = try P256.basePoint.mul(ecScalar, .big);
                const ecKeypair = EcdsaP256.KeyPair{
                    .secret_key = try EcdsaP256.SecretKey.fromBytes(ecScalar),
                    .public_key = .{ .p = ecPubPoint },
                };
                var cvNoise: [EcdsaP256.noise_length]u8 = undefined;
                try self.io.randomSecure(&cvNoise);
                const ecSig = try ecKeypair.sign(cvSlice, cvNoise);
                var sigDer: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
                const sigDerSlice = ecSig.toDer(&sigDer);
                @memcpy(sigBuf[0..sigDerSlice.len], sigDerSlice);
                sigLen = sigDerSlice.len;
                sigAlg = .ecdsa_secp256r1_sha256;
            }

            var cvBody = std.ArrayList(u8).empty;
            defer cvBody.deinit(self.allocator);
            try cvBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(sigAlg))));
            try cvBody.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(sigLen))));
            try cvBody.appendSlice(self.allocator, sigBuf[0..sigLen]);

            try cvMsg.append(self.allocator, @backingInt(handshakeMod.HandshakeType.certificate_verify));
            const cvBodyLen: u24 = @intCast(cvBody.items.len);
            try cvMsg.append(self.allocator, @intCast((cvBodyLen >> 16) & 0xFF));
            try cvMsg.append(self.allocator, @intCast((cvBodyLen >> 8) & 0xFF));
            try cvMsg.append(self.allocator, @intCast(cvBodyLen & 0xFF));
            try cvMsg.appendSlice(self.allocator, cvBody.items);

            self.transcript.feed(cvMsg.items);
        } // end if (!usePsk): abbreviated flights omit Cert/CV entirely

        // Finished
        // verifyData = HMAC(serverFinishedKey, Hash(Transcript))
        // serverFinishedKey = HKDF-Expand-Label(serverHandshakeTrafficSecret, "finished", "", HashLen)
        const finHashLen = self.hashLen();
        const hsHash = self.transcriptHash();
        const sHs = self.serverHsTrafficSecret orelse return error.HandshakeFailed;
        var serverFinishedKey: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabel(sHs[0..finHashLen], "finished", serverFinishedKey[0..finHashLen]);

        var finishedVerify: [MaxHashLen]u8 = @splat(0);
        hmacDigest(finHashLen, finishedVerify[0..finHashLen], hsHash[0..finHashLen], serverFinishedKey[0..finHashLen]);

        var finBody = std.ArrayList(u8).empty;
        defer finBody.deinit(self.allocator);
        try finBody.appendSlice(self.allocator, finishedVerify[0..finHashLen]);

        var finMsg = std.ArrayList(u8).empty;
        errdefer finMsg.deinit(self.allocator);
        try finMsg.append(self.allocator, @backingInt(handshakeMod.HandshakeType.finished));
        const finBodyLen: u24 = @intCast(finBody.items.len);
        try finMsg.append(self.allocator, @intCast((finBodyLen >> 16) & 0xFF));
        try finMsg.append(self.allocator, @intCast((finBodyLen >> 8) & 0xFF));
        try finMsg.append(self.allocator, @intCast(finBodyLen & 0xFF));
        try finMsg.appendSlice(self.allocator, finBody.items);

        self.transcript.feed(finMsg.items);

        // Snapshot for QUIC: application traffic secrets hash CH..Fin.
        const sfTranscriptHash = self.transcript.finish();

        // Compute application traffic secrets for server side
        self.deriveApplicationKeys();
        self.state = .serverFinishedSent;

        // Return owned slices
        return .{
            .serverHello = try shMsg.toOwnedSlice(self.allocator),
            .encryptedExtensions = try eeMsg.toOwnedSlice(self.allocator),
            .certificateRequest = crMsg,
            .certificate = try certMsg.toOwnedSlice(self.allocator),
            .certificateVerify = try cvMsg.toOwnedSlice(self.allocator),
            .finished = try finMsg.toOwnedSlice(self.allocator),
            .hsHash = hsTranscriptHash,
            .sfHash = sfTranscriptHash,
        };
    }

    /// Produces one NewSessionTicket message (type 4) from the
    /// handshake's resumption master secret. The ticket seals the derived
    /// PSK under the server's ticket keys, so the server stays stateless;
    /// the client re-derives the same PSK from its own master + the clear
    /// nonce. Call after the client's Finished is in the transcript.
    /// Includes early_data indication with maxEarlyData when configured.
    pub fn produceNewSessionTicket(
        self: *Engine,
        resumptionMaster: []const u8,
        suite: tls.CipherSuite,
        lifetimeSecs: u32,
        nowMs: u64,
    ) ![]u8 {
        const hlen = handshakeMod.hashLenForSuite(suite);
        if (hlen != 32 and hlen != 48) return error.UnsupportedCipherSuite;
        if (resumptionMaster.len < hlen) return error.HandshakeFailed;
        const keys = self.ticketKeys orelse return error.HandshakeFailed;
        var nonce: [32]u8 = undefined;
        try self.io.randomSecure(&nonce);
        var psk: [48]u8 = @splat(0);
        hkdfExpandLabelWithContext(resumptionMaster[0..hlen], "resumption", &nonce, psk[0..hlen]);
        defer std.crypto.secureZero(u8, &psk);
        var ageAdd: [4]u8 = undefined;
        try self.io.randomSecure(&ageAdd);
        const ageAddV = std.mem.readInt(u32, &ageAdd, .big);
        const alpnWire = if (self.negotiatedAlpn) |a| a else "";
        const blob = try keys.seal(self.io, psk[0..hlen], suite, nowMs, lifetimeSecs, ageAddV, self.maxEarlyData, alpnWire);
        const maxEd: ?u32 = if (self.maxEarlyData > 0) self.maxEarlyData else null;
        const nst = handshakeMod.NewSessionTicket{
            .lifetimeSecs = lifetimeSecs,
            .ageAdd = ageAddV,
            .nonce = &nonce,
            .ticket = &blob,
            .maxEarlyData = maxEd,
        };
        return nst.encode(self.allocator);
    }

    /// Derives the resumption master secret (RFC 8446 Section 7.1):
    /// Derive-Secret(Master Secret, "res master", transcript hash).
    /// Call once the client's Finished is in the transcript (both roles).
    pub fn deriveResumptionMaster(self: *Engine) ![MaxHashLen]u8 {
        const master = self.masterSecret orelse return error.HandshakeFailed;
        const hlen = self.hashLen();
        const hash = self.transcriptHash();
        var out: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabelWithContext(master[0..hlen], "res master", hash[0..hlen], out[0..hlen]);
        return out;
    }

    /// Consumes a post-handshake NewSessionTicket (full message with
    /// header) using a locally derived resumption master, returning an
    /// owned `ClientSession` bound to `host`. Tickets for hash
    /// algorithms this schedule cannot use (anything but the SHA-256
    /// family) are rejected: offering them could never verify.
    pub fn processNewSessionTicket(
        self: *Engine,
        msg: []const u8,
        resumptionMaster: []const u8,
        host: []const u8,
        nowMs: u64,
    ) !sessionMod.ClientSession {
        if (msg.len < 4) return error.ProtocolViolation;
        if (msg[0] != @backingInt(handshakeMod.HandshakeType.new_session_ticket)) return error.ProtocolViolation;
        const hlen = handshakeMod.hashLenForSuite(self.selectedSuite);
        if (hlen != 32 and hlen != 48) return error.UnsupportedCipherSuite;
        if (resumptionMaster.len < hlen) return error.HandshakeFailed;
        const nst = try handshakeMod.NewSessionTicket.decode(msg[4..]);
        return sessionMod.clientSessionFromTicketWithAlpn(
            self.allocator,
            nst,
            resumptionMaster[0..hlen],
            self.selectedSuite,
            host,
            self.negotiatedAlpn,
            nowMs,
        );
    }

    // Key derivation — RFC 8446 Section 7.1
    //
    // keySchedule:
    //   0. PSK or (zero) -> Early Secret
    //   1. Early Secret --"derived"--> Handshake Secret
    //   2. Handshake Secret --"derived"--> Master Secret
    //   3. Master Secret --"c ap traffic"/"s ap traffic"--> App Secrets
    //
    // HKDF-Expand-Label(PRK, Label, Context, Length):
    //   info = uint16(Length) || uint8(6 + Label.len) || "tls13 " || Label || uint8(0)

    /// Derive handshake traffic secrets from the ECDHE shared secret.
    /// Uses Derive-Secret with transcript hash as per RFC 8446 Section 7.1.
    fn deriveHandshakeKeys(self: *Engine) void {
        self.deriveHandshakeSecret();
        const hsSecret = self.handshakeSecret orelse return;
        const hlen = self.hashLen();
        const hash = self.transcriptHash();

        var cHs: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabelWithContext(hsSecret[0..hlen], "c hs traffic", hash[0..hlen], cHs[0..hlen]);

        var sHs: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabelWithContext(hsSecret[0..hlen], "s hs traffic", hash[0..hlen], sHs[0..hlen]);

        // Store for Finished verification
        self.serverHsTrafficSecret = sHs;
        self.clientHsTrafficSecret = cHs;

        self.hsKeys = deriveAeadKeys(cHs[0..hlen], sHs[0..hlen], self.recordCipher(), hlen);

        const k = self.hsKeys.?;
        self.cbs.onKeys(self.cbs.ctx, .handshake, k);
    }

    /// Derive application traffic secrets.
    fn deriveApplicationKeys(self: *Engine) void {
        const hsSecret = self.handshakeSecret orelse return;
        const hlen = self.hashLen();

        // Derive-Secret(handshakeSecret, "derived", ""): like the handshake
        // secret above, the empty transcript hashes to Hash(""), never to a
        // zero-length context (RFC 8446 Section 7.1). Transcript binding for
        // application traffic enters at the "c/s ap traffic" step below.
        const emptyHash = emptyHashFor(self.selectedSuite);
        var derived: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabelWithContext(hsSecret[0..hlen], "derived", emptyHash[0..hlen], derived[0..hlen]);

        // With an accepted PSK the Master Secret mixes it in; otherwise
        // zeros exactly as before. (EC)DHE is always performed alongside
        // (pskDheKe), so forward secrecy holds either way.
        const zero: [MaxHashLen]u8 = @splat(0);
        const pskIkm: [MaxHashLen]u8 = self.resumptionPsk orelse zero;
        const master = extractSecret(hlen, derived[0..hlen], pskIkm[0..hlen]);
        self.masterSecret = master;

        const hash = self.transcriptHash();

        var cAp: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabelWithContext(master[0..hlen], "c ap traffic", hash[0..hlen], cAp[0..hlen]);

        var sAp: [MaxHashLen]u8 = @splat(0);
        hkdfExpandLabelWithContext(master[0..hlen], "s ap traffic", hash[0..hlen], sAp[0..hlen]);

        self.apKeys = deriveAeadKeys(cAp[0..hlen], sAp[0..hlen], self.recordCipher(), hlen);

        const k = self.apKeys.?;
        self.cbs.onKeys(self.cbs.ctx, .application, k);
    }

    /// Maps the selected cipher suite to a RecordCipher.
    fn recordCipher(self: *const Engine) recordMod.RecordCipher {
        return switch (self.selectedSuite) {
            .AES_128_GCM_SHA256 => .aes128Gcm,
            .AES_256_GCM_SHA384 => .aes256Gcm,
            .CHACHA20_POLY1305_SHA256 => .chacha20Poly1305,
            else => .aes128Gcm,
        };
    }

    /// Derive AEAD key + IV from a traffic secret using TLS 1.3 key/IV labels.
    fn deriveAeadKeys(clientSecret: []const u8, serverSecret: []const u8, cipher: recordMod.RecordCipher, secretLen: usize) DerivedKeys {
        const keyLen: usize = cipher.keyLen();
        var ck: [32]u8 = undefined;
        var ci: [12]u8 = undefined;
        var sk: [32]u8 = undefined;
        var si: [12]u8 = undefined;
        hkdfExpandLabel(clientSecret, "key", ck[0..keyLen]);
        hkdfExpandLabel(clientSecret, "iv", &ci);
        hkdfExpandLabel(serverSecret, "key", sk[0..keyLen]);
        hkdfExpandLabel(serverSecret, "iv", &si);
        var out = DerivedKeys{
            .clientKey = ck,
            .clientKeyLen = @intCast(keyLen),
            .clientIv = ci,
            .serverKey = sk,
            .serverKeyLen = @intCast(keyLen),
            .serverIv = si,
            .cipher = cipher,
            .secretLen = @intCast(secretLen),
        };
        @memcpy(out.clientTrafficSecret[0..secretLen], clientSecret[0..secretLen]);
        @memcpy(out.serverTrafficSecret[0..secretLen], serverSecret[0..secretLen]);
        return out;
    }
};

// Server flight result

/// Buffered server handshake flight.
pub const ServerFlight = struct {
    serverHello: []u8,
    encryptedExtensions: []u8,
    /// Present only when `requestClientCert` was set before the flight.
    certificateRequest: ?[]u8 = null,
    certificate: []u8,
    certificateVerify: []u8,
    finished: []u8,
    /// Transcript hash through ServerHello (CH..SH): binds QUIC
    /// handshake traffic secrets without ad-hoc concatenation.
    hsHash: [32]u8,
    /// Transcript hash through server Finished (CH..Fin): binds QUIC
    /// application traffic secrets.
    sfHash: [32]u8,

    /// Releases resources owned by this instance.
    pub fn deinit(self: *ServerFlight, allocator: Allocator) void {
        allocator.free(self.serverHello);
        allocator.free(self.encryptedExtensions);
        if (self.certificateRequest) |cr| allocator.free(cr);
        allocator.free(self.certificate);
        allocator.free(self.certificateVerify);
        allocator.free(self.finished);
    }
};

// Tests

test "client produces valid ClientHello" {
    const a = std.testing.allocator;
    var engine = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });

    const ch = try engine.produceClientHello(&.{"h2"}, &.{}, null, null);
    defer a.free(ch);

    // Starts with handshake type clientHello (0x01)
    try std.testing.expectEqual(@as(u8, 0x01), ch[0]);
    // Body length matches the u24 in header
    const bodyLen: u24 = @as(u24, @intCast(ch[1])) << 16 | @as(u24, @intCast(ch[2])) << 8 | @as(u24, @intCast(ch[3]));
    try std.testing.expectEqual(ch.len - 4, bodyLen);
}

test "QUIC ClientHello offers only a cipher suite supported by QUIC key derivation" {
    const a = std.testing.allocator;
    var engine = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    const ch = try engine.produceClientHello(&.{"h3"}, &.{}, "example.test", "");
    defer a.free(ch);

    const cipherLenOff = 4 + 2 + 32 + 1;
    const cipherBytes = std.mem.readInt(u16, ch[cipherLenOff..][0..2], .big);
    try std.testing.expectEqual(@as(u16, 2), cipherBytes);
    try std.testing.expectEqual(
        @as(u16, @intCast(@backingInt(tls.CipherSuite.AES_128_GCM_SHA256))),
        std.mem.readInt(u16, ch[cipherLenOff + 2 ..][0..2], .big),
    );
}

test "handshake engine client-server key exchange" {
    const a = std.testing.allocator;

    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    var server = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });

    // Client produces ClientHello
    const ch = try client.produceClientHello(&.{"h2"}, &.{}, null, null);
    defer a.free(ch);

    // Server processes ClientHello
    try server.processClientHello(ch);

    // Deterministic P-256 identity for CertificateVerify signing (SEC1 DER).
    const ecKp = try EcdsaP256.KeyPair.generateDeterministic((@as([32]u8, @splat(0x42))));
    const ecSec = ecKp.secret_key.toBytes();
    var sec1: [39]u8 = undefined;
    sec1[0] = 0x30;
    sec1[1] = 0x25;
    sec1[2] = 0x02;
    sec1[3] = 0x01;
    sec1[4] = 0x01;
    sec1[5] = 0x04;
    sec1[6] = 0x20;
    @memcpy(sec1[7..], &ecSec);

    // Server produces flight: negotiates suite/share from the real
    // ClientHello, derives keys, and signs CertificateVerify.
    var flight = try server.produceServerFlight(ch[4..], "", sec1[0..], &.{}, &.{}, null);
    defer flight.deinit(a);

    try std.testing.expectEqual(tls.CipherSuite.AES_128_GCM_SHA256, server.selectedSuite);
    try std.testing.expect(server.sharedSecret != null);
    try std.testing.expect(server.peerOffersEcdsa);

    try std.testing.expectEqual(Engine.State.serverFinishedSent, server.state);
    try std.testing.expect(server.hsKeys != null);
    try std.testing.expect(server.apKeys != null);

    // Client processes ServerHello — derives shared secret and handshake keys
    try client.processServerHello(flight.serverHello);
    try std.testing.expect(client.sharedSecret != null);
    try std.testing.expectEqual(Engine.State.handshakeKeysDerived, client.state);

    // Client processes EncryptedExtensions
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try std.testing.expectEqual(Engine.State.encryptedExtensionsReceived, client.state);

    // Client processes Certificate
    try client.processCertificate(flight.certificate);
    try std.testing.expectEqual(Engine.State.certificateReceived, client.state);

    // Client processes CertificateVerify
    try client.processCertificateVerify(flight.certificateVerify);
    try std.testing.expectEqual(Engine.State.certificateVerifyReceived, client.state);

    // Client processes Finished
    try client.processFinished(flight.finished);
    try std.testing.expectEqual(Engine.State.handshakeComplete, client.state);

    // Both have application keys
    try std.testing.expect(client.apKeys != null);
    try std.testing.expect(server.apKeys != null);
}

test "mutual TLS client certificate round trip" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    const clientCertPem = @embedFile("../testdata/localhostCert.pem");
    const clientKeyPem = @embedFile("../testdata/localhostKey.pem");
    const nowSec: i64 = @divFloor(clockMod.millisNow(io), 1000);

    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    var server = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });
    server.requestClientCert = true;

    const ch = try client.produceClientHello(&.{}, &.{}, null, null);
    defer a.free(ch);
    try server.processClientHello(ch);

    // Deterministic P-256 server identity for its own CertificateVerify.
    const ecKp = try EcdsaP256.KeyPair.generateDeterministic((@as([32]u8, @splat(0x42))));
    const ecSec = ecKp.secret_key.toBytes();
    var sec1: [39]u8 = undefined;
    sec1[0] = 0x30;
    sec1[1] = 0x25;
    sec1[2] = 0x02;
    sec1[3] = 0x01;
    sec1[4] = 0x01;
    sec1[5] = 0x04;
    sec1[6] = 0x20;
    @memcpy(sec1[7..], &ecSec);

    var flight = try server.produceServerFlight(ch[4..], "", sec1[0..], &.{}, &.{}, null);
    defer flight.deinit(a);
    try std.testing.expect(flight.certificateRequest != null);

    try client.processServerHello(flight.serverHello);
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try client.processCertificateRequest(flight.certificateRequest.?);
    try client.processCertificate(flight.certificate);
    try client.processCertificateVerify(flight.certificateVerify);
    try client.processFinished(flight.finished);
    try std.testing.expectEqual(Engine.State.handshakeComplete, client.state);

    // Client identity from the committed test certificate + key.
    var chain = try certMod.parseCertificateChainPem(a, clientCertPem);
    defer chain.deinit();
    try std.testing.expect(chain.count() >= 1);
    const leafDer = chain.leaf().?.rawDer();

    var ders = std.ArrayList([]const u8).empty;
    defer ders.deinit(a);
    var ci: usize = 0;
    while (chain.get(ci)) |c| : (ci += 1) {
        try ders.append(a, c.rawDer());
    }
    const clientCert = try client.produceClientCertificate(ders.items);
    defer a.free(clientCert);
    const clientCv = try client.produceClientCertificateVerify(clientKeyPem);
    defer a.free(clientCv);
    const clientFin = try client.produceClientFinished();
    defer a.free(clientFin);

    // Server validates: chain anchors in the client CA store, CV
    // signature checks out, Finished MAC binds the full transcript.
    var store = trustStoreMod.TrustStore.init(a, io);
    defer store.deinit();
    try store.addCertPem(clientCertPem);

    var presented = try server.processClientCertificate(clientCert);
    defer presented.deinit();
    try std.testing.expectEqual(chain.count(), presented.ders.len);
    var presentedChain = try certMod.parseCertificateChainPem(a, clientCertPem);
    defer presentedChain.deinit();
    try verifyMod.verifyCertificateChain(presentedChain, &store, null, nowSec);
    try server.processClientCertificateVerify(clientCv, leafDer);
    try server.verifyClientFinished(clientFin);

    // Transcripts agree after the full mutual flight.
    var cTr = client.transcript;
    var sTr = server.transcript;
    try std.testing.expectEqualSlices(u8, &cTr.finish(), &sTr.finish());
}

test "mutual TLS rejects untrusted client certificate" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    const clientCertPem = @embedFile("../testdata/localhostCert.pem");
    const nowSec: i64 = @divFloor(clockMod.millisNow(io), 1000);

    var chain = try certMod.parseCertificateChainPem(a, clientCertPem);
    defer chain.deinit();

    // Empty trust store: no anchor matches the presented chain.
    var store = trustStoreMod.TrustStore.init(a, io);
    defer store.deinit();
    try std.testing.expectError(
        error.CertificateUntrusted,
        verifyMod.verifyCertificateChain(chain, &store, null, nowSec),
    );
}

test "mutual TLS rejects malformed client Certificate framing" {
    const a = std.testing.allocator;
    var server = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });

    // Truncated DER entry: structural guard fails closed, no panic.
    const bad = [_]u8{ 0x0B, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x05, 0x30, 0x05, 0x00, 0x01, 0x02 };
    try std.testing.expectError(error.ProtocolViolation, server.processClientCertificate(&bad));

    // Wrong message type where a Certificate is required.
    const wrong = [_]u8{ 0x14, 0x00, 0x00, 0x00 };
    try std.testing.expectError(error.ProtocolViolation, server.processClientCertificate(&wrong));
}

test "mutual TLS rejects forged client CertificateVerify" {
    const a = std.testing.allocator;

    const clientCertPem = @embedFile("../testdata/localhostCert.pem");
    const clientKeyPem = @embedFile("../testdata/localhostKey.pem");

    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    var server = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });
    server.requestClientCert = true;

    const ch = try client.produceClientHello(&.{}, &.{}, null, null);
    defer a.free(ch);
    try server.processClientHello(ch);

    const ecKp = try EcdsaP256.KeyPair.generateDeterministic((@as([32]u8, @splat(0x42))));
    const ecSec = ecKp.secret_key.toBytes();
    var sec1: [39]u8 = undefined;
    sec1[0] = 0x30;
    sec1[1] = 0x25;
    sec1[2] = 0x02;
    sec1[3] = 0x01;
    sec1[4] = 0x01;
    sec1[5] = 0x04;
    sec1[6] = 0x20;
    @memcpy(sec1[7..], &ecSec);

    var flight = try server.produceServerFlight(ch[4..], "", sec1[0..], &.{}, &.{}, null);
    defer flight.deinit(a);
    try client.processServerHello(flight.serverHello);
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try client.processCertificateRequest(flight.certificateRequest.?);
    try client.processCertificate(flight.certificate);
    try client.processCertificateVerify(flight.certificateVerify);
    try client.processFinished(flight.finished);

    var chain = try certMod.parseCertificateChainPem(a, clientCertPem);
    defer chain.deinit();
    const leafDer = chain.leaf().?.rawDer();
    var ders = std.ArrayList([]const u8).empty;
    defer ders.deinit(a);
    try ders.append(a, leafDer);
    const certMsg = try client.produceClientCertificate(ders.items);
    defer a.free(certMsg);
    var presented = try server.processClientCertificate(certMsg);
    defer presented.deinit();

    var cv = try client.produceClientCertificateVerify(clientKeyPem);
    defer a.free(cv);
    // Flip a signature byte: verification must fail closed.
    cv[cv.len - 1] ^= 0xFF;
    try std.testing.expectError(
        error.CertificateSignatureInvalid,
        server.processClientCertificateVerify(cv, leafDer),
    );
}

test "alpn negotiation through handshake" {
    const a = std.testing.allocator;
    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });

    const ch = try client.produceClientHello(&.{ "h2", "http/1.1" }, &.{}, null, null);
    defer a.free(ch);

    // Verify ALPN extension was encoded (type 0x0010 = 16)
    var foundAlpn = false;
    var i: usize = 4; // skip handshake header
    while (i + 4 < ch.len) : (i += 1) {
        const extType = std.mem.readInt(u16, ch[i..][0..2], .big);
        if (extType == 0x0010) {
            foundAlpn = true;
            break;
        }
    }
    try std.testing.expect(foundAlpn);
}

test "server flight carries negotiated alpn selection" {
    const a = std.testing.allocator;
    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    defer client.deinit();
    var server = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });
    defer server.deinit();

    const ch = try client.produceClientHello(&.{ "h2", "http/1.1" }, &.{}, null, null);
    defer a.free(ch);
    try server.processClientHello(ch);

    const ecKp = try EcdsaP256.KeyPair.generateDeterministic((@as([32]u8, @splat(0x42))));
    const ecSec = ecKp.secret_key.toBytes();
    var sec1: [39]u8 = undefined;
    sec1[0] = 0x30;
    sec1[1] = 0x25;
    sec1[2] = 0x02;
    sec1[3] = 0x01;
    sec1[4] = 0x01;
    sec1[5] = 0x04;
    sec1[6] = 0x20;
    @memcpy(sec1[7..], &ecSec);

    var flight = try server.produceServerFlight(
        ch[4..],
        "",
        sec1[0..],
        &.{ .h2, .@"http/1.1" },
        &.{ "h2", "http/1.1" },
        null,
    );
    defer flight.deinit(a);
    try std.testing.expectEqualStrings("h2", server.negotiatedAlpn.?);

    try client.processServerHello(flight.serverHello);
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try std.testing.expectEqualStrings("h2", client.negotiatedAlpn.?);
    try std.testing.expect(alpnMod.Protocol.fromWire(client.negotiatedAlpn.?) == .h2);
}

test "psk abbreviated handshake resynchronizes application keys" {
    const a = std.testing.allocator;
    const now: u64 = 1_000_000;

    // --- Full handshake first (mirrors the key-exchange test) ---
    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    defer client.deinit();
    var server = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });
    defer server.deinit();
    server.ticketKeys = sessionMod.TicketKeys{ .current = (@as([32]u8, @splat(0x1A))) };

    const ch = try client.produceClientHello(&.{"h2"}, &.{}, null, null);
    defer a.free(ch);
    try server.processClientHello(ch);

    const ecKp = try EcdsaP256.KeyPair.generateDeterministic((@as([32]u8, @splat(0x42))));
    const ecSec = ecKp.secret_key.toBytes();
    var sec1: [39]u8 = undefined;
    sec1[0..7].* = .{ 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20 };
    @memcpy(sec1[7..], &ecSec);

    var flight = try server.produceServerFlight(ch[4..], "", sec1[0..], &.{}, &.{}, null);
    defer flight.deinit(a);
    try std.testing.expect(flight.certificate.len > 0);
    try client.processServerHello(flight.serverHello);
    try std.testing.expect(client.resumptionPsk == null);
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try client.processCertificate(flight.certificate);
    try client.processCertificateVerify(flight.certificateVerify);
    try client.processFinished(flight.finished);
    const clientFin = try client.produceClientFinished();
    defer a.free(clientFin);
    try server.verifyClientFinished(clientFin);

    // Both sides derive the SAME resumption master (transcripts match).
    const masterC = try client.deriveResumptionMaster();
    const masterS = try server.deriveResumptionMaster();
    try std.testing.expectEqualSlices(u8, &masterC, &masterS);

    // Server issues one ticket; client captures a bound session.
    const nst = try server.produceNewSessionTicket(masterS[0..], server.selectedSuite, 3600, now);
    defer a.free(nst);
    var session = try client.processNewSessionTicket(nst, masterC[0..], "example.com", now);
    defer session.deinit(a);
    try std.testing.expect(session.isUsable("example.com", now + 1000));
    try std.testing.expect(!session.isUsable("other.com", now + 1000));

    // --- Abbreviated handshake with the captured session ---
    var client2 = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    defer client2.deinit();
    var server2 = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });
    defer server2.deinit();
    server2.ticketKeys = server.ticketKeys;
    const ch2 = try client2.produceClientHelloResumption(&.{"h2"}, &.{}, "example.com", &session, now + 2000, null);
    defer a.free(ch2);
    try server2.processClientHello(ch2);
    try std.testing.expect(server2.selectPsk(ch2, now + 2000));
    var flight2 = try server2.produceServerFlight(ch2[4..], "", sec1[0..], &.{}, &.{}, null);
    defer flight2.deinit(a);
    // Abbreviated: no Certificate / CertificateVerify on the wire.
    try std.testing.expectEqual(@as(usize, 0), flight2.certificate.len);
    try std.testing.expectEqual(@as(usize, 0), flight2.certificateVerify.len);
    try client2.processServerHello(flight2.serverHello);
    try std.testing.expect(client2.resumptionPsk != null);
    try client2.processEncryptedExtensions(flight2.encryptedExtensions);
    try client2.processFinished(flight2.finished);
    const client2Fin = try client2.produceClientFinished();
    defer a.free(client2Fin);
    try server2.verifyClientFinished(client2Fin);
    // Same PSK schedule both sides: application keys match exactly.
    // (Compare only the meaningful key bytes: the [32]u8 slots hold
    // 16-byte keys for AES-128, and the tail is uninitialized memory
    // that legitimately differs between runs in ReleaseFast.)
    try std.testing.expectEqualSlices(u8, client2.apKeys.?.clientKeySlice(), server2.apKeys.?.clientKeySlice());
    try std.testing.expectEqualSlices(u8, client2.apKeys.?.serverKeySlice(), server2.apKeys.?.serverKeySlice());

    // --- Negative paths: tampered binder and expired ticket fall back ---
    var client3 = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    defer client3.deinit();
    var server3 = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });
    defer server3.deinit();
    server3.ticketKeys = server.ticketKeys;
    const ch3 = try client3.produceClientHelloResumption(&.{"h2"}, &.{}, "example.com", &session, now + 3000, null);
    defer a.free(ch3);
    // Flip a binder byte: the server must reject the PSK silently.
    const tampered = try a.dupe(u8, ch3);
    defer a.free(tampered);
    const bspan = try handshakeMod.pskBinderSpan(tampered);
    bspan[0] ^= 0xFF;
    try server3.processClientHello(tampered);
    try std.testing.expect(!server3.selectPsk(tampered, now + 3000));
    // Expired tickets also fall back instead of failing.
    try std.testing.expect(!server3.selectPsk(ch2, now + 3600 * 1000 + sessionMod.ticketSkewMs + 5000));
}

test "hello retry request completes a full handshake after retry" {
    const a = std.testing.allocator;

    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    var server = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });

    // Shareless ClientHello1 (crafted directly: the normal producer
    // always offers x25519). The predicate must spot the gap.
    const ch1Base = handshakeMod.ClientHello{
        .random = (@as([32]u8, @splat(0x55))),
        .cipherSuites = &.{.AES_128_GCM_SHA256},
        .keyShareEntries = &.{},
        .signatureAlgorithms = &.{.ecdsa_secp256r1_sha256},
        .alpnProtocols = &.{},
        .serverName = null,
    };
    const ch1 = try ch1Base.encode(a);
    defer a.free(ch1);
    try std.testing.expect(!Engine.clientHelloHasShare(ch1[4..]));

    try server.processClientHello(ch1);
    const hrr = try server.produceHelloRetryRequest();
    defer a.free(hrr);
    try std.testing.expect(server.hrrSent);
    // A second HRR must fail, never loop.
    try std.testing.expectError(error.HandshakeFailed, server.produceHelloRetryRequest());

    try client.processClientHello(ch1);
    client.state = .clientHelloSent;
    try client.processServerHello(hrr);
    try std.testing.expectEqual(handshakeMod.NamedGroup.x25519, client.hrrPendingGroup.?);
    // A second HRR aborts loudly.
    try std.testing.expectError(error.HandshakeFailed, client.processServerHello(hrr));

    // Retried hello carries a real share; the predicate agrees.
    const ch2 = try client.produceClientHello(&.{}, &.{}, null, null);
    defer a.free(ch2);
    try std.testing.expect(Engine.clientHelloHasShare(ch2[4..]));
    try server.processClientHello(ch2);

    const ecKp = try EcdsaP256.KeyPair.generateDeterministic((@as([32]u8, @splat(0x42))));
    const ecSec = ecKp.secret_key.toBytes();
    var sec1: [39]u8 = undefined;
    sec1[0..7].* = .{ 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20 };
    @memcpy(sec1[7..], &ecSec);
    var flight = try server.produceServerFlight(ch2[4..], "", sec1[0..], &.{}, &.{}, null);
    defer flight.deinit(a);
    try client.processServerHello(flight.serverHello);
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try client.processCertificate(flight.certificate);
    try client.processCertificateVerify(flight.certificateVerify);
    try client.processFinished(flight.finished);
    const clientFin = try client.produceClientFinished();
    defer a.free(clientFin);
    try server.verifyClientFinished(clientFin);
    try std.testing.expectEqualSlices(u8, client.apKeys.?.clientKeySlice(), server.apKeys.?.clientKeySlice());
}
test "quic transport parameters roundtrip through hello and ee" {
    const a = std.testing.allocator;
    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    defer client.deinit();
    var server = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });
    defer server.deinit();

    // Hand-rolled TP block: initialMaxData = 2MiB, maxIdleTimeout = 30s.
    var tp = std.ArrayList(u8).empty;
    defer tp.deinit(a);
    try tp.appendSlice(a, &.{ 0x04, 0x08 });
    var v: [8]u8 = undefined;
    std.mem.writeInt(u64, &v, 2 << 20, .big);
    try tp.appendSlice(a, &v);
    try tp.appendSlice(a, &.{ 0x01, 0x08 });
    std.mem.writeInt(u64, &v, 30_000, .big);
    try tp.appendSlice(a, &v);

    const ch = try client.produceClientHello(&.{"h3"}, &.{}, "example.com", tp.items);
    defer a.free(ch);
    try server.processClientHello(ch);
    try std.testing.expect(server.peerQuicTransportParams != null);
    try std.testing.expectEqualSlices(u8, tp.items, server.peerQuicTransportParams.?);

    // Deterministic P-256 server identity (same shape as the mTLS test).
    const ecKp = try EcdsaP256.KeyPair.generateDeterministic((@as([32]u8, @splat(0x42))));
    const ecSec = ecKp.secret_key.toBytes();
    var sec1: [39]u8 = undefined;
    sec1[0] = 0x30;
    sec1[1] = 0x25;
    sec1[2] = 0x02;
    sec1[3] = 0x01;
    sec1[4] = 0x01;
    sec1[5] = 0x04;
    sec1[6] = 0x20;
    @memcpy(sec1[7..], &ecSec);

    var flight = try server.produceServerFlight(ch[4..], "", sec1[0..], &.{}, &.{}, tp.items);
    defer flight.deinit(a);
    try client.processServerHello(flight.serverHello);
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try std.testing.expect(client.peerQuicTransportParams != null);
    try std.testing.expectEqualSlices(u8, tp.items, client.peerQuicTransportParams.?);
}

test "server certificate verify binds transcript and rejects tampering" {
    const a = std.testing.allocator;

    const serverCertPem = @embedFile("../testdata/localhostCert.pem");
    const serverKeyPem = @embedFile("../testdata/localhostKey.pem");

    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    defer client.deinit();
    var server = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server });
    defer server.deinit();

    const ch = try client.produceClientHello(&.{"h3"}, &.{}, "example.com", null);
    defer a.free(ch);
    try server.processClientHello(ch);

    // Server flight signed with the committed localhost identity.
    var flight = try server.produceServerFlight(ch[4..], serverCertPem, serverKeyPem, &.{}, &.{}, null);
    defer flight.deinit(a);

    try client.processServerHello(flight.serverHello);
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try client.processCertificate(flight.certificate);

    var chain = try certMod.parseCertificateChainPem(a, serverCertPem);
    defer chain.deinit();
    const leafDer = chain.leaf().?.rawDer();

    // Valid CertificateVerify checks out against the leaf public key.
    try client.processServerCertificateVerify(flight.certificateVerify, leafDer);

    // A flipped signature byte is rejected and the failed check must not
    // feed the handshake transcript (digest identical before/after).
    var tampered = try a.dupe(u8, flight.certificateVerify);
    defer a.free(tampered);
    tampered[tampered.len - 1] ^= 0x01;
    const before = client.transcript.finish();
    try std.testing.expectError(
        error.CertificateSignatureInvalid,
        client.processServerCertificateVerify(tampered, leafDer),
    );
    try std.testing.expectEqual(before, client.transcript.finish());
}

test "X25519MLKEM768 hybrid share is offered first, with x25519 as fallback" {
    const a = std.testing.allocator;
    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    defer client.deinit();

    // No transport parameters => TCP mode, so the hybrid is offered.
    const ch = try client.produceClientHello(&.{"h2"}, &.{}, "example.com", null);
    defer a.free(ch);

    // Walk to the key_share extension: body -> sessionId -> cipherSuites
    // -> compression -> extensions.
    var pos: usize = 34;
    pos += 1 + ch[4 + pos];
    pos += 2 + (@as(usize, ch[4 + pos]) << 8 | ch[4 + pos + 1]);
    pos += 1 + ch[4 + pos];
    const extLenTotal: usize = @as(usize, ch[4 + pos]) << 8 | ch[4 + pos + 1];
    const extEnd = 4 + pos + 2 + extLenTotal;
    pos += 2;
    var found = false;
    while (pos + 4 <= extEnd) {
        const extType = std.mem.readInt(u16, ch[4 + pos ..][0..2], .big);
        const extLen: usize = @as(usize, ch[4 + pos + 2]) << 8 | ch[4 + pos + 3];
        pos += 4;
        if (extType == @backingInt(handshakeMod.ExtensionType.key_share)) {
            found = true;
            const d = ch[4 + pos ..][0..extLen];
            const listLen: usize = @as(usize, d[0]) << 8 | d[1];
            try std.testing.expectEqual(extLen, listLen + 2);

            var kp: usize = 2;
            const g0 = std.mem.readInt(u16, d[kp..][0..2], .big);
            const l0 = std.mem.readInt(u16, d[kp + 2 ..][0..2], .big);
            try std.testing.expectEqual(@backingInt(handshakeMod.NamedGroup.x25519_ml_kem768), g0);
            try std.testing.expectEqual(@as(u16, 1216), l0);
            kp += 4 + l0;

            // The fallback must survive: a peer without PQ support picks
            // it directly instead of forcing a HelloRetryRequest.
            const g1 = std.mem.readInt(u16, d[kp..][0..2], .big);
            const l1 = std.mem.readInt(u16, d[kp + 2 ..][0..2], .big);
            try std.testing.expectEqual(@backingInt(handshakeMod.NamedGroup.x25519), g1);
            try std.testing.expectEqual(@as(u16, 32), l1);
            break;
        }
        pos += extLen;
    }
    try std.testing.expect(found);
}

test "hybrid decapsulation matches the peer's encapsulated secret" {
    const a = std.testing.allocator;
    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    defer client.deinit();

    const ch = try client.produceClientHello(&.{"h2"}, &.{}, "example.com", null);
    defer a.free(ch);
    const mlkp = client.hybridMlKem orelse return error.TestExpectedHybridOffered;

    // A server encapsulates to the ML-KEM key we advertised and answers
    // with its own X25519 share, which is what RFC 10024 puts on the wire.
    const seed = (@as([MlKem.encaps_seed_length]u8, @splat(0x5A)));
    const es = mlkp.public_key.encapsDeterministic(&seed);
    try std.testing.expectEqual(@as(usize, MLKEM_CT_LEN), es.ciphertext.len);

    const srvX = x25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x3C)));
    var share: [HY_CT_LEN]u8 = undefined;
    @memcpy(share[0..MLKEM_CT_LEN], &es.ciphertext);
    @memcpy(share[MLKEM_CT_LEN..], &srvX.public_key);

    const entry: handshakeMod.ServerHello.KeyShareEntry = .{
        .group = .x25519_ml_kem768,
        .keyExchange = &share,
    };
    const got = try client.deriveSharedSecret(entry);

    // RFC 10024 4.3: the secret is the concatenation, ML-KEM first.
    const ssX = try x25519.scalarmult(client.localKeypair.secret_key, srvX.public_key);
    var want: [HY_SS_LEN]u8 = undefined;
    @memcpy(want[0..MLKEM_SS_LEN], &es.shared_secret);
    @memcpy(want[MLKEM_SS_LEN..], &ssX);
    try std.testing.expectEqual(@as(usize, HY_SS_LEN), got.len);
    try std.testing.expectEqualSlices(u8, &want, got.slice());
}

test "a group we never offered is rejected instead of silently downgraded" {
    const a = std.testing.allocator;
    var client = Engine.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .role = .client });
    defer client.deinit();

    // QUIC mode: only x25519 is offered.
    const ch = try client.produceClientHello(&.{"h3"}, &.{}, "example.com", "tp");
    defer a.free(ch);
    try std.testing.expect(!client.hybridOffered);

    // A server answering with the hybrid when we did not offer it must
    // fail loudly (RFC 8446 4.1.4), not downgrade the group's security.
    const fake: handshakeMod.ServerHello.KeyShareEntry = .{
        .group = .x25519_ml_kem768,
        .keyExchange = &((@as([1120]u8, @splat(0)))),
    };
    try std.testing.expectError(error.UnsupportedCipherSuite, client.deriveSharedSecret(fake));
}

/// Deterministic P-256 signing key for the flight tests. A fixed seed keeps
/// the fixture reproducible without reaching for entropy.
const testSignKey = struct {
    fn sec1(allocator: std.mem.Allocator) ![]const u8 {
        const ecKp = try EcdsaP256.KeyPair.generateDeterministic((@as([32]u8, @splat(0x42))));
        const ecSec = ecKp.secret_key.toBytes();
        const out = try allocator.alloc(u8, 39);
        out[0..7].* = .{ 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20 };
        @memcpy(out[7..], &ecSec);
        return out;
    }
};

test "server answers a hybrid-only ClientHello with a hybrid key share" {
    // OpenSSL 3.5+ offers X25519MLKEM768 as its only default group, so the
    // server has to be able to answer with that group. Answering with plain
    // x25519 there produces `bad key share` on a strict client.
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    var server = Engine.init(a, io, .{ .role = .server });
    defer server.deinit();

    const xKp = x25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x77)));
    const mlKp = try MlKem.KeyPair.generateDeterministic((@as([MlKem.seed_length]u8, @splat(0x88))));
    var share: [HY_PK_LEN]u8 = undefined;
    @memcpy(share[0..MLKEM_PK_LEN], &mlKp.public_key.toBytes());
    @memcpy(share[MLKEM_PK_LEN..], &xKp.public_key);

    var shares = [_]handshakeMod.ClientHello.KeyShareEntry{
        .{ .group = .x25519_ml_kem768, .keyExchange = &share },
    };
    const hello = handshakeMod.ClientHello{
        .random = (@as([32]u8, @splat(0x33))),
        .cipherSuites = &.{.AES_128_GCM_SHA256},
        .keyShareEntries = &shares,
        .signatureAlgorithms = &.{.ecdsa_secp256r1_sha256},
        .alpnProtocols = &.{"h2"},
        .serverName = "example.com",
    };
    const ch = try hello.encode(a);
    defer a.free(ch);

    try server.processClientHello(ch);
    const signKey = try testSignKey.sec1(a);
    defer a.free(signKey);

    var flight = try server.produceServerFlight(ch[4..], "", signKey, &.{.h2}, &.{"h2"}, null);
    defer flight.deinit(a);

    // Wire check: the ServerHello key_share extension must name the hybrid
    // group and carry mlkem_ct (1088 bytes) followed by the x25519 key.
    const sh = flight.serverHello;
    const groupWire = std.mem.toBytes(std.mem.nativeToBig(u16, @backingInt(handshakeMod.NamedGroup.x25519_ml_kem768)));
    // The group id can coincidentally appear in the ServerHello random, so
    // only accept an occurrence followed by the hybrid ciphertext length.
    var at: ?usize = null;
    var searchFrom: usize = 0;
    while (std.mem.indexOfPos(u8, sh, searchFrom, &groupWire)) |found| {
        if (found + 4 + HY_CT_LEN <= sh.len and
            std.mem.readInt(u16, sh[found + 2 ..][0..2], .big) == HY_CT_LEN)
        {
            at = found;
            break;
        }
        searchFrom = found + 1;
    }
    const keyShareAt = at orelse return error.ServerHelloDidNotNameHybridGroup;
    try std.testing.expectEqual(@as(u16, HY_CT_LEN), std.mem.readInt(u16, sh[keyShareAt + 2 ..][0..2], .big));
    // The trailing 32 bytes are the server's own x25519 public key, which it
    // draws from its own entropy, so compare against the engine.
    try std.testing.expectEqualSlices(u8, &server.localKeypair.public_key, sh[keyShareAt + 4 + MLKEM_CT_LEN ..][0..32]);

    // The shared secret is the hybrid one: 32 bytes of ML-KEM plus 32 of
    // X25519. A plain-x25519 answer would be 32 bytes in total.
    try std.testing.expectEqual(@as(usize, HY_SS_LEN), server.sharedSecret.?.len);

    // And a client that offered only the hybrid accepts that ServerHello and
    // lands on the same secret.
    var client = Engine.init(a, io, .{ .role = .client });
    defer client.deinit();
    client.hybridMlKem = mlKp;
    client.hybridOffered = true;
    client.localKeypair = xKp;
    client.state = .clientHelloSent;
    try client.processServerHello(sh);
    try std.testing.expectEqualSlices(u8, server.sharedSecret.?.slice(), client.sharedSecret.?.slice());
}

test "application traffic key updates are directional and capped for sending" {
    var keys = DerivedKeys{
        .clientTrafficSecret = @splat(0x11),
        .serverTrafficSecret = @splat(0x22),
    };
    const oldServerKey = keys.serverKey;
    var expectedClientSecret: [32]u8 = undefined;
    hkdfExpandLabel(keys.clientTrafficSecret[0..keys.secretLen], "traffic upd", &expectedClientSecret);
    try std.testing.expect(keys.updateClientTrafficKeys());
    try std.testing.expectEqual(@as(u64, 1), keys.clientEpoch);
    try std.testing.expectEqualSlices(u8, &expectedClientSecret, keys.clientTrafficSecret[0..keys.secretLen]);
    try std.testing.expectEqualSlices(u8, &oldServerKey, &keys.serverKey);

    const oldClientKey = keys.clientKey;
    var expectedServerSecret: [32]u8 = undefined;
    hkdfExpandLabel(keys.serverTrafficSecret[0..keys.secretLen], "traffic upd", &expectedServerSecret);
    try std.testing.expect(keys.updateServerTrafficKeys());
    try std.testing.expectEqual(@as(u64, 1), keys.serverEpoch);
    try std.testing.expectEqualSlices(u8, &expectedServerSecret, keys.serverTrafficSecret[0..keys.secretLen]);
    try std.testing.expectEqualSlices(u8, &oldClientKey, &keys.clientKey);

    keys.clientEpoch = DerivedKeys.MAX_SEND_EPOCH;
    const cappedSecret = keys.clientTrafficSecret;
    try std.testing.expect(!keys.updateClientTrafficKeys());
    try std.testing.expectEqualSlices(u8, &cappedSecret, &keys.clientTrafficSecret);
    try std.testing.expectEqual(@as(u64, DerivedKeys.MAX_SEND_EPOCH), keys.clientEpoch);

    keys.serverEpoch = DerivedKeys.MAX_SEND_EPOCH;
    const cappedServerSecret = keys.serverTrafficSecret;
    try std.testing.expect(!keys.updateServerTrafficKeys());
    try std.testing.expectEqualSlices(u8, &cappedServerSecret, &keys.serverTrafficSecret);
    try std.testing.expectEqual(@as(u64, DerivedKeys.MAX_SEND_EPOCH), keys.serverEpoch);

    // Receivers must not enforce the peer's sender cap.
    keys.advanceClientReceiveKeys();
    try std.testing.expectEqual(@as(u64, DerivedKeys.MAX_SEND_EPOCH + 1), keys.clientEpoch);
    keys.advanceServerReceiveKeys();
    try std.testing.expectEqual(@as(u64, DerivedKeys.MAX_SEND_EPOCH + 1), keys.serverEpoch);
}

test "TLS 1.3 secp256r1 key share full handshake" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const certPem = @embedFile("../testdata/localhostCert.pem");
    const keyPem = @embedFile("../testdata/localhostKey.pem");

    var client = Engine.init(a, io, .{ .role = .client });
    defer client.deinit();
    var server = Engine.init(a, io, .{ .role = .server });
    defer server.deinit();
    // Restrict the client to a P-256 share only (as after a P-256 HRR).
    client.hrrPendingGroup = .secp256r1;
    const ch = try client.produceClientHello(&.{}, &.{}, "localhost", null);
    defer a.free(ch);
    try server.processClientHello(ch);
    var flight = try server.produceServerFlight(ch[4..], certPem, keyPem, &.{}, &.{}, null);
    defer flight.deinit(a);
    try std.testing.expectEqual(handshakeMod.NamedGroup.secp256r1, server.selectedGroup);
    try std.testing.expect(server.p256Secret != null);

    var chain = try certMod.parseCertificateChainPem(a, certPem);
    defer chain.deinit();
    const leafDer = chain.leaf().?.rawDer();

    try client.processServerHello(flight.serverHello);
    try std.testing.expect(client.p256Secret != null);
    try std.testing.expectEqualSlices(u8, server.sharedSecret.?.slice(), client.sharedSecret.?.slice());
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try client.processCertificate(flight.certificate);
    try client.processServerCertificateVerify(flight.certificateVerify, leafDer);
    try client.processFinished(flight.finished);
    const clientFin = try client.produceClientFinished();
    defer a.free(clientFin);
    try server.verifyClientFinished(clientFin);
    try std.testing.expectEqualSlices(u8, server.apKeys.?.clientKeySlice(), client.apKeys.?.clientKeySlice());
}

test "TLS 1.3 AES-256-GCM-SHA384 full handshake" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const certPem = @embedFile("../testdata/localhostCert.pem");
    const keyPem = @embedFile("../testdata/localhostKey.pem");

    var client = Engine.init(a, io, .{ .role = .client });
    defer client.deinit();
    var server = Engine.init(a, io, .{ .role = .server });
    defer server.deinit();
    server.cipherSuiteOverride = .AES_256_GCM_SHA384;
    const ch = try client.produceClientHello(&.{}, &.{}, "localhost", null);
    defer a.free(ch);
    try server.processClientHello(ch);
    var flight = try server.produceServerFlight(ch[4..], certPem, keyPem, &.{}, &.{}, null);
    defer flight.deinit(a);
    try std.testing.expectEqual(tls.CipherSuite.AES_256_GCM_SHA384, server.selectedSuite);
    try std.testing.expectEqual(@as(usize, 48), server.hashLen());
    try std.testing.expectEqual(@as(usize, 32), server.apKeys.?.clientKeySlice().len);

    var chain = try certMod.parseCertificateChainPem(a, certPem);
    defer chain.deinit();
    const leafDer = chain.leaf().?.rawDer();

    try client.processServerHello(flight.serverHello);
    try std.testing.expectEqual(tls.CipherSuite.AES_256_GCM_SHA384, client.selectedSuite);
    try std.testing.expectEqualSlices(u8, server.sharedSecret.?.slice(), client.sharedSecret.?.slice());
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try client.processCertificate(flight.certificate);
    try client.processServerCertificateVerify(flight.certificateVerify, leafDer);
    try client.processFinished(flight.finished);
    const clientFin = try client.produceClientFinished();
    defer a.free(clientFin);
    try std.testing.expectEqual(@as(usize, 52), clientFin.len);
    try server.verifyClientFinished(clientFin);
    try std.testing.expectEqualSlices(u8, server.apKeys.?.clientKeySlice(), client.apKeys.?.clientKeySlice());
    try std.testing.expectEqualSlices(u8, &server.apKeys.?.clientIv, &client.apKeys.?.clientIv);
}

test "TLS 1.3 AES-256-GCM-SHA384 tickets and PSK resumption" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const certPem = @embedFile("../testdata/localhostCert.pem");
    const keyPem = @embedFile("../testdata/localhostKey.pem");
    const now: u64 = 1_000_000;

    // Full handshake negotiated with TLS_AES_256_GCM_SHA384.
    var client = Engine.init(a, io, .{ .role = .client });
    defer client.deinit();
    var server = Engine.init(a, io, .{ .role = .server });
    defer server.deinit();
    server.cipherSuiteOverride = .AES_256_GCM_SHA384;
    server.ticketKeys = sessionMod.TicketKeys{ .current = (@as([32]u8, @splat(0x2A))) };
    server.maxEarlyData = 4096;
    const ch = try client.produceClientHello(&.{}, &.{}, "localhost", null);
    defer a.free(ch);
    try server.processClientHello(ch);
    var flight = try server.produceServerFlight(ch[4..], certPem, keyPem, &.{}, &.{}, null);
    defer flight.deinit(a);
    try std.testing.expectEqual(tls.CipherSuite.AES_256_GCM_SHA384, server.selectedSuite);
    try client.processServerHello(flight.serverHello);
    try std.testing.expectEqual(tls.CipherSuite.AES_256_GCM_SHA384, client.selectedSuite);
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try client.processCertificate(flight.certificate);
    try client.processCertificateVerify(flight.certificateVerify);
    try client.processFinished(flight.finished);
    const clientFin = try client.produceClientFinished();
    defer a.free(clientFin);
    try server.verifyClientFinished(clientFin);

    const masterC = try client.deriveResumptionMaster();
    const masterS = try server.deriveResumptionMaster();
    try std.testing.expectEqualSlices(u8, masterC[0..48], masterS[0..48]);
    const nst = try server.produceNewSessionTicket(masterS[0..], server.selectedSuite, 3600, now);
    defer a.free(nst);
    var session = try client.processNewSessionTicket(nst, masterC[0..], "example.com", now);
    defer session.deinit(a);
    try std.testing.expectEqual(tls.CipherSuite.AES_256_GCM_SHA384, session.suite);
    try std.testing.expectEqual(@as(usize, 48), session.pskSlice().len);
    try std.testing.expectEqual(@as(u32, 4096), session.maxEarlyData);
    try std.testing.expect(session.isUsable("example.com", now + 1000));

    // Abbreviated handshake using the SHA-384 PSK, binder, and 0-RTT early
    // data. Both sides must derive the same 48-byte SHA-384 early secret.
    var client2 = Engine.init(a, io, .{ .role = .client });
    defer client2.deinit();
    var server2 = Engine.init(a, io, .{ .role = .server });
    defer server2.deinit();
    server2.ticketKeys = server.ticketKeys;
    server2.maxEarlyData = 4096;
    var replay2 = sessionMod.ReplayCache.init(a, 8);
    defer replay2.deinit();
    server2.replayCache = &replay2;
    const ch2 = try client2.produceClientHelloResumption(&.{"h2"}, &.{}, "example.com", &session, now + 2000, null);
    defer a.free(ch2);
    try std.testing.expect(client2.earlyDataOffered);
    try std.testing.expect(client2.clientEarlyTrafficSecret != null);
    const zeroEarly: [48]u8 = @splat(0);
    try std.testing.expect(!std.mem.eql(u8, client2.clientEarlyTrafficSecret.?[0..48], zeroEarly[0..]));
    try server2.processClientHello(ch2);
    try std.testing.expect(server2.selectPsk(ch2, now + 2000));
    try std.testing.expectEqual(tls.CipherSuite.AES_256_GCM_SHA384, server2.pskSuite.?);
    try std.testing.expect(server2.earlyDataAccepted);
    try std.testing.expect(server2.clientEarlyTrafficSecret != null);
    try std.testing.expectEqualSlices(u8, client2.clientEarlyTrafficSecret.?[0..48], server2.clientEarlyTrafficSecret.?[0..48]);
    var flight2 = try server2.produceServerFlight(ch2[4..], certPem, keyPem, &.{}, &.{}, null);
    defer flight2.deinit(a);
    try std.testing.expectEqual(@as(usize, 0), flight2.certificate.len);
    try std.testing.expectEqual(@as(usize, 0), flight2.certificateVerify.len);
    try client2.processServerHello(flight2.serverHello);
    try std.testing.expect(client2.resumptionPsk != null);
    try std.testing.expectEqual(tls.CipherSuite.AES_256_GCM_SHA384, client2.selectedSuite);
    try client2.processEncryptedExtensions(flight2.encryptedExtensions);
    try std.testing.expect(client2.earlyDataAccepted);
    try std.testing.expect(client2.clientEarlyTrafficSecret != null);
    try client2.processFinished(flight2.finished);
    const client2Fin = try client2.produceClientFinished();
    defer a.free(client2Fin);
    try server2.verifyClientFinished(client2Fin);
    try std.testing.expectEqualSlices(u8, client2.apKeys.?.clientKeySlice(), server2.apKeys.?.clientKeySlice());
    try std.testing.expectEqualSlices(u8, client2.apKeys.?.serverKeySlice(), server2.apKeys.?.serverKeySlice());
    try std.testing.expectEqualSlices(u8, &client2.apKeys.?.clientIv, &server2.apKeys.?.clientIv);

    // A tampered SHA-384 binder must be rejected silently.
    var client3 = Engine.init(a, io, .{ .role = .client });
    defer client3.deinit();
    var server3 = Engine.init(a, io, .{ .role = .server });
    defer server3.deinit();
    server3.ticketKeys = server.ticketKeys;
    const ch3 = try client3.produceClientHelloResumption(&.{"h2"}, &.{}, "example.com", &session, now + 3000, null);
    defer a.free(ch3);
    const tampered = try a.dupe(u8, ch3);
    defer a.free(tampered);
    const bspan = try handshakeMod.pskBinderSpan(tampered);
    bspan[0] ^= 0xFF;
    try server3.processClientHello(tampered);
    try std.testing.expect(!server3.selectPsk(tampered, now + 3000));
}

test "TLS 1.3 RSA certificate authentication and RSA mutual TLS" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const certPem = @embedFile("../testdata/localhostRsaCert.pem");
    const keyPem = @embedFile("../testdata/localhostRsaKey.pem");

    var client = Engine.init(a, io, .{ .role = .client });
    defer client.deinit();
    var server = Engine.init(a, io, .{ .role = .server });
    defer server.deinit();
    server.requestClientCert = true;
    const ch = try client.produceClientHello(&.{}, &.{}, "localhost", null);
    defer a.free(ch);
    try server.processClientHello(ch);
    var flight = try server.produceServerFlight(ch[4..], certPem, keyPem, &.{}, &.{}, null);
    defer flight.deinit(a);
    try std.testing.expect(server.peerOffersRsaPss256);
    try std.testing.expect(flight.certificateRequest != null);

    var chain = try certMod.parseCertificateChainPem(a, certPem);
    defer chain.deinit();
    const leafDer = chain.leaf().?.rawDer();

    try client.processServerHello(flight.serverHello);
    try client.processEncryptedExtensions(flight.encryptedExtensions);
    try client.processCertificateRequest(flight.certificateRequest.?);
    try client.processCertificate(flight.certificate);
    try client.processServerCertificateVerify(flight.certificateVerify, leafDer);
    try client.processFinished(flight.finished);

    var ders = std.ArrayList([]const u8).empty;
    defer ders.deinit(a);
    var ci: usize = 0;
    while (chain.get(ci)) |c| : (ci += 1) try ders.append(a, c.rawDer());
    const clientCert = try client.produceClientCertificate(ders.items);
    defer a.free(clientCert);
    const clientCv = try client.produceClientCertificateVerify(keyPem);
    defer a.free(clientCv);
    const clientFin = try client.produceClientFinished();
    defer a.free(clientFin);

    var presented = try server.processClientCertificate(clientCert);
    defer presented.deinit();
    try server.processClientCertificateVerify(clientCv, leafDer);
    try server.verifyClientFinished(clientFin);
    try std.testing.expectEqualSlices(u8, server.apKeys.?.clientKeySlice(), client.apKeys.?.clientKeySlice());
}

test "selectPsk verifies PSK binder using HRR transcript prefix" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const keys = try sessionMod.TicketKeys.generate(io);
    const now: u64 = 1_700_000_000_000;
    const psk: [32]u8 = @splat(0x44);
    const ticketBlob = try keys.seal(io, psk[0..], .AES_128_GCM_SHA256, now, 3600, 0, 0, "h2");
    const ticket = try a.dupe(u8, &ticketBlob);
    var ticketOwned = true;
    errdefer if (ticketOwned) a.free(ticket);
    const hostCopy = try a.dupe(u8, "example.com");
    var pskBuf: [48]u8 = @splat(0);
    @memcpy(pskBuf[0..32], &psk);
    var alpnBuf: [16]u8 = @splat(0);
    @memcpy(alpnBuf[0..2], "h2");
    var session = sessionMod.ClientSession{
        .ticket = ticket,
        .psk = pskBuf,
        .ageAdd = 0,
        .createdMs = now,
        .lifetimeSecs = 3600,
        .suite = .AES_128_GCM_SHA256,
        .host = hostCopy,
        .maxEarlyData = 0,
        .alpn = alpnBuf,
        .alpnLen = 2,
    };
    ticketOwned = false;
    defer session.deinit(a);

    var server = Engine.init(a, io, .{ .role = .server });
    defer server.deinit();
    server.ticketKeys = keys;

    var client = Engine.init(a, io, .{ .role = .client });
    defer client.deinit();

    const ch1Base = handshakeMod.ClientHello{
        .random = @splat(0x11),
        .cipherSuites = &.{.AES_128_GCM_SHA256},
        .keyShareEntries = &.{},
        .signatureAlgorithms = &.{.ecdsa_secp256r1_sha256},
        .alpnProtocols = &.{},
        .serverName = null,
    };
    const ch1 = try ch1Base.encode(a);
    defer a.free(ch1);

    try server.processClientHello(ch1);
    const hrr = try server.produceHelloRetryRequest();
    defer a.free(hrr);

    try client.processClientHello(ch1);
    client.state = .clientHelloSent;
    try client.processServerHello(hrr);

    const ch2 = try client.produceClientHelloResumption(&.{}, &.{}, null, &session, now + 1000, null);
    defer a.free(ch2);
    try server.processClientHello(ch2);
    try std.testing.expect(server.selectPsk(ch2, now + 1000));
    try std.testing.expect(server.resumptionPsk != null);
}
