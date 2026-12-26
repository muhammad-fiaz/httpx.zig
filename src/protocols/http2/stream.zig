//! HTTP/2 stream state machine (RFC 9113 section 5.1).
//!
//! States and legal frame transitions with strict error handling: frames
//! that arrive in an invalid state generally escalate to connection errors
//! (STREAM_CLOSED / PROTOCOL_ERROR), matching production behavior.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// HTTP/2 stream and connection error codes.
pub const ErrorCode = enum(u32) {
    /// NO_ERROR.
    noError = 0x00,
    /// PROTOCOL_ERROR.
    protocolError = 0x01,
    /// INTERNAL_ERROR.
    internalError = 0x02,
    /// FLOW_CONTROL_ERROR.
    flowControlError = 0x03,
    /// SETTINGS_TIMEOUT.
    settingsTimeout = 0x04,
    /// STREAM_CLOSED.
    streamClosed = 0x05,
    /// FRAME_SIZE_ERROR.
    frameSizeError = 0x06,
    /// REFUSED_STREAM.
    refusedStream = 0x07,
    /// CANCEL.
    cancel = 0x08,
    /// COMPRESSION_ERROR.
    compressionError = 0x09,
    /// CONNECT_ERROR.
    connectError = 0x0a,
    /// ENHANCE_YOUR_CALM.
    enhanceYourCalm = 0x0b,
    /// INADEQUATE_SECURITY.
    inadequateSecurity = 0x0c,
    /// HTTP_1_1_REQUIRED.
    http11Required = 0x0d,
    /// Unknown HTTP/2 error code.
    _,
    /// Returns the canonical HTTP/2 error code name.
    pub fn name(self: ErrorCode) []const u8 {
        return switch (self) {
            .protocolError => "PROTOCOL_ERROR",
            .streamClosed => "STREAM_CLOSED",
            .frameSizeError => "FRAME_SIZE_ERROR",
            .flowControlError => "FLOW_CONTROL_ERROR",
            .refusedStream => "REFUSED_STREAM",
            .compressionError => "COMPRESSION_ERROR",
            else => @tagName(self),
        };
    }
};

/// HTTP/2 stream lifecycle state.
pub const State = enum {
    /// Idle stream.
    idle,
    /// Reserved local stream.
    reservedLocal,
    /// Reserved remote stream.
    reservedRemote,
    /// Open stream.
    open,
    /// Half-closed local stream.
    halfClosedLocal,
    /// Half-closed remote stream.
    halfClosedRemote,
    /// Closed stream.
    closed,
    /// Reports whether the state permits active stream processing.
    pub fn isActive(self: State) bool {
        return switch (self) {
            .open, .halfClosedLocal, .halfClosedRemote => true,
            else => false,
        };
    }
    /// Reports whether data can still be sent on the stream.
    pub fn canSendData(self: State) bool {
        return self == .open or self == .halfClosedRemote;
    }
    /// Reports whether headers can still be sent on the stream.
    pub fn canSendHeaders(self: State) bool {
        return switch (self) {
            .idle, .reservedLocal, .open, .halfClosedRemote => true,
            else => false,
        };
    }
    /// Reports whether data can still be received on the stream.
    pub fn canRecvData(self: State) bool {
        return self == .open or self == .halfClosedLocal;
    }
    /// Reports whether headers can still be received on the stream.
    pub fn canRecvHeaders(self: State) bool {
        return switch (self) {
            .idle, .reservedRemote, .open => true,
            else => false,
        };
    }
};

pub const DEFAULT_WINDOW_SIZE: i32 = 65535;
pub const MAX_WINDOW_DELTA: i32 = 0x7FFFFFFF;

/// One HTTP/2 stream with its flow-control windows.
pub const Stream = struct {
    id: u31,
    allocator: Allocator,
    state: State = .idle,

    // Flow control (RFC 9113 section 5.2)
    sendWindow: i64 = DEFAULT_WINDOW_SIZE,
    recvWindow: i64 = DEFAULT_WINDOW_SIZE,
    /// Bytes received but not yet credited back via WINDOW_UPDATE.
    recvPending: i64 = 0,

    endStreamSent: bool = false,
    /// Number of HEADERS blocks sent/received on this stream (initial or trailers).
    headersSent: u8 = 0,
    headersRecv: u8 = 0,
    /// A final (non-1xx) response has been received (client role).
    finalResponse: bool = false,
    /// A final (non-1xx) response has been sent (server role).
    finalResponseSent: bool = false,
    /// Final response status code, when applicable.
    responseStatus: u16 = 0,
    /// Request method was HEAD, or the peer sent HEAD (response body rules).
    requestIsHead: bool = false,
    /// Request method was CONNECT.
    requestIsConnect: bool = false,
    /// Declared content length, when the received message carried one.
    contentLength: ?u64 = null,
    /// Declared content length for the message this endpoint sends.
    sendContentLength: ?u64 = null,
    /// Application DATA bytes received so far.
    bodyBytes: u64 = 0,
    /// Application DATA bytes sent so far.
    bodyBytesSent: u64 = 0,
    /// This received message must not carry a body (HEAD/204/304/1xx/205).
    bodyForbidden: bool = false,
    /// The message this endpoint sends must not carry a body.
    sendBodyForbidden: bool = false,
    /// A trailer block has been received.
    trailersRecv: bool = false,
    /// A trailer block has been sent.
    trailersSent: bool = false,
    /// A header block for a closed/refused stream that must still be
    /// decoded to keep the connection-wide HPACK context synchronized.
    discardHeaders: bool = false,
    /// This stream holds one of the connection's concurrency slots.
    countedSlot: bool = false,

    /// Assembled header block fragments (HEADERS + CONTINUATION chain).
    headerBlock: ?std.ArrayList(u8) = null,

    /// Creates a new `Stream` from `id`.
    pub fn init(allocator: Allocator, id: u31) Stream {
        return .{ .id = id, .allocator = allocator };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Stream) void {
        if (self.headerBlock) |*b| b.deinit(self.allocator);
    }

    /// Transitions the stream state after sending headers.
    pub fn onSendHeaders(self: *Stream, endStream: bool) error{InvalidState}!void {
        if (!self.state.canSendHeaders()) return error.InvalidState;
        if (self.endStreamSent) return error.InvalidState;
        switch (self.state) {
            .idle => self.state = if (endStream) State.halfClosedLocal else State.open,
            .reservedLocal => self.state = if (endStream) .closed else .halfClosedRemote,
            .open => {
                if (endStream) self.state = .halfClosedLocal;
            },
            // Response/trailer headers on a half-closed(remote) stream do
            // not change our own direction; END_STREAM closes it.
            .halfClosedRemote => {
                if (endStream) self.state = .closed;
            },
            else => return error.InvalidState,
        }
        if (endStream) self.endStreamSent = true;
    }

    /// Transitions the stream state after sending data.
    pub fn onSendData(self: *Stream, endStream: bool) error{InvalidState}!void {
        if (!self.state.canSendData() or self.endStreamSent) return error.InvalidState;
        if (endStream) {
            // A sender that already received END_STREAM closes fully here
            // (mirrors onSendHeaders); otherwise it half-closes its side.
            // Getting this wrong leaks the stream (and, server-side, the
            // concurrency slot) forever.
            self.state = if (self.state == .halfClosedRemote) .closed else .halfClosedLocal;
            self.endStreamSent = true;
        }
    }

    /// Transitions the stream state after sending RST_STREAM.
    pub fn onSendRst(self: *Stream) void {
        self.state = .closed;
    }

    /// HTTP/2 stream receive errors.
    pub const RecvError = error{
        StreamClosed, // -> connection STREAM_CLOSED under strict handling
        ProtocolError,
    };

    /// Transitions the stream state after receiving headers.
    pub fn onRecvHeaders(self: *Stream, endStream: bool) RecvError!void {
        switch (self.state) {
            .idle => {
                self.state = if (endStream) .halfClosedRemote else .open;
            },
            .reservedRemote => {
                self.state = if (endStream) .closed else .halfClosedLocal;
            },
            .open => {
                if (endStream) {
                    self.state = .halfClosedRemote;
                }
            },
            .halfClosedLocal => {
                if (endStream) {
                    self.state = .closed;
                }
                // Trailers without END_STREAM on a half-closed(local) stream:
                // legal (we may still be sending).
            },
            .halfClosedRemote, .closed, .reservedLocal => return RecvError.StreamClosed,
        }
    }

    /// Transitions the stream state after receiving a data chunk.
    pub fn onRecvData(self: *Stream, endStream: bool) RecvError!void {
        switch (self.state) {
            .open => {
                if (endStream) {
                    self.state = .halfClosedRemote;
                }
            },
            .halfClosedLocal => {
                if (endStream) {
                    self.state = .closed;
                }
            },
            .idle, .reservedLocal, .reservedRemote => return RecvError.ProtocolError,
            .halfClosedRemote, .closed => return RecvError.StreamClosed,
        }
    }

    /// Transitions the stream state after receiving RST_STREAM.
    pub fn onRecvRst(self: *Stream) void {
        self.state = .closed;
    }

    /// WINDOW_UPDATE legality on this stream (increment validated by caller).
    pub fn canWindowUpdate(self: State) bool {
        return switch (self.state) {
            .idle, .closed => false,
            else => true,
        };
    }

    /// Flow-control credit accounting; returns false when overflow.
    pub fn creditSend(self: *Stream, n: i64) bool {
        self.sendWindow -= n;
        return self.sendWindow >= -MAX_WINDOW_DELTA;
    }

    /// Flow-control credit accounting. Returns false when the peer used
    /// more than the advertised window (a stream error of type
    /// FLOW_CONTROL_ERROR, RFC 9113 Section 6.9.1).
    pub fn consumeRecv(self: *Stream, n: i64) bool {
        self.recvWindow -= n;
        self.recvPending += n;
        return self.recvWindow >= 0;
    }
};

test "state transitions open path" {
    var s = Stream.init(std.testing.allocator, 1);
    defer s.deinit();
    try std.testing.expectEqual(State.idle, s.state);

    try s.onSendHeaders(false);
    try std.testing.expectEqual(State.open, s.state);
    try s.onSendData(false);
    try std.testing.expectEqual(State.open, s.state);

    try s.onSendData(true);
    try std.testing.expectEqual(State.halfClosedLocal, s.state);

    try s.onRecvHeaders(true); // trailers w/ END_STREAM closes
    try std.testing.expectEqual(State.closed, s.state);
}

test "data after full close is StreamClosed" {
    var s = Stream.init(std.testing.allocator, 3);
    defer s.deinit();
    try s.onSendHeaders(true); // -> halfClosedLocal
    try std.testing.expectEqual(State.halfClosedLocal, s.state);
    // Receiving DATA (no END_STREAM) on halfClosedLocal is legal.
    try s.onRecvData(false);
    // Peer sends END_STREAM too: fully closed.
    try s.onRecvData(true);
    try std.testing.expectEqual(State.closed, s.state);
    // Anything after that is a stream error.
    try std.testing.expectError(error.StreamClosed, s.onRecvData(false));
}

test "recv on idle is protocol error" {
    var s = Stream.init(std.testing.allocator, 5);
    defer s.deinit();
    try std.testing.expectError(error.ProtocolError, s.onRecvData(false));
}
