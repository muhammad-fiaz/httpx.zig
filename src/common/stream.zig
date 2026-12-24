//! Type-erased byte-stream transport.
//!
//! `Stream` is the single vtable shared by protocol code running over TCP,
//! TLS, or custom transports. The concrete transport owns its handle;
//! `Stream` only borrows it and never closes, frees, or resets it. The
//! `context` pointer must stay valid for every call and one stream supports
//! one concurrent reader and one concurrent writer.

const std = @import("std");

/// Type-erased byte-stream transport over a socket, TLS session, or custom transport.
pub const Stream = struct {
    /// Transport handle owned by the creator; must remain valid for every call.
    context: *anyopaque,
    /// Dispatch table; must remain valid for the lifetime of the stream.
    vtable: *const VTable,

    /// Operations a concrete transport must implement.
    pub const VTable = struct {
        /// Reads up to `buf.len` bytes; returns the count read, `0` at EOF.
        read: *const fn (context: *anyopaque, buf: []u8) anyerror!usize,
        /// Writes all of `bytes` or returns an error.
        writeAll: *const fn (context: *anyopaque, bytes: []const u8) anyerror!void,
        /// Applies a read timeout in milliseconds; `0` typically disables it.
        setReadTimeoutMs: *const fn (context: *anyopaque, timeoutMs: u32) void,
        /// Applies a write timeout in milliseconds; `0` typically disables it.
        setWriteTimeoutMs: *const fn (context: *anyopaque, timeoutMs: u32) void,
        /// Returns the peer address as text, or an empty slice if unknown.
        peerAddress: *const fn (context: *anyopaque) []const u8,
        /// Reports whether the transport encrypts traffic with TLS.
        isTls: *const fn (context: *anyopaque) bool,
    };

    /// Reads up to `buf.len` bytes. A partial read is normal; zero means EOF.
    pub fn read(self: Stream, buf: []u8) anyerror!usize {
        return self.vtable.read(self.context, buf);
    }

    /// Writes every byte or fails.
    pub fn writeAll(self: Stream, bytes: []const u8) anyerror!void {
        return self.vtable.writeAll(self.context, bytes);
    }

    /// Applies a read timeout in milliseconds through the transport.
    pub fn setReadTimeoutMs(self: Stream, timeoutMs: u32) void {
        self.vtable.setReadTimeoutMs(self.context, timeoutMs);
    }

    /// Applies a write timeout in milliseconds through the transport.
    pub fn setWriteTimeoutMs(self: Stream, timeoutMs: u32) void {
        self.vtable.setWriteTimeoutMs(self.context, timeoutMs);
    }

    /// Peer IP text, or an empty slice when unavailable.
    pub fn peerAddress(self: Stream) []const u8 {
        return self.vtable.peerAddress(self.context);
    }

    /// Reports whether the underlying transport is TLS-protected.
    pub fn isTls(self: Stream) bool {
        return self.vtable.isTls(self.context);
    }
};
