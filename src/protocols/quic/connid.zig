//! Connection ID registry for the local-endpoint view (RFC 9000 section
//! 5.1): tracks CIDs advertised by the PEER via NEW_CONNECTION_ID,
//! enforces uniqueness and retirePriorTo semantics, rotates the active
//! destination CID, and emits RETIRE_CONNECTION_ID exactly once per
//! retired sequence.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// QUIC connection ID errors.
pub const Error = error{
    ProtocolViolation,
    CidLimitExceeded,
    OutOfMemory,
    NotFound,
};

pub const MAX_CID_LEN = 20;

/// Entry record.
pub const Entry = struct {
    sequence: u64,
    cid: [MAX_CID_LEN]u8,
    cidLen: u8,
    statelessResetToken: [16]u8,
    retired: bool = false,
    /// RETIRE_CONNECTION_ID already queued for this sequence.
    retireSent: bool = false,

    /// Returns the connection ID bytes stored in this registry entry.
    pub fn cidSlice(self: *const Entry) []const u8 {
        return self.cid[0..self.cidLen];
    }
};

/// Outcome of processing one NEW_CONNECTION_ID frame.
pub const NewCidResult = struct {
    /// Sequence numbers needing RETIRE_CONNECTION_ID frames.
    newlyRetiredBuf: [32]u64 = undefined,
    /// Newly retired length. Defaults to `0`.
    newlyRetiredLen: usize = 0,
    /// True when more entries were retired than fit in `newlyRetiredBuf`.
    /// Callers can drain remaining sequences via `Registry.drainPendingRetire()`.
    moreRetired: bool = false,
    /// True when the ACTIVE destination CID was rotated.
    rotated: bool = false,

    /// Returns sequence numbers queued for retirement by this update.
    pub fn newlyRetired(self: *const NewCidResult) []const u64 {
        return self.newlyRetiredBuf[0..self.newlyRetiredLen];
    }
};

/// Connection ID registry.
pub const Registry = struct {
    allocator: Allocator,
    entries: std.ArrayList(Entry) = .empty,
    /// Sequence of our currently preferred destination CID.
    activeSeq: u64 = 0,
    haveActive: bool = false,
    /// Highest `retirePriorTo` seen from the peer (monotonic per RFC 9000 §19.15).
    maxRetirePriorTo: u64 = 0,
    /// Peer's advertised limit (activeConnectionIdLimit).
    peerCidLimit: u64 = 2,

    /// Creates a new `Registry`.
    pub fn init(allocator: Allocator) Registry {
        return .{ .allocator = allocator };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Registry) void {
        self.entries.deinit(self.allocator);
    }

    fn findBySeq(self: *Registry, seq: u64) ?*Entry {
        for (self.entries.items) |*e| {
            if (e.sequence == seq) return e;
        }
        return null;
    }

    /// Handles a NEW_CONNECTION_ID frame. Returns retirement actions.
    pub fn onNewConnectionId(
        self: *Registry,
        sequence: u64,
        retirePriorTo: u64,
        cid: []const u8,
        token: *const [16]u8,
    ) Error!NewCidResult {
        var res: NewCidResult = .{};

        // RFC 9000 19.15: retirePriorTo must not exceed sequence.
        if (retirePriorTo > sequence) return Error.ProtocolViolation;
        if (cid.len == 0 or cid.len > MAX_CID_LEN) return Error.ProtocolViolation;

        if (retirePriorTo > self.maxRetirePriorTo) {
            self.maxRetirePriorTo = retirePriorTo;
        }
        const effectiveRetire = self.maxRetirePriorTo;

        // Apply effectiveRetire first (RFC 9000 Section 19.15) so entries
        // retired by this frame do not count against activeConnectionIdLimit
        // when validating the newly advertised CID.
        for (self.entries.items) |*e| {
            if (e.sequence < effectiveRetire) {
                e.retired = true;
                if (!e.retireSent) {
                    if (res.newlyRetiredLen < res.newlyRetiredBuf.len) {
                        e.retireSent = true;
                        res.newlyRetiredBuf[res.newlyRetiredLen] = e.sequence;
                        res.newlyRetiredLen += 1;
                    } else {
                        res.moreRetired = true;
                    }
                }
            }
        }

        if (self.findBySeq(sequence)) |existing| {
            // Re-transmission: MUST match exactly. Never resurrect retired entries.
            if (!std.mem.eql(u8, existing.cidSlice(), cid) or
                !std.mem.eql(u8, existing.statelessResetToken[0..], token))
            {
                return Error.ProtocolViolation;
            }
        } else {
            // Distinct sequences must carry distinct CIDs.
            for (self.entries.items) |*e| {
                if (std.mem.eql(u8, e.cidSlice(), cid)) return Error.ProtocolViolation;
            }

            // Ignore newly received CIDs that are already below maxRetirePriorTo
            // except to ensure retirement is queued.
            const alreadyRetired = sequence < effectiveRetire;

            // Bound outstanding un-retired CIDs by the peer's limit + slack.
            if (!alreadyRetired) {
                var live: u64 = 0;
                for (self.entries.items) |*e| {
                    if (!e.retired) live += 1;
                }
                if (live >= @max(self.peerCidLimit, 2)) {
                    // Retire the oldest non-active entry to make room and queue its RETIRE frame.
                    var oldestIdx: ?usize = null;
                    for (self.entries.items, 0..) |*e, i| {
                        if (!e.retired and e.sequence != self.activeSeq) {
                            if (oldestIdx == null or e.sequence < self.entries.items[oldestIdx.?].sequence) {
                                oldestIdx = i;
                            }
                        }
                    }
                    if (oldestIdx) |oi| {
                        self.entries.items[oi].retired = true;
                        if (!self.entries.items[oi].retireSent) {
                            if (res.newlyRetiredLen < res.newlyRetiredBuf.len) {
                                self.entries.items[oi].retireSent = true;
                                res.newlyRetiredBuf[res.newlyRetiredLen] = self.entries.items[oi].sequence;
                                res.newlyRetiredLen += 1;
                            } else {
                                res.moreRetired = true;
                            }
                        }
                    } else {
                        return Error.CidLimitExceeded;
                    }
                }
            }

            var retireSent = false;
            if (alreadyRetired) {
                if (res.newlyRetiredLen < res.newlyRetiredBuf.len) {
                    retireSent = true;
                    res.newlyRetiredBuf[res.newlyRetiredLen] = sequence;
                    res.newlyRetiredLen += 1;
                } else {
                    res.moreRetired = true;
                }
            }

            try self.entries.append(self.allocator, .{
                .sequence = sequence,
                .cid = blk: {
                    var c: [MAX_CID_LEN]u8 = undefined;
                    @memcpy(c[0..cid.len], cid);
                    break :blk c;
                },
                .cidLen = @intCast(cid.len),
                .statelessResetToken = token.*,
                .retired = alreadyRetired,
                .retireSent = retireSent,
            });
        }

        // Rotate away from an actively-retired CID.
        if (self.haveActive and self.activeSeq < effectiveRetire) {
            if (self.pickReplacement(effectiveRetire)) |newSeq| {
                self.activeSeq = newSeq;
                res.rotated = true;
            } else {
                return Error.CidLimitExceeded;
            }
        } else if (!self.haveActive and sequence >= effectiveRetire) {
            self.activeSeq = sequence;
            self.haveActive = true;
        }

        return res;
    }

    /// Drains any retired CID sequence numbers that have not yet been emitted.
    pub fn drainPendingRetire(self: *Registry, out: []u64) usize {
        var n: usize = 0;
        for (self.entries.items) |*e| {
            if (n >= out.len) break;
            if (e.retired and !e.retireSent) {
                e.retireSent = true;
                out[n] = e.sequence;
                n += 1;
            }
        }
        return n;
    }

    fn pickReplacement(self: *Registry, above: u64) ?u64 {
        var best: ?u64 = null;
        for (self.entries.items) |*e| {
            if (!e.retired and e.sequence >= above) {
                if (best == null or e.sequence < best.?) best = e.sequence;
            }
        }
        return best;
    }

    /// Returns the current active destination connection ID bytes, or `null`.
    pub fn activeCid(self: *const Registry) ?[]const u8 {
        if (!self.haveActive) return null;
        const e = self.findBySeqConst(self.activeSeq) orelse return null;
        if (e.retired) return null;
        return e.cidSlice();
    }

    /// Returns the current active destination connection ID token, or `null`.
    pub fn activeToken(self: *const Registry) ?[16]u8 {
        if (!self.haveActive) return null;
        const e = self.findBySeqConst(self.activeSeq) orelse return null;
        return e.statelessResetToken;
    }

    fn findBySeqConst(self: *const Registry, seq: u64) ?*const Entry {
        for (self.entries.items) |*e| {
            if (e.sequence == seq) return e;
        }
        return null;
    }
};

// Tests

test "initial NEW_CONNECTION_ID becomes active" {
    var r = Registry.init(std.testing.allocator);
    defer r.deinit();
    var tok: [16]u8 = @splat(0xAA);

    const res = try r.onNewConnectionId(0, 0, &.{ 1, 2, 3, 4 }, &tok);
    try std.testing.expectEqual(@as(usize, 0), res.newlyRetired().len);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, r.activeCid().?);
}

test "retransmission must match exactly" {
    var r = Registry.init(std.testing.allocator);
    defer r.deinit();
    var tok: [16]u8 = @splat(0);
    _ = try r.onNewConnectionId(1, 0, &.{ 9, 9 }, &tok);

    // Same seq + same cid: OK.
    _ = try r.onNewConnectionId(1, 0, &.{ 9, 9 }, &tok);
    // Same seq + different cid: violation.
    try std.testing.expectError(Error.ProtocolViolation, r.onNewConnectionId(1, 0, &.{ 8, 8 }, &tok));
}

test "distinct sequences cannot share a CID" {
    var r = Registry.init(std.testing.allocator);
    defer r.deinit();
    var tok: [16]u8 = @splat(7);
    _ = try r.onNewConnectionId(1, 0, &.{ 5, 5 }, &tok);
    try std.testing.expectError(Error.ProtocolViolation, r.onNewConnectionId(2, 0, &.{ 5, 5 }, &tok));
}

test "retirePriorTo rotates active and queues retirements" {
    var r = Registry.init(std.testing.allocator);
    defer r.deinit();
    r.peerCidLimit = 4;
    var tok: [16]u8 = @splat(1);

    _ = try r.onNewConnectionId(0, 0, &.{ 0xA0, 0xA0 }, &tok); // active
    _ = try r.onNewConnectionId(1, 0, &.{ 0xA1, 0xA1 }, &tok);
    _ = try r.onNewConnectionId(2, 0, &.{ 0xA2, 0xA2 }, &tok);

    // Peer demands retiring everything below seq 2 -> active (0) must move.
    const res = try r.onNewConnectionId(3, 2, &.{ 0xA3, 0xA3 }, &tok);
    try std.testing.expect(res.rotated);
    try std.testing.expectEqual(@as(u64, 2), r.activeSeq);
    try std.testing.expectEqualSlices(u8, &.{ 0xA2, 0xA2 }, r.activeCid().?);

    // Sequences 0 and 1 queued for RETIRE_CONNECTION_ID exactly once each.
    const retired = res.newlyRetired();
    try std.testing.expectEqual(@as(usize, 2), retired.len);

    // A repeat of the same frame must NOT re-queue retirements.
    const res2 = try r.onNewConnectionId(3, 2, &.{ 0xA3, 0xA3 }, &tok);
    try std.testing.expectEqual(@as(usize, 0), res2.newlyRetired().len);
}

test "exceeding peerCidLimit retires oldest non-active CID and queues retirement" {
    var r = Registry.init(std.testing.allocator);
    defer r.deinit();
    var tok: [16]u8 = @splat(3);
    _ = try r.onNewConnectionId(0, 0, &.{ 0xB0, 0xB0 }, &tok);
    _ = try r.onNewConnectionId(1, 0, &.{ 0xB1, 0xB1 }, &tok);
    const res = try r.onNewConnectionId(2, 0, &.{ 0xB2, 0xB2 }, &tok);
    try std.testing.expectEqualSlices(u64, &.{1}, res.newlyRetired());
    try std.testing.expect(r.findBySeq(1).?.retired);
}

test "invalid retirePriorTo rejected" {
    var r = Registry.init(std.testing.allocator);
    defer r.deinit();
    var tok: [16]u8 = @splat(0);
    try std.testing.expectError(
        Error.ProtocolViolation,
        r.onNewConnectionId(1, 5, &.{ 1, 1 }, &tok), // rpt > sequence
    );
    try std.testing.expectError(
        Error.ProtocolViolation,
        r.onNewConnectionId(1, 0, &.{}, &tok), // zero-length CID
    );
}

test "retired CID stays retired on retransmission and decreasing retirePriorTo" {
    var r = Registry.init(std.testing.allocator);
    defer r.deinit();
    var tok: [16]u8 = @splat(2);
    _ = try r.onNewConnectionId(0, 0, &.{ 1, 0 }, &tok);
    _ = try r.onNewConnectionId(1, 0, &.{ 2, 0 }, &tok);
    _ = try r.onNewConnectionId(2, 1, &.{ 3, 0 }, &tok);
    // Retransmit retired seq 0 with lower retirePriorTo: must stay retired.
    const r2 = try r.onNewConnectionId(0, 0, &.{ 1, 0 }, &tok);
    try std.testing.expectEqual(@as(usize, 0), r2.newlyRetired().len);
    try std.testing.expect(r.findBySeq(0).?.retired);
}
