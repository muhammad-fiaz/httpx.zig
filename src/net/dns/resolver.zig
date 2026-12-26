//! DNS client: message encoding/decoding and resolution over UDP with TCP
//! fallback on truncation (RFC 1035).
//!
//! Supports A, AAAA, CNAME record types. DoT and DoH layer on top of this.
//!
//! References:
//!   - RFC 1035 — Domain Names - Implementation and Specification
//!   - RFC 1035 Section 4.1.1 — Header Format
//!   - RFC 1035 Section 4.1.2 — Question Section
//!   - RFC 1035 Section 4.1.3 — Resource Record Format
//!   - RFC 3596 — DNS Extensions to Support IPv6
//!   - RFC 1034 — Domain Names: Concepts and Facilities

const std = @import("std");
const dnsRoot = @This();
const builtin = @import("builtin");
const clock = @import("../../common/root.zig").clock;
const Allocator = std.mem.Allocator;
const net = std.Io.net;
const udpMod = @import("../../sockets/root.zig").udp;
const tcpMod = @import("../../sockets/root.zig").tcp;
const sysMod = @import("../../sockets/sys.zig");
const tlsClientMod = @import("../../protocols/tls/client.zig");
const addressMod = @import("../address.zig");
const cacheMod = @import("cache.zig");
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

/// DNS response cache: `httpx.dns.Cache` is the one canonical path.
pub const Cache = cacheMod.Cache;
pub const CacheConfig = cacheMod.Config;
pub const LookupError = cacheMod.LookupError;

/// DNS resource record types understood by the resolver.
pub const RecordType = enum(u16) {
    /// Ipv4 address record.
    a = 1,
    /// Name server record.
    ns = 2,
    /// Canonical name record.
    cname = 5,
    /// Start of authority record.
    soa = 6,
    /// Pointer record.
    ptr = 12,
    /// Mail exchange record.
    mx = 15,
    /// Text record.
    txt = 16,
    /// Ipv6 address record.
    aaaa = 28,
    /// Service locator record.
    srv = 33,
    /// Unknown or unsupported record type.
    _,
};

/// DNS query class.
pub const Class = struct {
    pub const IN: u16 = 1;
};

/// DNS response codes (RCODEs).
pub const Rcode = enum(u4) {
    /// No error.
    noError = 0,
    /// Format error in the query.
    formatError = 1,
    /// Server failure.
    serverFailure = 2,
    /// Name does not exist.
    nameError = 3,
    /// Operation not implemented.
    notImplemented = 4,
    /// Query refused.
    refused = 5,
    /// Unrecognized response code.
    _,
};

pub const HEADER_SIZE = 12;
const DNS_QUERY_TIMEOUT_MS: u64 = 5_000;

/// Packed DNS header flag bits.
pub const Flags = packed struct(u16) {
    qr: u1 = 0,
    opcode: u4 = 0,
    aa: u1 = 0,
    tc: u1 = 0,
    rd: u1 = 1,
    ra: u1 = 0,
    z: u3 = 0,
    rcode: u4 = 0,
};

/// Fixed DNS wire-format header.
pub const Header = extern struct {
    id: u16,
    flags: u16,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,

    /// Reads bytes into the destination buffer.
    pub fn read(data: *const [HEADER_SIZE]u8) Header {
        return .{
            .id = std.mem.readInt(u16, data[0..2], .big),
            .flags = std.mem.readInt(u16, data[2..4], .big),
            .qdcount = std.mem.readInt(u16, data[4..6], .big),
            .ancount = std.mem.readInt(u16, data[6..8], .big),
            .nscount = std.mem.readInt(u16, data[8..10], .big),
            .arcount = std.mem.readInt(u16, data[10..12], .big),
        };
    }

    /// Writes bytes from the source buffer.
    pub fn write(self: *const Header, out: *[HEADER_SIZE]u8) void {
        std.mem.writeInt(u16, out[0..2], self.id, .big);
        std.mem.writeInt(u16, out[2..4], self.flags, .big);
        std.mem.writeInt(u16, out[4..6], self.qdcount, .big);
        std.mem.writeInt(u16, out[6..8], self.ancount, .big);
        std.mem.writeInt(u16, out[8..10], self.nscount, .big);
        std.mem.writeInt(u16, out[10..12], self.arcount, .big);
    }
};

/// Encodes a QNAME as length-prefixed labels.
pub fn encodeName(out: []u8, name: []const u8) !usize {
    var pos: usize = 0;
    if (name.len == 0 or std.mem.eql(u8, name, ".")) {
        if (out.len == 0) return error.NameTooLong;
        out[0] = 0;
        return 1;
    }
    const trimmed = if (std.mem.endsWith(u8, name, ".")) name[0 .. name.len - 1] else name;
    var it = std.mem.splitScalar(u8, trimmed, '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63) return error.NameTooLong;
        const needed = std.math.add(usize, pos, label.len + 1) catch return error.NameTooLong;
        if (needed >= out.len or needed >= 255) return error.NameTooLong;
        out[pos] = @intCast(label.len);
        pos += 1;
        @memcpy(out[pos..][0..label.len], label);
        pos += label.len;
    }
    if (pos >= out.len or pos >= 255) return error.NameTooLong;
    out[pos] = 0; // root label
    return pos + 1;
}

/// DNS question section entry.
pub const Question = struct {
    name: []const u8,
    qtype: RecordType,
    qclass: u16 = 1,

    /// Encodes question section appended to header.
    pub fn encode(self: *const Question, out: []u8) !usize {
        const pos = try encodeName(out, self.name);
        if (pos + 4 > out.len) return error.NameTooLong;
        std.mem.writeInt(u16, out[pos..][0..2], @backingInt(self.qtype), .big);
        std.mem.writeInt(u16, out[pos + 2 ..][0 .. 4 - 2], self.qclass, .big);
        return pos + 4;
    }
};

/// Decodes a possibly-compressed domain name starting at offset.
/// Returns allocated string; advances offset past encoded form.
pub fn decodeName(allocator: Allocator, msg: []const u8, offset: *usize, depth: u8) ![]u8 {
    if (depth > 10) return error.TooManyPointers;

    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    var pos = offset.*;
    var jumped = false;
    var guard: usize = 0;
    var ptrJumps: usize = 0;

    while (true) {
        if (guard > 255) return error.NameLoop;
        guard += 1;
        if (pos >= msg.len) return error.Truncated;

        const len = msg[pos];
        if (len == 0) {
            if (!jumped) offset.* = pos + 1;
            break;
        }
        switch (len & 0xC0) {
            0xC0 => { // pointer
                if (pos + 1 >= msg.len) return error.Truncated;
                ptrJumps += 1;
                if (ptrJumps + depth > 10) return error.TooManyPointers;
                const ptr = (@as(usize, len & 0x3F) << 8) | msg[pos + 1];
                // RFC 1035 compression pointers refer to a prior occurrence
                // in the message. Forward/self references are malformed and
                // can reinterpret arbitrary later packet bytes as a name.
                if (ptr >= pos) return error.BadPointer;
                if (!jumped) offset.* = pos + 2;
                jumped = true;
                pos = ptr;
                continue;
            },
            0x40, 0x80 => return error.BadLabel, // extended/reserved labels unsupported
            else => {},
        }
        if (pos + 1 + len > msg.len) return error.Truncated;
        const separator: usize = @intFromBool(out.items.len > 0);
        const expandedLen = std.math.add(usize, out.items.len, separator + len) catch return error.NameTooLong;
        // DNS names are limited to 255 wire octets, which permits at most
        // 253 bytes of labels plus textual dots (excluding the root octet).
        if (expandedLen > 253) return error.NameTooLong;
        if (separator != 0) try out.append(allocator, '.');
        try out.appendSlice(allocator, msg[pos + 1 ..][0..len]);
        if (!jumped) {} // stay in normal flow until terminator or pointer
        pos += 1 + len;
    }

    return out.toOwnedSlice(allocator);
}

/// Parsed MX (mail exchange) resource record data (RFC 1035 Section 3.3.9).
pub const MxRecord = struct {
    preference: u16,
    exchange: []u8,

    pub fn deinit(self: *MxRecord, allocator: Allocator) void {
        allocator.free(self.exchange);
    }
};

/// Parsed SRV (service location) resource record data (RFC 2782).
pub const SrvRecord = struct {
    priority: u16,
    weight: u16,
    port: u16,
    target: []u8,

    pub fn deinit(self: *SrvRecord, allocator: Allocator) void {
        allocator.free(self.target);
    }
};

/// Resource record record.
pub const ResourceRecord = struct {
    name: []u8,
    rtype: RecordType,
    ttl: u32,
    /// For A/AAAA: raw address bytes (4 or 16). Otherwise empty.
    addrBytes: [16]u8 = (@as([16]u8, @splat(0))),
    /// Addr length. Defaults to `0`.
    addrLen: usize = 0,
    /// Canonical target for CNAME records, owned by the record.
    cname: ?[]u8 = null,
    /// Authoritative nameserver domain for NS records, owned by the record.
    ns: ?[]u8 = null,
    /// Domain name pointer for PTR records, owned by the record.
    ptr: ?[]u8 = null,
    /// Mail exchange payload for MX records, owned by the record.
    mx: ?MxRecord = null,
    /// Concatenated character-string payload for TXT records, owned by the record.
    txt: ?[]u8 = null,
    /// Service locator payload for SRV records, owned by the record.
    srv: ?SrvRecord = null,

    /// Releases resources owned by this instance.
    pub fn deinit(self: *ResourceRecord, allocator: Allocator) void {
        allocator.free(self.name);
        if (self.cname) |target| allocator.free(target);
        if (self.ns) |nsTarget| allocator.free(nsTarget);
        if (self.ptr) |ptrTarget| allocator.free(ptrTarget);
        if (self.mx) |*mxRec| mxRec.deinit(allocator);
        if (self.txt) |txtData| allocator.free(txtData);
        if (self.srv) |*srvRec| srvRec.deinit(allocator);
    }

    /// Formats the address for A/AAAA records.
    pub fn formatAddress(self: *const ResourceRecord, buf: []u8) ![]const u8 {
        switch (self.rtype) {
            .a => {
                if (self.addrLen != 4) return error.NotAnAddress;
                return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{
                    self.addrBytes[0], self.addrBytes[1],
                    self.addrBytes[2], self.addrBytes[3],
                });
            },
            .aaaa => {
                if (self.addrLen != 16) return error.NotAnAddress;
                const addr = addressMod.Address{ .family = .ip6, .bytes = self.addrBytes, .port = 0 };
                const s = addr.formatBuf(buf);
                if (s.len == 0) return error.NoSpaceLeft;
                return s;
            },
            else => return error.NotAnAddress,
        }
    }
};

/// Parsed DNS response with questions and answers.
pub const Response = struct {
    id: u16,
    rcode: Rcode,
    answers: []ResourceRecord,
    allocator: Allocator,

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Response) void {
        for (self.answers) |*r| r.deinit(self.allocator);
        self.allocator.free(self.answers);
    }
};

/// Parses a full DNS response message.
pub fn parseResponse(allocator: Allocator, msg: []const u8) !Response {
    if (msg.len < HEADER_SIZE) return error.Truncated;
    const hdr = Header.read(msg[0..HEADER_SIZE]);
    const flagsRaw = hdr.flags;
    const rcode: Rcode = @fromBackingInt(@intCast(@as(u4, @truncate(flagsRaw))));

    var answers = std.ArrayList(ResourceRecord).empty;
    errdefer {
        for (answers.items) |*rr| rr.deinit(allocator);
        answers.deinit(allocator);
    }

    var offset: usize = HEADER_SIZE;

    // Skip questions
    var qi: usize = 0;
    while (qi < hdr.qdcount) : (qi += 1) {
        const qname = try decodeName(allocator, msg, &offset, 0);
        allocator.free(qname);
        offset += 4; // qtype + qclass
        if (offset > msg.len) return error.Truncated;
    }

    // Parse answers
    var ai: usize = 0;
    while (ai < hdr.ancount) : (ai += 1) {
        const name = try decodeName(allocator, msg, &offset, 0);
        if (offset + 10 > msg.len) {
            allocator.free(name);
            return error.Truncated;
        }
        const rtypeRaw = std.mem.readInt(u16, msg[offset..][0..2], .big);
        const rrClass = std.mem.readInt(u16, msg[offset + 2 ..][0..2], .big);
        const ttl = std.mem.readInt(u32, msg[offset + 4 ..][0 .. 8 - 4], .big);
        const rdlength = std.mem.readInt(u16, msg[offset + 8 ..][0 .. 10 - 8], .big);
        offset += 10;

        if (offset + rdlength > msg.len) {
            allocator.free(name);
            return error.Truncated;
        }

        var rr = ResourceRecord{
            .name = name,
            .rtype = @fromBackingInt(@intCast(rtypeRaw)),
            .ttl = ttl,
        };

        // This resolver returns IN address data only. In particular, never
        // allow a non-IN CNAME to extend the accepted answer-name chain.
        if ((rr.rtype == .a or rr.rtype == .aaaa or rr.rtype == .cname) and rrClass != Class.IN) {
            allocator.free(name);
            return error.InvalidRecordClass;
        }

        switch (rr.rtype) {
            .a => {
                if (rdlength != 4) {
                    allocator.free(name);
                    return error.InvalidRecordLength;
                }
                @memcpy(rr.addrBytes[0..4], msg[offset..][0..4]);
                rr.addrLen = 4;
            },
            .aaaa => {
                if (rdlength != 16) {
                    allocator.free(name);
                    return error.InvalidRecordLength;
                }
                @memcpy(rr.addrBytes[0..16], msg[offset..][0..16]);
                rr.addrLen = 16;
            },
            .cname => {
                var nameOffset = offset;
                const target = decodeName(allocator, msg, &nameOffset, 0) catch |err| {
                    allocator.free(name);
                    return err;
                };
                if (nameOffset != offset + rdlength) {
                    allocator.free(target);
                    allocator.free(name);
                    return error.InvalidRecordLength;
                }
                rr.cname = target;
            },
            .ns => {
                var nameOffset = offset;
                const target = decodeName(allocator, msg, &nameOffset, 0) catch |err| {
                    allocator.free(name);
                    return err;
                };
                if (nameOffset != offset + rdlength) {
                    allocator.free(target);
                    allocator.free(name);
                    return error.InvalidRecordLength;
                }
                rr.ns = target;
            },
            .ptr => {
                var nameOffset = offset;
                const target = decodeName(allocator, msg, &nameOffset, 0) catch |err| {
                    allocator.free(name);
                    return err;
                };
                if (nameOffset != offset + rdlength) {
                    allocator.free(target);
                    allocator.free(name);
                    return error.InvalidRecordLength;
                }
                rr.ptr = target;
            },
            .mx => {
                if (rdlength < 3) {
                    allocator.free(name);
                    return error.InvalidRecordLength;
                }
                const pref = std.mem.readInt(u16, msg[offset..][0..2], .big);
                var nameOffset = offset + 2;
                const exchange = decodeName(allocator, msg, &nameOffset, 0) catch |err| {
                    allocator.free(name);
                    return err;
                };
                if (nameOffset != offset + rdlength) {
                    allocator.free(exchange);
                    allocator.free(name);
                    return error.InvalidRecordLength;
                }
                rr.mx = .{ .preference = pref, .exchange = exchange };
            },
            .txt => {
                const rdataEnd = offset + rdlength;
                var txtPos = offset;
                var txtOut = std.ArrayList(u8).empty;
                errdefer txtOut.deinit(allocator);
                while (txtPos < rdataEnd) {
                    const chunkLen = msg[txtPos];
                    txtPos += 1;
                    if (txtPos + chunkLen > rdataEnd) {
                        txtOut.deinit(allocator);
                        allocator.free(name);
                        return error.InvalidRecordLength;
                    }
                    txtOut.appendSlice(allocator, msg[txtPos..][0..chunkLen]) catch |err| {
                        txtOut.deinit(allocator);
                        allocator.free(name);
                        return err;
                    };
                    txtPos += chunkLen;
                }
                rr.txt = txtOut.toOwnedSlice(allocator) catch |err| {
                    txtOut.deinit(allocator);
                    allocator.free(name);
                    return err;
                };
            },
            .srv => {
                if (rdlength < 7) {
                    allocator.free(name);
                    return error.InvalidRecordLength;
                }
                const prio = std.mem.readInt(u16, msg[offset..][0..2], .big);
                const weight = std.mem.readInt(u16, msg[offset + 2 ..][0..2], .big);
                const portVal = std.mem.readInt(u16, msg[offset + 4 ..][0..2], .big);
                var nameOffset = offset + 6;
                const target = decodeName(allocator, msg, &nameOffset, 0) catch |err| {
                    allocator.free(name);
                    return err;
                };
                if (nameOffset != offset + rdlength) {
                    allocator.free(target);
                    allocator.free(name);
                    return error.InvalidRecordLength;
                }
                rr.srv = .{ .priority = prio, .weight = weight, .port = portVal, .target = target };
            },
            else => {}, // other record types: skip rdata
        }
        offset += rdlength;

        try answers.append(allocator, rr);
        // Note: names are freed by Response.deinit via each RR.
    }

    return .{
        .id = hdr.id,
        .rcode = rcode,
        .answers = try answers.toOwnedSlice(allocator),
        .allocator = allocator,
    };
}

/// Builds a standard recursive query packet.
pub fn buildQuery(allocator: Allocator, id: u16, name: []const u8, qtype: RecordType) ![]u8 {
    var q = Question{ .name = name, .qtype = qtype };

    var scratch: [HEADER_SIZE + 260]u8 = undefined;
    if (name.len > 255) return error.NameTooLong;
    const flags: u16 = @as(u16, @bitCast(Flags{})); // rd=1, rest default
    const hdr = Header{
        .id = id,
        .flags = flags,
        .qdcount = 1,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    };
    hdr.write(scratch[0..HEADER_SIZE]);

    const qlen = try q.encode(scratch[HEADER_SIZE..]);
    return allocator.dupe(u8, scratch[0 .. HEADER_SIZE + qlen]);
}

test "encode name simple" {
    var buf: [64]u8 = undefined;
    const n = try encodeName(&buf, "www.example.com");
    try std.testing.expectEqualSlices(u8, &.{ 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 }, buf[0..n]);
}

test "encode name enforces DNS label and wire length limits" {
    var buf: [512]u8 = undefined;
    var longLabel: [64]u8 = @splat('a');
    try std.testing.expectError(error.NameTooLong, encodeName(&buf, &longLabel));
    try std.testing.expectError(error.NameTooLong, encodeName(&buf, "a..b"));

    var maxName: [253]u8 = @splat('a');
    // Label lengths 63.63.63.61 produce the maximum 255-octet wire name.
    @memset(maxName[63..64], '.');
    @memset(maxName[127..128], '.');
    @memset(maxName[191..192], '.');
    try std.testing.expectEqual(@as(usize, 255), try encodeName(&buf, &maxName));
    var tooLongName: [255]u8 = @splat('a');
    @memset(tooLongName[63..64], '.');
    @memset(tooLongName[127..128], '.');
    @memset(tooLongName[191..192], '.');
    try std.testing.expectError(error.NameTooLong, encodeName(&buf, &tooLongName));
}

test "DNS response question correlation rejects unsolicited packets" {
    const a = std.testing.allocator;
    const query = try buildQuery(a, 0x1234, "example.com", .a);
    defer a.free(query);
    const response = try a.dupe(u8, query);
    defer a.free(response);
    response[2] = 0x81;
    response[3] = 0x80;

    try validateResponseQuestion(a, response, 0x1234, "EXAMPLE.COM.", .a);
    try std.testing.expectError(error.InvalidResponse, validateResponseQuestion(a, response, 0x1235, "example.com", .a));
    try std.testing.expectError(error.InvalidResponse, validateResponseQuestion(a, response, 0x1234, "other.example", .a));
    try std.testing.expectError(error.InvalidResponse, validateResponseQuestion(a, response, 0x1234, "example.com", .aaaa));
    // Authoritative answers (AA=1) are valid responses.
    response[2] = 0x84;
    try validateResponseQuestion(a, response, 0x1234, "example.com", .a);
    // A query packet (QR=0) or non-zero opcode is not.
    response[2] = 0x01;
    try std.testing.expectError(error.InvalidResponse, validateResponseQuestion(a, response, 0x1234, "example.com", .a));
    response[2] = 0x89;
    try std.testing.expectError(error.InvalidResponse, validateResponseQuestion(a, response, 0x1234, "example.com", .a));
    response[2] = 0x01; // query packet, not a response
    try std.testing.expectError(error.InvalidResponse, validateResponseQuestion(a, response, 0x1234, "example.com", .a));
}

test "DNS rejects reserved labels and malformed address record lengths" {
    const a = std.testing.allocator;
    var badLabelOffset: usize = 0;
    try std.testing.expectError(error.BadLabel, decodeName(a, &.{0x80}, &badLabelOffset, 0));

    const malformed = [_]u8{
        0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x03, 1,
        2,    3,
    };
    try std.testing.expectError(error.InvalidRecordLength, parseResponse(a, &malformed));
}

test "DNS rejects non-IN address and CNAME answer records" {
    const a = std.testing.allocator;
    // One IN question followed by a CHAOS-class A answer for the same owner.
    var msg = std.ArrayList(u8).empty;
    defer msg.deinit(a);
    try msg.appendSlice(a, &.{ 0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 });
    try msg.appendSlice(a, &.{ 0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01 });
    try msg.appendSlice(a, &.{ 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4 });
    try std.testing.expectError(error.InvalidRecordClass, parseResponse(a, msg.items));
}

test "DNS rejects forward and self-referential compression pointers" {
    const a = std.testing.allocator;
    var forwardOffset: usize = 0;
    try std.testing.expectError(error.BadPointer, decodeName(a, &.{ 0xC0, 0x02, 0x00 }, &forwardOffset, 0));
    var selfOffset: usize = 1;
    try std.testing.expectError(error.BadPointer, decodeName(a, &.{ 0x00, 0xC0, 0x01 }, &selfOffset, 0));
}

test "DNS rejects expanded names beyond the wire-format limit" {
    const a = std.testing.allocator;
    var msg: [257]u8 = undefined;
    var pos: usize = 0;
    for (0..4) |_| {
        msg[pos] = 63;
        pos += 1;
        @memset(msg[pos .. pos + 63], 'a');
        pos += 63;
    }
    msg[pos] = 0;
    pos += 1;
    var offset: usize = 0;
    try std.testing.expectError(error.NameTooLong, decodeName(a, msg[0..pos], &offset, 0));
}

const DnsTcpTestServer = struct {
    listener: *tcpMod.Listener,
    io: std.Io,
};

const DnsUdpTruncatedServer = struct {
    socket: *udpMod.Socket,
};

fn runDnsUdpTruncatedServer(ctx: *DnsUdpTruncatedServer) void {
    var request: [512]u8 = undefined;
    const rx = ctx.socket.receive(&request) catch return;
    if (rx.data.len < HEADER_SIZE or rx.data.len > request.len) return;
    var response: [512]u8 = undefined;
    @memcpy(response[0..rx.data.len], rx.data);
    response[2] = 0x83; // response, recursion available, truncated
    response[3] = 0x80;
    ctx.socket.sendTo(&rx.from, response[0..rx.data.len]) catch return;
}

fn runDnsTcpTestServer(ctx: *DnsTcpTestServer) void {
    var socket = ctx.listener.accept(ctx.io) catch return;
    defer socket.close();
    var requestPrefix: [2]u8 = undefined;
    readDnsExact(&socket, &requestPrefix) catch return;
    const requestLen = std.mem.readInt(u16, &requestPrefix, .big);
    if (requestLen < HEADER_SIZE or requestLen > 512) return;
    var request: [512]u8 = undefined;
    readDnsExact(&socket, request[0..requestLen]) catch return;
    // Echo the query as a successful response with zero answers.
    request[2] = 0x81;
    request[3] = 0x80;
    var responsePrefix: [2]u8 = undefined;
    std.mem.writeInt(u16, &responsePrefix, requestLen, .big);
    socket.writeAll(&responsePrefix) catch return;
    socket.writeAll(request[0..requestLen]) catch return;
}

test "DNS TCP fallback uses two-byte framing and exact reads" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcpMod.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcpMod.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    var serverCtx = DnsTcpTestServer{ .listener = &listener, .io = ctx.io };
    const serverThread = try std.Thread.spawn(.{}, runDnsTcpTestServer, .{&serverCtx});

    const packet = try buildQuery(a, 0xA17C, "example.test", .a);
    defer a.free(packet);
    const target = try net.IpAddress.parseIp4("127.0.0.1", listener.localPort());
    const response = try queryTcp(a, ctx.io, target, packet, DNS_QUERY_TIMEOUT_MS);
    defer a.free(response);
    serverThread.join();
    try validateResponseQuestion(a, response, 0xA17C, "example.test", .a);
}

test "DNS retries a truncated UDP response over TCP where timed receive is available" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcpMod.IoContext.init(a);
    defer ctx.deinit();
    const packet = try buildQuery(a, 0xA17C, "example.test", .a);
    defer a.free(packet);

    if (builtin.os.tag == .windows) {
        var socket = try udpMod.Socket.bind(ctx.io, 0);
        defer socket.close();
        var buf: [16]u8 = undefined;
        try std.testing.expectError(error.TimeoutUnsupported, socket.receiveTimeout(&buf, .{ .duration = .{
            .raw = std.Io.Duration.fromMilliseconds(1),
            .clock = .awake,
        } }));
        return;
    }

    var udp = try udpMod.Socket.bind(ctx.io, 0);
    defer udp.close();
    const udpPort = switch (udp.socket.address) {
        .ip4 => |v| v.port,
        .ip6 => |v| v.port,
    };
    var tcpAddress = addressMod.Address.loopback4(udpPort);
    var listener = try tcpMod.Listener.bindAddress(ctx.io, &tcpAddress);
    defer listener.close(ctx.io);

    var udpCtx = DnsUdpTruncatedServer{ .socket = &udp };
    const udpThread = try std.Thread.spawn(.{}, runDnsUdpTruncatedServer, .{&udpCtx});
    var tcpCtx = DnsTcpTestServer{ .listener = &listener, .io = ctx.io };
    const tcpThread = try std.Thread.spawn(.{}, runDnsTcpTestServer, .{&tcpCtx});

    const target = try net.IpAddress.parseIp4("127.0.0.1", udpPort);
    const response = try queryDns(a, ctx.io, target, packet, 0xA17C, "example.test", .a, .{});
    defer a.free(response);
    udpThread.join();
    tcpThread.join();
    try validateResponseQuestion(a, response, 0xA17C, "example.test", .a);
    try std.testing.expectEqual(@as(u8, 0), response[2] & 0x02);
}

test "query build roundtrip structure" {
    const a = std.testing.allocator;
    const pkt = try buildQuery(a, 0x1234, "example.com", .a);
    defer a.free(pkt);

    const hdr = Header.read(pkt[0..HEADER_SIZE]);
    try std.testing.expectEqual(@as(u16, 0x1234), hdr.id);
    try std.testing.expectEqual(@as(u16, 1), hdr.qdcount);
    // First question label
    try std.testing.expectEqual(@as(u8, 7), pkt[12]); // "example" is 7 bytes
    // Force type-checking of queryDot against tls.Client.Config.
    const dotFn = &queryDot;
    try std.testing.expect(@intFromPtr(dotFn) != 0);
}

// Resolver: query a nameserver over UDP, TCP fallback on truncation

const netMod = std.Io.net;

/// Picks the DNS transaction ID.
///
/// RFC 1035 section 4.2.1 only requires a 16-bit identifier, but a
/// predictable one enables cache-poisoning attempts against the
/// recursive resolver, so it must not be derived from the clock. The
/// resolver matches responses by this value, which is what makes it a
/// security boundary rather than a formality.
fn queryId(io: std.Io) u16 {
    var raw: [2]u8 = undefined;
    io.random(&raw);
    return std.mem.readInt(u16, &raw, .big);
}

/// Reject unsolicited or mismatched DNS packets before their records can be
/// used. The source-address check is performed by each UDP caller.
fn validateResponseQuestion(allocator: Allocator, msg: []const u8, id: u16, name: []const u8, qtype: RecordType) !void {
    if (msg.len < HEADER_SIZE) return error.Truncated;
    const hdr = Header.read(msg[0..HEADER_SIZE]);
    // Require a response (QR=1) with standard query opcode (opcode=0).
    // AA is a legitimate server flag and must not cause rejection.
    if (hdr.id != id or hdr.qdcount != 1 or (hdr.flags & 0x8000) == 0 or (hdr.flags & 0x7800) != 0)
        return error.InvalidResponse;
    var offset: usize = HEADER_SIZE;
    const questionName = try decodeName(allocator, msg, &offset, 0);
    defer allocator.free(questionName);
    if (offset + 4 > msg.len) return error.Truncated;
    const questionType = std.mem.readInt(u16, msg[offset..][0..2], .big);
    const questionClass = std.mem.readInt(u16, msg[offset + 2 ..][0..2], .big);
    if (!std.ascii.eqlIgnoreCase(questionName, std.mem.trimEnd(u8, name, ".")) or
        questionType != @as(u16, @intCast(@backingInt(qtype))) or questionClass != Class.IN)
        return error.InvalidResponse;
}

fn readDnsExact(socket: *const tcpMod.Socket, out: []u8) !void {
    var have: usize = 0;
    while (have < out.len) {
        const n = try socket.read(out[have..]);
        if (n == 0) return error.UnexpectedEof;
        have += n;
    }
}

fn queryTcp(allocator: Allocator, io: std.Io, nsAddr: net.IpAddress, packet: []const u8, timeoutMs: u64) ![]u8 {
    if (packet.len > std.math.maxInt(u16)) return error.QueryTooLarge;
    var addr = addressMod.Address.fromStd(nsAddr);
    var socket = try tcpMod.connectAddress(io, &addr);
    defer socket.close();
    const tMs: u32 = @intCast(@min(timeoutMs, std.math.maxInt(u32)));
    socket.setReadTimeoutMs(tMs);
    socket.setWriteTimeoutMs(tMs);

    var prefix: [2]u8 = undefined;
    std.mem.writeInt(u16, &prefix, @intCast(packet.len), .big);
    try socket.writeAll(&prefix);
    try socket.writeAll(packet);

    var responsePrefix: [2]u8 = undefined;
    try readDnsExact(&socket, &responsePrefix);
    const responseLen = std.mem.readInt(u16, &responsePrefix, .big);
    if (responseLen < HEADER_SIZE) return error.Truncated;
    const response = try allocator.alloc(u8, responseLen);
    errdefer allocator.free(response);
    try readDnsExact(&socket, response);
    return response;
}

/// Validation schema for `QueryOptions`.
pub const QueryOptionsSchema = z.objectOf(.{
    .nameserver = z.optional(typedSchema(net.IpAddress)),
    .nameservers = z.withDefault(z.array(typedSchema(net.IpAddress), .{}), &.{}),
    .timeoutMs = z.withDefault(z.positiveInt(u64, .{}), DNS_QUERY_TIMEOUT_MS),
    .useTcp = z.withDefault(z.boolean(.{}), false),
}, .{});
/// DNS query nameserver, timeout, and transport options.
pub const QueryOptions = QueryOptionsSchema.Value;

/// RFC 8484 DNS-over-HTTPS wire message media type.
pub const DOH_MEDIA_TYPE = "application/dns-message";

/// Validation schema for `DohOptions` (DNS over HTTPS, RFC 8484).
pub const DohOptionsSchema = z.objectOf(.{
    // DoH endpoint URL (e.g. `"https://cloudflare-dns.com/dns-query"`).
    .endpoint = z.withDefault(z.string(.{ .min = 1 }), "https://cloudflare-dns.com/dns-query"),
    // Optional HTTP request timeout override in milliseconds.
    .timeoutMs = z.optional(z.positiveInt(u64, .{})),
    // Uses HTTP GET `?dns=<base64url>` instead of POST when true (RFC 8484 Section 4.1).
    .useGet = z.withDefault(z.boolean(.{}), false),
}, .{});
/// Configuration options for DNS-over-HTTPS (`Client.queryDoh`).
pub const DohOptions = DohOptionsSchema.Value;

/// Encodes a DNS wire-format query packet into RFC 8484 base64url without padding.
pub fn encodeDohParam(allocator: Allocator, dnsPacket: []const u8) ![]u8 {
    const enc = std.base64.url_safe_no_pad.Encoder;
    const out = try allocator.alloc(u8, enc.calcSize(dnsPacket.len));
    _ = enc.encode(out, dnsPacket);
    return out;
}

/// Decodes an RFC 8484 `dns` base64url query parameter back to raw DNS wire bytes.
pub fn decodeDohParam(allocator: Allocator, b64Param: []const u8) ![]u8 {
    const dec = std.base64.url_safe_no_pad.Decoder;
    const size = dec.calcSizeForSlice(b64Param) catch return error.InvalidResponse;
    const out = try allocator.alloc(u8, size);
    errdefer allocator.free(out);
    dec.decode(out, b64Param) catch return error.InvalidResponse;
    return out;
}

/// Validates a raw DNS response packet against `(id, name, qtype)` and parses its answers.
pub fn parseVerifiedResponse(allocator: Allocator, raw: []const u8, id: u16, name: []const u8, qtype: RecordType) !Response {
    try validateResponseQuestion(allocator, raw, id, name, qtype);
    return try parseResponse(allocator, raw);
}

/// Default DNS-over-TLS (DoT, RFC 7858) port.
pub const DOT_PORT: u16 = 853;

/// Validation schema for `DotOptions` (DNS over TLS, RFC 7858).
pub const DotOptionsSchema = z.objectOf(.{
    .nameserver = z.optional(typedSchema(net.IpAddress)),
    .serverName = z.withDefault(z.string(.{ .min = 1 }), "cloudflare-dns.com"),
    .timeoutMs = z.withDefault(z.positiveInt(u64, .{}), DNS_QUERY_TIMEOUT_MS),
    .verify = z.withDefault(z.boolean(.{}), true),
    .caBundlePem = z.optional(z.string(.{})),
}, .{});
/// Configuration options for DNS-over-TLS (`queryDot`).
pub const DotOptions = DotOptionsSchema.Value;

/// Default public DNS-over-TLS resolver (`1.1.1.1:853`).
pub fn defaultDotNameserver() netMod.IpAddress {
    return netMod.IpAddress.parseIp4("1.1.1.1", DOT_PORT) catch unreachable;
}

fn readTlsExact(conn: anytype, out: []u8) !void {
    var have: usize = 0;
    while (have < out.len) {
        const n = try conn.read(out[have..]);
        if (n == 0) return error.UnexpectedEof;
        have += n;
    }
}

/// Executes a DNS query over TLS (DoT, RFC 7858) using `httpx`'s native TLS engine.
pub fn queryDot(allocator: Allocator, io: std.Io, name: []const u8, qtype: RecordType, opts: DotOptions) !Response {
    var scratch: [1024]u8 = undefined;
    const issue = z.checkFirst(DotOptionsSchema, opts, &scratch, .{}) catch return error.InvalidConfig;
    if (issue != null) return error.InvalidConfig;

    const nsAddr = opts.nameserver orelse defaultDotNameserver();
    const id = queryId(io);
    const pkt = try buildQuery(allocator, id, name, qtype);
    defer allocator.free(pkt);
    if (pkt.len > std.math.maxInt(u16)) return error.QueryTooLarge;

    var addr = addressMod.Address.fromStd(nsAddr);
    var socket = try tcpMod.connectAddressStream(io, &addr);
    defer socket.close();
    const tMs: u32 = @intCast(@min(opts.timeoutMs, std.math.maxInt(u32)));
    socket.setReadTimeoutMs(tMs);
    socket.setWriteTimeoutMs(tMs);

    var tlsClient = try tlsClientMod.Client.init(allocator, io, .{
        .verify = if (opts.verify) .caBundle else .none,
        .caPem = opts.caBundlePem,
    });
    defer tlsClient.deinit();
    var tlsConn = try tlsClient.connect(&socket, opts.serverName, .{});
    defer tlsConn.deinit();

    var prefix: [2]u8 = undefined;
    std.mem.writeInt(u16, &prefix, @intCast(pkt.len), .big);
    try tlsConn.writeAll(&prefix);
    try tlsConn.writeAll(pkt);

    var respPrefix: [2]u8 = undefined;
    try readTlsExact(&tlsConn, &respPrefix);
    const respLen = std.mem.readInt(u16, &respPrefix, .big);
    if (respLen < HEADER_SIZE) return error.Truncated;
    const raw = try allocator.alloc(u8, respLen);
    defer allocator.free(raw);
    try readTlsExact(&tlsConn, raw);

    try validateResponseQuestion(allocator, raw, id, name, qtype);
    return try parseResponse(allocator, raw);
}

/// Default primary public DNS resolver (1.1.1.1:53) used when no explicit
/// `.nameserver` or `.nameservers` is provided to low-level wire-format queries.
pub fn defaultNameserver() netMod.IpAddress {
    return netMod.IpAddress.parseIp4("1.1.1.1", 53) catch unreachable;
}

/// Default fallback public DNS resolver (8.8.8.8:53).
pub fn fallbackNameserver() netMod.IpAddress {
    return netMod.IpAddress.parseIp4("8.8.8.8", 53) catch unreachable;
}

/// Reusable low-level DNS wire-protocol client (`init(allocator, io, .{})`).
pub const Client = struct {
    allocator: Allocator,
    io: std.Io,
    config: QueryOptions,

    /// Creates a new `Client` from `config`. Returns an error if initialization fails.
    pub fn init(allocator: Allocator, io: std.Io, config: QueryOptions) !Client {
        var scratch: [1024]u8 = undefined;
        const issue = z.checkFirst(QueryOptionsSchema, config, &scratch, .{}) catch return error.InvalidConfig;
        if (issue != null) return error.InvalidConfig;
        return .{ .allocator = allocator, .io = io, .config = config };
    }

    /// Sends a DNS query for `name` of record type `qtype` and returns the response.
    pub fn query(self: *const Client, name: []const u8, qtype: RecordType) !Response {
        return queryRecord(self.allocator, self.io, name, qtype, self.config);
    }

    /// Resolves A records.
    pub fn resolveA(self: *const Client, name: []const u8) ![]netMod.Ip4Address {
        return resolveAWith(self.allocator, self.io, name, self.config);
    }

    /// Resolves AAAA records.
    pub fn resolveAAAA(self: *const Client, name: []const u8) ![]netMod.Ip6Address {
        return resolveAAAAWith(self.allocator, self.io, name, self.config);
    }

    /// Resolves CNAME target domain names. Caller frees with `freeStringList`.
    pub fn resolveCNAME(self: *const Client, name: []const u8) ![][]u8 {
        return dnsRoot.resolveCNAME(self.allocator, self.io, name, self.config);
    }

    /// Resolves authoritative NS domain names. Caller frees with `freeStringList`.
    pub fn resolveNS(self: *const Client, name: []const u8) ![][]u8 {
        return dnsRoot.resolveNS(self.allocator, self.io, name, self.config);
    }

    /// Resolves PTR domain names (e.g. `4.3.2.1.in-addr.arpa`). Caller frees with `freeStringList`.
    pub fn resolvePTR(self: *const Client, name: []const u8) ![][]u8 {
        return dnsRoot.resolvePTR(self.allocator, self.io, name, self.config);
    }

    /// Resolves MX records sorted by ascending preference. Caller frees with `freeMxList`.
    pub fn resolveMX(self: *const Client, name: []const u8) ![]MxRecord {
        return dnsRoot.resolveMX(self.allocator, self.io, name, self.config);
    }

    /// Resolves TXT record strings. Caller frees with `freeStringList`.
    pub fn resolveTXT(self: *const Client, name: []const u8) ![][]u8 {
        return dnsRoot.resolveTXT(self.allocator, self.io, name, self.config);
    }

    /// Resolves SRV records sorted by ascending priority and descending weight. Caller frees with `freeSrvList`.
    pub fn resolveSRV(self: *const Client, name: []const u8) ![]SrvRecord {
        return dnsRoot.resolveSRV(self.allocator, self.io, name, self.config);
    }
};

/// Windows `std.Io` sockets are AFD handles, not Winsock sockets, and the
/// Windows backend rejects timed datagram receives. DNS uses a short raw
/// Winsock UDP exchange so the configured timeout is enforced on Windows.
fn queryUdpWindows(allocator: Allocator, io: std.Io, nsAddr: net.IpAddress, packet: []const u8, timeoutMs: u64) ![]u8 {
    if (builtin.os.tag != .windows) return error.Unsupported;
    const ws = sysMod.ws;
    sysMod.init();
    const family: i32 = switch (nsAddr) {
        .ip4 => ws.AF_INET,
        .ip6 => ws.AF_INET6,
    };
    const sock = ws.socket(family, ws.SOCK_DGRAM, ws.IPPROTO_UDP);
    if (sock == ws.INVALID_SOCKET) return error.SocketFailed;
    defer _ = ws.closesocket(sock);

    switch (nsAddr) {
        .ip4 => |v4| {
            var local = ws.sockaddrIn{ .family = @intCast(ws.AF_INET), .port = 0, .addr = .{ 0, 0, 0, 0 } };
            if (ws.bind(sock, &local, @sizeOf(ws.sockaddrIn)) == ws.SOCKET_ERROR) return error.BindFailed;
            var dest = ws.sockaddrIn{
                .family = @intCast(ws.AF_INET),
                .port = std.mem.nativeToBig(u16, v4.port),
                .addr = v4.bytes,
            };
            const sent = ws.sendto(sock, packet.ptr, @intCast(packet.len), 0, &dest, @sizeOf(ws.sockaddrIn));
            if (sent == ws.SOCKET_ERROR or sent != @as(i32, @intCast(packet.len))) return error.SendFailed;
            var src: ws.sockaddrIn = undefined;
            var buf: [4096]u8 = undefined;
            const deadline = clock.monotonicMillis(io) + @as(i64, @intCast(@min(timeoutMs, 60_000)));
            while (true) {
                const remaining = deadline - clock.monotonicMillis(io);
                if (remaining <= 0) return error.Timeout;
                const ready = ws.waitReadable(sock, @intCast(@min(remaining, std.math.maxInt(u31)))) catch return error.ReadFailed;
                if (!ready) continue;
                var srcLen: i32 = @sizeOf(ws.sockaddrIn);
                const n = ws.recvfrom(sock, &buf, @intCast(buf.len), 0, &src, &srcLen);
                if (n == ws.SOCKET_ERROR) return error.ReadFailed;
                if (n <= 0) return error.InvalidResponse;
                if (srcLen < @sizeOf(ws.sockaddrIn) or
                    src.family != @as(u16, @intCast(ws.AF_INET)) or
                    std.mem.bigToNative(u16, src.port) != v4.port or
                    !std.mem.eql(u8, src.addr[0..], v4.bytes[0..])) continue;
                return try allocator.dupe(u8, buf[0..@intCast(n)]);
            }
        },
        .ip6 => |v6| {
            var local = ws.sockaddrIn6{ .family = @intCast(ws.AF_INET6), .port = 0, .addr = @splat(0) };
            if (ws.bind(sock, &local, @sizeOf(ws.sockaddrIn6)) == ws.SOCKET_ERROR) return error.BindFailed;
            var dest = ws.sockaddrIn6{
                .family = @intCast(ws.AF_INET6),
                .port = std.mem.nativeToBig(u16, v6.port),
                .addr = v6.bytes,
                .scopeId = v6.interface.index,
            };
            const sent = ws.sendto(sock, packet.ptr, @intCast(packet.len), 0, &dest, @sizeOf(ws.sockaddrIn6));
            if (sent == ws.SOCKET_ERROR or sent != @as(i32, @intCast(packet.len))) return error.SendFailed;
            var src: ws.sockaddrIn6 = undefined;
            var buf: [4096]u8 = undefined;
            const deadline = clock.monotonicMillis(io) + @as(i64, @intCast(@min(timeoutMs, 60_000)));
            while (true) {
                const remaining = deadline - clock.monotonicMillis(io);
                if (remaining <= 0) return error.Timeout;
                const ready = ws.waitReadable(sock, @intCast(@min(remaining, std.math.maxInt(u31)))) catch return error.ReadFailed;
                if (!ready) continue;
                var srcLen: i32 = @sizeOf(ws.sockaddrIn6);
                const n = ws.recvfrom(sock, &buf, @intCast(buf.len), 0, &src, &srcLen);
                if (n == ws.SOCKET_ERROR) return error.ReadFailed;
                if (n <= 0) return error.InvalidResponse;
                if (srcLen < @sizeOf(ws.sockaddrIn6) or
                    src.family != @as(u16, @intCast(ws.AF_INET6)) or
                    std.mem.bigToNative(u16, src.port) != v6.port or
                    !std.mem.eql(u8, src.addr[0..], v6.bytes[0..])) continue;
                return try allocator.dupe(u8, buf[0..@intCast(n)]);
            }
        },
    }
}

/// Query over UDP first and retry over TCP when the server sets TC (or when `useTcp` is true).
fn queryDns(allocator: Allocator, io: std.Io, nsAddr: net.IpAddress, packet: []const u8, id: u16, name: []const u8, qtype: RecordType, opts: QueryOptions) ![]u8 {
    if (builtin.os.tag == .windows and !opts.useTcp) {
        const response = try queryUdpWindows(allocator, io, nsAddr, packet, opts.timeoutMs);
        errdefer allocator.free(response);
        try validateResponseQuestion(allocator, response, id, name, qtype);
        if (response[2] & 0x02 != 0) {
            allocator.free(response);
            const tcpResponse = try queryTcp(allocator, io, nsAddr, packet, opts.timeoutMs);
            errdefer allocator.free(tcpResponse);
            try validateResponseQuestion(allocator, tcpResponse, id, name, qtype);
            return tcpResponse;
        }
        return response;
    }
    if (opts.useTcp) {
        const response = try queryTcp(allocator, io, nsAddr, packet, opts.timeoutMs);
        errdefer allocator.free(response);
        try validateResponseQuestion(allocator, response, id, name, qtype);
        return response;
    }

    var sock = try udpMod.Socket.bind(io, 0);
    defer sock.close();
    try sock.sendTo(&nsAddr, packet);

    var buf: [4096]u8 = undefined;
    const rx = try sock.receiveTimeout(&buf, .{ .duration = .{
        .raw = std.Io.Duration.fromMilliseconds(@intCast(@min(opts.timeoutMs, @as(u64, std.math.maxInt(i64))))),
        .clock = .awake,
    } });
    if (!std.meta.eql(rx.from, nsAddr)) return error.InvalidResponse;
    try validateResponseQuestion(allocator, rx.data, id, name, qtype);
    if (rx.data[2] & 0x02 != 0) {
        const response = try queryTcp(allocator, io, nsAddr, packet, opts.timeoutMs);
        errdefer allocator.free(response);
        try validateResponseQuestion(allocator, response, id, name, qtype);
        return response;
    }
    return try allocator.dupe(u8, rx.data);
}

/// Executes a raw DNS query for `qtype` using `zigantic`-validated `.{}` options,
/// automatically falling back across configured nameservers (and UDP -> TCP on TC).
pub fn queryRecord(allocator: Allocator, io: std.Io, name: []const u8, qtype: RecordType, opts: QueryOptions) !Response {
    var scratch: [1024]u8 = undefined;
    const issue = z.checkFirst(QueryOptionsSchema, opts, &scratch, .{}) catch return error.InvalidConfig;
    if (issue != null) return error.InvalidConfig;

    var defaultPair = [2]netMod.IpAddress{ defaultNameserver(), fallbackNameserver() };
    var singleNs = [1]netMod.IpAddress{opts.nameserver orelse defaultPair[0]};
    const servers: []const netMod.IpAddress = if (opts.nameservers.len > 0)
        opts.nameservers
    else if (opts.nameserver != null)
        singleNs[0..]
    else
        defaultPair[0..];

    var lastErr: anyerror = error.ServerFailure;
    for (servers, 0..) |nsAddr, idx| {
        const id = queryId(io);
        const pkt = try buildQuery(allocator, id, name, qtype);
        defer allocator.free(pkt);

        const raw = queryDns(allocator, io, nsAddr, pkt, id, name, qtype, opts) catch |err| {
            lastErr = err;
            continue;
        };
        defer allocator.free(raw);
        var parsed = parseResponse(allocator, raw) catch |err| {
            lastErr = err;
            continue;
        };
        // On SERVFAIL / REFUSED, try the next fallback nameserver if one remains.
        if ((parsed.rcode == .serverFailure or parsed.rcode == .refused) and idx + 1 < servers.len) {
            parsed.deinit();
            lastErr = error.ServerFailure;
            continue;
        }
        return parsed;
    }
    return lastErr;
}

/// Resolves A records using `.{}` options (`.nameserver` defaults to `1.1.1.1:53` when omitted).
pub fn resolveA(allocator: Allocator, io: std.Io, name: []const u8, opts: QueryOptions) ![]netMod.Ip4Address {
    return resolveAWith(allocator, io, name, opts);
}

fn normalizedDnsName(name: []const u8) []const u8 {
    return std.mem.trimEnd(u8, name, ".");
}

fn dnsNameEql(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(normalizedDnsName(a), normalizedDnsName(b));
}

/// Builds the set of owner names reachable from `query` through CNAME
/// records in the answer section. Address records for any other name are
/// ignored so an unrelated or injected A/AAAA record cannot be accepted.
fn acceptedAnswerNames(answers: []const ResourceRecord, query: []const u8, names: *[16][]const u8) usize {
    names[0] = normalizedDnsName(query);
    var count: usize = 1;
    var changed = true;
    while (changed) {
        changed = false;
        for (answers) |rr| {
            if (rr.rtype != .cname) continue;
            const target = rr.cname orelse continue;
            var ownerAccepted = false;
            for (names[0..count]) |accepted| {
                if (dnsNameEql(rr.name, accepted)) {
                    ownerAccepted = true;
                    break;
                }
            }
            if (!ownerAccepted) continue;
            var already = false;
            for (names[0..count]) |accepted| {
                if (dnsNameEql(target, accepted)) {
                    already = true;
                    break;
                }
            }
            if (!already and count < names.len) {
                names[count] = normalizedDnsName(target);
                count += 1;
                changed = true;
            }
        }
    }
    return count;
}

fn nameAccepted(names: []const []const u8, name: []const u8) bool {
    for (names) |accepted| {
        if (dnsNameEql(name, accepted)) return true;
    }
    return false;
}

fn resolveAWith(allocator: Allocator, io: std.Io, name: []const u8, opts: QueryOptions) ![]netMod.Ip4Address {
    var resp = try queryRecord(allocator, io, name, .a, opts);
    defer resp.deinit();
    if (resp.rcode == .nameError) return error.NameError;
    if (resp.rcode != .noError) return error.ServerFailure;

    var namesBuf: [16][]const u8 = undefined;
    const names = namesBuf[0..acceptedAnswerNames(resp.answers, name, &namesBuf)];
    var out = std.ArrayList(netMod.Ip4Address).empty;
    errdefer out.deinit(allocator);
    for (resp.answers) |rr| {
        if (rr.rtype == .a and rr.addrLen == 4 and nameAccepted(names, rr.name)) {
            try out.append(allocator, .{ .bytes = rr.addrBytes[0..4].*, .port = 0 });
        }
    }
    return out.toOwnedSlice(allocator);
}

/// Resolves AAAA (IPv6) records using `.{}` options (`.nameserver` defaults to `1.1.1.1:53` when omitted).
pub fn resolveAAAA(allocator: Allocator, io: std.Io, name: []const u8, opts: QueryOptions) ![]netMod.Ip6Address {
    return resolveAAAAWith(allocator, io, name, opts);
}

fn resolveAAAAWith(allocator: Allocator, io: std.Io, name: []const u8, opts: QueryOptions) ![]netMod.Ip6Address {
    var resp = try queryRecord(allocator, io, name, .aaaa, opts);
    defer resp.deinit();
    if (resp.rcode == .nameError) return error.NameError;
    if (resp.rcode != .noError) return error.ServerFailure;

    var namesBuf: [16][]const u8 = undefined;
    const names = namesBuf[0..acceptedAnswerNames(resp.answers, name, &namesBuf)];
    var out = std.ArrayList(netMod.Ip6Address).empty;
    errdefer out.deinit(allocator);
    for (resp.answers) |rr| {
        if (rr.rtype == .aaaa and rr.addrLen == 16 and nameAccepted(names, rr.name)) {
            try out.append(allocator, .{
                .bytes = rr.addrBytes[0..16].*,
                .port = 0,
            });
        }
    }
    return out.toOwnedSlice(allocator);
}

/// Frees an owned slice of owned strings returned by `resolveCNAME`, `resolveNS`,
/// `resolvePTR`, or `resolveTXT`.
pub fn freeStringList(allocator: Allocator, list: [][]u8) void {
    for (list) |s| allocator.free(s);
    allocator.free(list);
}

/// Frees an owned slice of `MxRecord` returned by `resolveMX`.
pub fn freeMxList(allocator: Allocator, list: []MxRecord) void {
    for (list) |*r| r.deinit(allocator);
    allocator.free(list);
}

/// Frees an owned slice of `SrvRecord` returned by `resolveSRV`.
pub fn freeSrvList(allocator: Allocator, list: []SrvRecord) void {
    for (list) |*r| r.deinit(allocator);
    allocator.free(list);
}

/// Formats an IPv4 (`in-addr.arpa`) or IPv6 (`ip6.arpa`) reverse-DNS PTR query name.
pub fn arpaPtrName(buf: []u8, addr: addressMod.Address) ![]const u8 {
    return switch (addr.family) {
        .ip4 => std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}.in-addr.arpa", .{
            addr.bytes[3],
            addr.bytes[2],
            addr.bytes[1],
            addr.bytes[0],
        }),
        .ip6 => blk: {
            const hex = "0123456789abcdef";
            if (buf.len < 72) return error.NoSpaceLeft;
            var pos: usize = 0;
            var i: usize = 16;
            while (i > 0) {
                i -= 1;
                const b = addr.bytes[i];
                buf[pos] = hex[b & 0x0F];
                buf[pos + 1] = '.';
                buf[pos + 2] = hex[b >> 4];
                buf[pos + 3] = '.';
                pos += 4;
            }
            @memcpy(buf[pos..][0..8], "ip6.arpa");
            break :blk buf[0 .. pos + 8];
        },
    };
}

/// Resolves CNAME records for `name`. Caller frees with `freeStringList`.
pub fn resolveCNAME(allocator: Allocator, io: std.Io, name: []const u8, opts: QueryOptions) ![][]u8 {
    var resp = try queryRecord(allocator, io, name, .cname, opts);
    defer resp.deinit();
    if (resp.rcode == .nameError) return error.NameError;
    if (resp.rcode != .noError) return error.ServerFailure;
    var out = std.ArrayList([]u8).empty;
    errdefer {
        for (out.items) |s| allocator.free(s);
        out.deinit(allocator);
    }
    for (resp.answers) |rr| {
        if (rr.rtype == .cname) if (rr.cname) |target| {
            try out.append(allocator, try allocator.dupe(u8, target));
        };
    }
    return out.toOwnedSlice(allocator);
}

/// Resolves authoritative NS records for `name`. Caller frees with `freeStringList`.
pub fn resolveNS(allocator: Allocator, io: std.Io, name: []const u8, opts: QueryOptions) ![][]u8 {
    var resp = try queryRecord(allocator, io, name, .ns, opts);
    defer resp.deinit();
    if (resp.rcode == .nameError) return error.NameError;
    if (resp.rcode != .noError) return error.ServerFailure;
    var out = std.ArrayList([]u8).empty;
    errdefer {
        for (out.items) |s| allocator.free(s);
        out.deinit(allocator);
    }
    for (resp.answers) |rr| {
        if (rr.rtype == .ns) if (rr.ns) |target| {
            try out.append(allocator, try allocator.dupe(u8, target));
        };
    }
    return out.toOwnedSlice(allocator);
}

/// Resolves PTR records for `name`. Caller frees with `freeStringList`.
pub fn resolvePTR(allocator: Allocator, io: std.Io, name: []const u8, opts: QueryOptions) ![][]u8 {
    var resp = try queryRecord(allocator, io, name, .ptr, opts);
    defer resp.deinit();
    if (resp.rcode == .nameError) return error.NameError;
    if (resp.rcode != .noError) return error.ServerFailure;
    var out = std.ArrayList([]u8).empty;
    errdefer {
        for (out.items) |s| allocator.free(s);
        out.deinit(allocator);
    }
    for (resp.answers) |rr| {
        if (rr.rtype == .ptr) if (rr.ptr) |target| {
            try out.append(allocator, try allocator.dupe(u8, target));
        };
    }
    return out.toOwnedSlice(allocator);
}

/// Resolves TXT records for `name`. Caller frees with `freeStringList`.
pub fn resolveTXT(allocator: Allocator, io: std.Io, name: []const u8, opts: QueryOptions) ![][]u8 {
    var resp = try queryRecord(allocator, io, name, .txt, opts);
    defer resp.deinit();
    if (resp.rcode == .nameError) return error.NameError;
    if (resp.rcode != .noError) return error.ServerFailure;
    var out = std.ArrayList([]u8).empty;
    errdefer {
        for (out.items) |s| allocator.free(s);
        out.deinit(allocator);
    }
    for (resp.answers) |rr| {
        if (rr.rtype == .txt) if (rr.txt) |txtVal| {
            try out.append(allocator, try allocator.dupe(u8, txtVal));
        };
    }
    return out.toOwnedSlice(allocator);
}

fn mxLessThan(_: void, lhs: MxRecord, rhs: MxRecord) bool {
    return lhs.preference < rhs.preference;
}

/// Resolves MX records for `name`, sorted by ascending `preference`. Caller frees with `freeMxList`.
pub fn resolveMX(allocator: Allocator, io: std.Io, name: []const u8, opts: QueryOptions) ![]MxRecord {
    var resp = try queryRecord(allocator, io, name, .mx, opts);
    defer resp.deinit();
    if (resp.rcode == .nameError) return error.NameError;
    if (resp.rcode != .noError) return error.ServerFailure;
    var out = std.ArrayList(MxRecord).empty;
    errdefer {
        for (out.items) |*r| r.deinit(allocator);
        out.deinit(allocator);
    }
    for (resp.answers) |rr| {
        if (rr.rtype == .mx) if (rr.mx) |mxVal| {
            try out.append(allocator, .{
                .preference = mxVal.preference,
                .exchange = try allocator.dupe(u8, mxVal.exchange),
            });
        };
    }
    const owned = try out.toOwnedSlice(allocator);
    std.mem.sort(MxRecord, owned, {}, mxLessThan);
    return owned;
}

fn srvLessThan(_: void, lhs: SrvRecord, rhs: SrvRecord) bool {
    if (lhs.priority != rhs.priority) return lhs.priority < rhs.priority;
    return lhs.weight > rhs.weight;
}

/// Resolves SRV records for `name`, sorted by ascending `priority` and descending `weight`.
/// Caller frees with `freeSrvList`.
pub fn resolveSRV(allocator: Allocator, io: std.Io, name: []const u8, opts: QueryOptions) ![]SrvRecord {
    var resp = try queryRecord(allocator, io, name, .srv, opts);
    defer resp.deinit();
    if (resp.rcode == .nameError) return error.NameError;
    if (resp.rcode != .noError) return error.ServerFailure;
    var out = std.ArrayList(SrvRecord).empty;
    errdefer {
        for (out.items) |*r| r.deinit(allocator);
        out.deinit(allocator);
    }
    for (resp.answers) |rr| {
        if (rr.rtype == .srv) if (rr.srv) |srvVal| {
            try out.append(allocator, .{
                .priority = srvVal.priority,
                .weight = srvVal.weight,
                .port = srvVal.port,
                .target = try allocator.dupe(u8, srvVal.target),
            });
        };
    }
    const owned = try out.toOwnedSlice(allocator);
    std.mem.sort(SrvRecord, owned, {}, srvLessThan);
    return owned;
}

test "resolver builds valid packet structure" {
    const a = std.testing.allocator;
    const q = try buildQuery(a, 42, "localhost", .a);
    defer a.free(q);
    try std.testing.expect(q.len > HEADER_SIZE + 4);
}

test "aaaa query builds valid packet structure" {
    const a = std.testing.allocator;
    const q = try buildQuery(a, 7, "localhost", .aaaa);
    defer a.free(q);
    try std.testing.expect(q.len > HEADER_SIZE + 4);
}

test "multi-answer response parses every address without deadlock" {
    const a = std.testing.allocator;
    // Hand-built response: 1 question (example.com A) + 3 A answers using
    // compression pointers, exercising the multi-address result path that
    // once deadlocked a fixed-capacity result queue.
    var msg = std.ArrayList(u8).empty;
    defer msg.deinit(a);
    // Header: id, flags(response|recursion), qd=1, an=3, ns=0, ar=0.
    try msg.appendSlice(a, &.{ 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00 });
    // Question: example.com, A, IN.
    try msg.appendSlice(a, &.{ 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0x00, 0x01, 0x00, 0x01 });
    // Answers: pointer to offset 12, A/IN, TTL 300, 4-byte rdata.
    const addrs = [_][4]u8{
        .{ 93, 184, 216, 34 },
        .{ 93, 184, 216, 35 },
        .{ 93, 184, 216, 36 },
    };
    for (addrs) |ip| {
        try msg.appendSlice(a, &.{ 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04 });
        try msg.appendSlice(a, &ip);
    }

    var resp = try parseResponse(a, msg.items);
    defer resp.deinit();
    try std.testing.expectEqual(@as(usize, 3), resp.answers.len);
    for (resp.answers, 0..) |rr, i| {
        try std.testing.expectEqual(RecordType.a, rr.rtype);
        try std.testing.expectEqual(@as(usize, 4), rr.addrLen);
        try std.testing.expectEqual(addrs[i], rr.addrBytes[0..4].*);
    }
}

test "dns Client init validates zigantic QueryOptions and ResourceRecord formats IPv6" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const client = try Client.init(a, io, .{});
    try std.testing.expectEqual(@as(u64, DNS_QUERY_TIMEOUT_MS), client.config.timeoutMs);
    try std.testing.expect(!client.config.useTcp);
    try std.testing.expectError(error.InvalidConfig, Client.init(a, io, .{ .timeoutMs = 0 }));

    var rr = ResourceRecord{
        .name = try a.dupe(u8, "example.com"),
        .rtype = .aaaa,
        .ttl = 60,
        .addrLen = 16,
    };
    rr.addrBytes[15] = 1;
    defer rr.deinit(a);
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("::1", try rr.formatAddress(&buf));
}

test "dns answers only accept names on the queried CNAME chain" {
    const a = std.testing.allocator;
    var msg = std.ArrayList(u8).empty;
    defer msg.deinit(a);
    // Header: id, response flags, qd=1, an=3.
    try msg.appendSlice(a, &.{ 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00 });
    var nameBuf: [256]u8 = undefined;
    const qlen = try encodeName(&nameBuf, "example.com");
    try msg.appendSlice(a, nameBuf[0..qlen]);
    try msg.appendSlice(a, &.{ 0x00, 0x01, 0x00, 0x01 });

    // CNAME example.com -> alias.example.com
    const ownerLen = try encodeName(&nameBuf, "example.com");
    try msg.appendSlice(a, nameBuf[0..ownerLen]);
    const targetLen = try encodeName(&nameBuf, "alias.example.com");
    try msg.appendSlice(a, &.{ 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C });
    try msg.appendSlice(a, &.{ @intCast(targetLen >> 8), @intCast(targetLen & 0xFF) });
    try msg.appendSlice(a, nameBuf[0..targetLen]);

    // A alias.example.com -> 1.2.3.4
    const aliasLen = try encodeName(&nameBuf, "alias.example.com");
    try msg.appendSlice(a, nameBuf[0..aliasLen]);
    try msg.appendSlice(a, &.{ 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4 });

    // Unrelated A evil.example -> 6.6.6.6 must not be accepted.
    const evilLen = try encodeName(&nameBuf, "evil.example");
    try msg.appendSlice(a, nameBuf[0..evilLen]);
    try msg.appendSlice(a, &.{ 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 6, 6, 6, 6 });

    var resp = try parseResponse(a, msg.items);
    defer resp.deinit();
    try std.testing.expectEqual(@as(usize, 3), resp.answers.len);
    try std.testing.expectEqualStrings("alias.example.com", resp.answers[0].cname.?);

    var namesBuf: [16][]const u8 = undefined;
    const names = namesBuf[0..acceptedAnswerNames(resp.answers, "example.com", &namesBuf)];
    try std.testing.expect(nameAccepted(names, "example.com"));
    try std.testing.expect(nameAccepted(names, "alias.example.com"));
    try std.testing.expect(!nameAccepted(names, "evil.example"));
}

test "parseResponse decodes NS, PTR, MX, TXT, and SRV records and arpaPtrName formats reverse labels" {
    const a = std.testing.allocator;
    var msg = std.ArrayList(u8).empty;
    defer msg.deinit(a);
    try msg.appendSlice(a, &.{ 0x22, 0x22, 0x81, 0x80, 0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00 });
    var nameBuf: [256]u8 = undefined;
    const qlen = try encodeName(&nameBuf, "example.com");
    try msg.appendSlice(a, nameBuf[0..qlen]);
    try msg.appendSlice(a, &.{ 0x00, 0x10, 0x00, 0x01 });

    // 1. NS -> ns1.example.com
    try msg.appendSlice(a, nameBuf[0..qlen]);
    const nsLen = try encodeName(&nameBuf, "ns1.example.com");
    try msg.appendSlice(a, &.{ 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, @intCast(nsLen) });
    try msg.appendSlice(a, nameBuf[0..nsLen]);

    // 2. PTR -> host.example.com
    var ownerBuf: [64]u8 = undefined;
    const ownerLen = try encodeName(&ownerBuf, "example.com");
    try msg.appendSlice(a, ownerBuf[0..ownerLen]);
    const ptrLen = try encodeName(&nameBuf, "host.example.com");
    try msg.appendSlice(a, &.{ 0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, @intCast(ptrLen) });
    try msg.appendSlice(a, nameBuf[0..ptrLen]);

    // 3. MX -> preference 10, mail.example.com
    try msg.appendSlice(a, ownerBuf[0..ownerLen]);
    const mxHostLen = try encodeName(&nameBuf, "mail.example.com");
    try msg.appendSlice(a, &.{ 0x00, 0x0F, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, @intCast(2 + mxHostLen), 0x00, 0x0A });
    try msg.appendSlice(a, nameBuf[0..mxHostLen]);

    // 4. TXT -> two character-strings concatenated ("v=spf1 " + "-all")
    try msg.appendSlice(a, ownerBuf[0..ownerLen]);
    const txtRdata = [_]u8{ 7, 'v', '=', 's', 'p', 'f', '1', ' ', 4, '-', 'a', 'l', 'l' };
    try msg.appendSlice(a, &.{ 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, txtRdata.len });
    try msg.appendSlice(a, &txtRdata);

    // 5. SRV -> prio=10, weight=20, port=443, svc.example.com
    try msg.appendSlice(a, ownerBuf[0..ownerLen]);
    const srvHostLen = try encodeName(&nameBuf, "svc.example.com");
    try msg.appendSlice(a, &.{ 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, @intCast(6 + srvHostLen), 0x00, 10, 0x00, 20, 0x01, 0xBB });
    try msg.appendSlice(a, nameBuf[0..srvHostLen]);

    var resp = try parseResponse(a, msg.items);
    defer resp.deinit();
    try std.testing.expectEqual(@as(usize, 5), resp.answers.len);
    try std.testing.expectEqualStrings("ns1.example.com", resp.answers[0].ns.?);
    try std.testing.expectEqualStrings("host.example.com", resp.answers[1].ptr.?);
    try std.testing.expectEqual(@as(u16, 10), resp.answers[2].mx.?.preference);
    try std.testing.expectEqualStrings("mail.example.com", resp.answers[2].mx.?.exchange);
    try std.testing.expectEqualStrings("v=spf1 -all", resp.answers[3].txt.?);
    try std.testing.expectEqual(@as(u16, 10), resp.answers[4].srv.?.priority);
    try std.testing.expectEqual(@as(u16, 20), resp.answers[4].srv.?.weight);
    try std.testing.expectEqual(@as(u16, 443), resp.answers[4].srv.?.port);
    try std.testing.expectEqualStrings("svc.example.com", resp.answers[4].srv.?.target);

    var ptrBuf: [80]u8 = undefined;
    const v4Addr = try addressMod.Address.parseIp("192.0.2.1");
    try std.testing.expectEqualStrings("1.2.0.192.in-addr.arpa", try arpaPtrName(&ptrBuf, v4Addr));
    const v6Addr = addressMod.Address.loopback6(0);
    try std.testing.expectEqualStrings("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa", try arpaPtrName(&ptrBuf, v6Addr));
}

test "queryRecord falls back to secondary nameserver when primary fails" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcpMod.IoContext.init(a);
    defer ctx.deinit();

    var deadListener = try tcpMod.Listener.bind(ctx.io, 0);
    const deadPort = deadListener.localPort();
    deadListener.close(ctx.io);

    var liveListener = try tcpMod.Listener.bind(ctx.io, 0);
    defer liveListener.close(ctx.io);
    var serverCtx = DnsTcpTestServer{ .listener = &liveListener, .io = ctx.io };
    const serverThread = try std.Thread.spawn(.{}, runDnsTcpTestServer, .{&serverCtx});

    const ns1 = try net.IpAddress.parseIp4("127.0.0.1", deadPort);
    const ns2 = try net.IpAddress.parseIp4("127.0.0.1", liveListener.localPort());
    var resp = try queryRecord(a, ctx.io, "example.test", .a, .{
        .nameservers = &.{ ns1, ns2 },
        .useTcp = true,
        .timeoutMs = 1_500,
    });
    defer resp.deinit();
    serverThread.join();
    try std.testing.expectEqual(Rcode.noError, resp.rcode);
}
