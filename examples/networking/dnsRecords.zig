//! DNS wire records, reverse PTR labels, and CIDR prefix matching.

const std = @import("std");
const httpx = @import("httpx");

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    // CIDR prefix matching (IPv4, IPv6, and v4-mapped IPv6).
    const corpNet = try httpx.Cidr.parse("10.0.0.0/8");
    std.debug.print("10.42.1.5 in 10.0.0.0/8: {}\n", .{corpNet.containsIp("10.42.1.5")});
    std.debug.print("192.168.1.1 in 10.0.0.0/8: {}\n", .{corpNet.containsIp("192.168.1.1")});

    // Reverse DNS PTR label formatting.
    var ptrBuf: [80]u8 = undefined;
    const v4 = try httpx.Address.parseIp("192.0.2.1");
    std.debug.print("PTR label for 192.0.2.1: {s}\n", .{try httpx.net.dns.arpaPtrName(&ptrBuf, v4)});

    // Build an MX wire query packet.
    const pkt = try httpx.net.dns.buildQuery(allocator, 0x1234, "example.com", .mx);
    defer allocator.free(pkt);
    std.debug.print("Encoded MX query packet: {d} bytes\n", .{pkt.len});
}
