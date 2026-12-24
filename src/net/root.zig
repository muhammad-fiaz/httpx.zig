//! Networking: addresses, DNS, resolution, connectivity probes, proxies, SOCKS.
//!
//! `address.zig` is the leaf address module reused by sockets and every
//! higher layer. This root aggregates the network services that build on
//! sockets.

pub const address = @import("address.zig");
pub const resolve = @import("resolve.zig");
pub const connectivity = @import("connectivity.zig");
pub const proxy = @import("proxy.zig");
pub const dns = @import("dns/root.zig");
pub const socks = @import("socks/root.zig");

pub const Address = address.Address;
pub const Cidr = address.Cidr;
pub const Family = address.Family;
pub const Resolver = resolve.Resolver;
pub const FamilyPreference = resolve.FamilyPreference;

test {
    _ = address;
    _ = resolve;
    _ = connectivity;
    _ = proxy;
    _ = dns;
    _ = socks;
}
