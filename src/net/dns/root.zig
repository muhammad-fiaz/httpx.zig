//! DNS subsystem: wire-level resolver client and response cache.
//!
//! `resolver.zig` performs DNS queries against configured nameservers;
//! `cache.zig` bounds cached lookups by TTL and capacity. Operating-system
//! lookups live in `../resolve.zig` so callers can choose between the two.

pub const cache = @import("cache.zig");
pub const resolver = @import("resolver.zig");

pub const Cache = cache.Cache;
pub const CacheConfig = cache.Config;
pub const Client = resolver.Client;
pub const QueryOptions = resolver.QueryOptions;
pub const DotOptions = resolver.DotOptions;
pub const queryDot = resolver.queryDot;
pub const DOT_PORT = resolver.DOT_PORT;
pub const DOH_MEDIA_TYPE = resolver.DOH_MEDIA_TYPE;
pub const DohOptions = resolver.DohOptions;
pub const encodeDohParam = resolver.encodeDohParam;
pub const decodeDohParam = resolver.decodeDohParam;
pub const parseVerifiedResponse = resolver.parseVerifiedResponse;
pub const RecordType = resolver.RecordType;
pub const Rcode = resolver.Rcode;
pub const Response = resolver.Response;
pub const MxRecord = resolver.MxRecord;
pub const SrvRecord = resolver.SrvRecord;
pub const resolveA = resolver.resolveA;
pub const resolveAAAA = resolver.resolveAAAA;
pub const resolveCNAME = resolver.resolveCNAME;
pub const resolveNS = resolver.resolveNS;
pub const resolvePTR = resolver.resolvePTR;
pub const resolveMX = resolver.resolveMX;
pub const resolveTXT = resolver.resolveTXT;
pub const resolveSRV = resolver.resolveSRV;
pub const arpaPtrName = resolver.arpaPtrName;
pub const freeStringList = resolver.freeStringList;
pub const freeMxList = resolver.freeMxList;
pub const freeSrvList = resolver.freeSrvList;

test {
    _ = cache;
    _ = resolver;
}
