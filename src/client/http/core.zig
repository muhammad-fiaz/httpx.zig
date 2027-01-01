//! HTTP Client with connection pooling and cookie jar support.
//!
//! Explicit allocator and I/O usage:
//!   const io = std.Io.Threaded.global_single_threaded.io();
//!   var client = httpx.Client.init(allocator, io, .{});
//!   defer client.deinit();
//!   var res = try client.get("http://example.com", .{});
//!   defer res.deinit();
//!
//! References:
//!   - RFC 9110 — HTTP Semantics (request methods, header fields)
//!   - RFC 9112 — HTTP/1.1 Message Syntax (keep-alive, chunked)
//!   - RFC 6265 — HTTP State Management (Cookie header)
//!   - RFC 7235 — HTTP/1.1 Authentication (Authorization header)

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const tcp = @import("../../sockets/root.zig").tcp;
const mediaTypeMod = @import("../../utils/root.zig").mime;
const jsonMod = @import("../../utils/root.zig").json;
const sync = @import("../../common/root.zig").sync;
const logging = @import("../../observability/root.zig").logging;
const Method = @import("../../common/http/root.zig").method.Method;
const req = @import("request.zig");
const poolNs = @import("../pool.zig");
const Pool = poolNs.Pool;
const PoolConfig = poolNs.PoolConfig;
const tlsSessionCache = @import("../../protocols/tls/root.zig").session;
const tls12Client = @import("../../protocols/tls/root.zig").tls12.client;
const tls12SessionCache = @import("../../protocols/tls/root.zig").tls12.session_cache;
const dnsCache = @import("../../net/dns/root.zig").cache;
const dnsResolver = @import("../../net/dns/root.zig").resolver;
const clock = @import("../../common/root.zig").clock;
const quicModule = @import("../../protocols/quic/root.zig").connection;
const HttpVersion = @import("../../common/http/root.zig").version.HttpVersion;
const DownloadCore = @import("../downloads.zig");
const connectivity = @import("../../net/root.zig").connectivity;
/// Connectivity probe options re-exported from the network layer.
pub const ConnectivityOptions = connectivity.ConnectivityOptions;
/// Result record returned by connectivity probes.
pub const ConnectivityResult = connectivity.ConnectivityResult;
/// Download task options re-exported from the download engine.
pub const DownloadOptions = DownloadCore.DownloadOptions;
/// Completed download result record.
pub const DownloadResult = DownloadCore.DownloadResult;
/// Download error set.
pub const DownloadError = DownloadCore.DownloadError;
/// Download progress snapshot passed to progress callbacks.
pub const ProgressInfo = DownloadCore.ProgressInfo;
/// Download progress state enumeration.
pub const ProgressState = DownloadCore.ProgressState;
/// Progress reporting mode for downloads.
pub const ProgressMode = DownloadCore.ProgressMode;
/// Policy for handling an existing destination file.
pub const ExistingFilePolicy = DownloadCore.ExistingFilePolicy;
/// Checksum algorithms supported by download verification.
pub const ChecksumAlgorithm = DownloadCore.ChecksumAlgorithm;
/// Verification options for a downloaded file.
pub const VerifyOptions = DownloadCore.VerifyOptions;
/// Options for updating an existing downloaded file.
pub const UpdateOptions = DownloadCore.UpdateOptions;
/// Remote file metadata fetched during a download.
pub const RemoteFileInfo = DownloadCore.RemoteFileInfo;

const addressMod = @import("../../net/address.zig");
const netResolve = @import("../../net/root.zig").resolve;
const encoderMod = @import("../../web/http/multipart/root.zig").encoder;
const cookieJarMod = @import("../cookies.zig");
const httpCacheMod = @import("../cache.zig");
const wsMod = @import("../../protocols/websocket/root.zig");
/// HTTP response cache with RFC 9111 semantics.
pub const HttpCache = httpCacheMod.HttpCache;
/// Configuration for the HTTP response cache.
pub const CacheConfig = httpCacheMod.CacheConfig;
/// Allocator-owned cookie jar managed by the client.
pub const CookieJar = cookieJarMod.Jar;
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

/// IPv4/IPv6 address type used by client resolution.
pub const Address = addressMod.Address;

/// Restricts DNS resolution to a particular address family.
pub const AddressFamilyPreference = enum {
    /// Uses any address family.
    any,
    /// Uses ipv4 addresses.
    ipv4,
    /// Uses ipv6 addresses.
    ipv6,
};

/// Options for `Client.resolve` and `Client.resolveUrl`.
const ResolveOptionsSchema = z.objectOf(.{
    // Restricts resolution to IPv4, IPv6, or both. Defaults to `.any`.
    .family = z.withDefault(z.enumType(AddressFamilyPreference, .{}), .any),
    // Enables use of the single-flight DNS cache. Defaults to `true`.
    .useCache = z.withDefault(z.boolean(.{}), true),
    // Optional resolution timeout in milliseconds; unset uses the resolver default.
    .timeoutMs = z.optional(z.integer(u64, .{})),
    // Default port used for resolution results. Defaults to `443`.
    .port = z.withDefault(z.integer(u16, .{}), 443),
}, .{});
/// Options for `Client.resolve` and `Client.resolveUrl`.
pub const ResolveOptions = ResolveOptionsSchema.Value;

/// Owned list of resolved addresses returned by `Client.resolve`.
pub const ResolvedAddresses = struct {
    allocator: Allocator,
    items: []addressMod.Address,

    /// Releases the address list. Safe to call more than once.
    pub fn deinit(self: *ResolvedAddresses) void {
        if (self.items.len > 0) {
            self.allocator.free(self.items);
        }
        self.items = &.{};
    }

    /// Borrowed view of every resolved address.
    pub fn slice(self: *const ResolvedAddresses) []const addressMod.Address {
        return self.items;
    }

    /// First resolved address, or `null` when the result is empty.
    pub fn first(self: *const ResolvedAddresses) ?addressMod.Address {
        return if (self.items.len > 0) self.items[0] else null;
    }

    /// Number of resolved addresses.
    pub fn len(self: *const ResolvedAddresses) usize {
        return self.items.len;
    }

    /// Formats the address list as a comma-separated diagnostic string.
    pub fn format(self: ResolvedAddresses, writer: anytype) !void {
        for (self.items, 0..) |item, i| {
            if (i > 0) try writer.writeAll(", ");
            try item.format(writer);
        }
    }
};

/// Client-wide defaults passed to `Client.init`.
///
/// Every field has a safe production default, so `.{}` is a complete
/// configuration. Per-request options always override these values.
/// Client structured logging options (built-in default or custom replacement).
const ClientLoggingOptionsSchema = z.objectOf(.{
    // Enables the built-in default stderr logger when no custom handler or callback is set. Defaults to `false`.
    .enabled = z.withDefault(z.boolean(.{}), false),
    // ANSI color policy for the built-in default logger (honors TTY and `NO_COLOR`). Defaults to `.auto`.
    .color = z.withDefault(z.enumType(logging.ColorMode, .{}), .auto),
    // Optional context-carrying client event handler (replaces the built-in default).
    .handler = z.withDefault(typedSchema(?logging.ClientEventHandler), null),
    // Optional client event callback (replaces the built-in default).
    .callback = z.withDefault(typedSchema(?logging.ClientEventCallback), null),
    // Minimum severity delivered to the handler/callback/default logger. Defaults to `.info`.
    .level = z.withDefault(z.enumType(logging.Level, .{}), .info),
}, .{});
/// Client logging options.
pub const LoggingOptions = ClientLoggingOptionsSchema.Value;

const ConfigSchema = z.objectOf(.{
    // Maximum redirects followed for one request. Defaults to `10`.
    .maxRedirects = z.withDefault(z.integer(u8, .{}), 10),
    // Follows 3xx redirects automatically. Defaults to `true`.
    .followRedirects = z.withDefault(z.boolean(.{}), true),
    // Keep-alive connection pool configuration. Defaults to `PoolConfig{}`.
    .pool = z.withDefault(poolNs.PoolConfigSchema, .{}),
    // Structured logging configuration (built-in default or custom replacement).
    .logging = z.withDefault(ClientLoggingOptionsSchema, .{}),
    // Optional observer callback for client lifecycle events (shorthand; replaces built-in default). Defaults to `null`.
    .eventCallback = z.withDefault(z.custom(?logging.ClientEventCallback, .{
        .check = struct {
            fn accept(_: ?logging.ClientEventCallback) bool {
                return true;
            }
        }.accept,
    }), null),
    // Single-flight DNS cache options. Defaults to an enabled 1024-entry cache.
    .dnsCache = z.withDefault(DnsCacheOptionsSchema, .{}),
    // Automatic cookie jar options. Defaults to enabled with a 4096-cookie cap.
    .cookies = z.withDefault(CookieOptionsSchema, .{}),
    // HTTP response cache configuration. Defaults to the cache defaults.
    .cache = z.withDefault(httpCacheMod.CacheConfigSchema, .{}),
    // Accepts bare LF line endings from non-compliant servers. Defaults to `false`.
    .allowLfLineEndings = z.withDefault(z.boolean(.{}), false),
    // Optional explicit HTTP version. Unset selects the protocol automatically.
    .httpVersion = z.optional(z.enumType(HttpVersion, .{})),
    // Optional TLS verification and certificate options for HTTPS requests.
    .tls = z.optional(req.TlsOptionsSchema),
    // Optional total request timeout in milliseconds.
    .timeoutMs = z.optional(z.integer(u64, .{})),
    // Optional maximum response body size in bytes.
    .maxResponseSize = z.optional(z.integer(usize, .{})),
    // Maximum retry attempts after a failed request, 0..100. Defaults to `0`.
    .maxRetries = z.withDefault(z.integer(u32, .{ .max = 100 }), 0),
    // Base delay between retries in milliseconds. Defaults to `1000`.
    .retryMs = z.withDefault(z.integer(u64, .{}), 1000),
    // Status codes that trigger a retry. Defaults to `502, 503, 504`.
    .retryStatusCodes = z.withDefault(z.array(z.integer(u16, .{}), .{}), &.{ 502, 503, 504 }),
    // Allows retrying non-idempotent methods. Defaults to `false`.
    .retryUnsafeMethods = z.withDefault(z.boolean(.{}), false),
    // Optional proxy URL such as `socks5://host:port`, `https://host:port`, or `http://host:port`.
    .proxy = z.optional(z.string(.{ .min = 1 })),
    // Optional ordered multi-hop proxy chain (`hop[0] -> hop[1] -> ... -> origin`).
    .proxyChain = z.withDefault(z.array(z.string(.{ .min = 1 }), .{}), &.{}),
    // Enables HTTP/1.0 support. Defaults to `true`.
    .http10 = z.withDefault(z.boolean(.{}), true),
    // Enables HTTP/1.1 support. Defaults to `true`.
    .http11 = z.withDefault(z.boolean(.{}), true),
    // Enables HTTP/2 support when TLS ALPN negotiates it. Defaults to `false`.
    .http2 = z.withDefault(z.boolean(.{}), false),
    // Enables HTTP/3 over QUIC. Defaults to `false`.
    .http3 = z.withDefault(z.boolean(.{}), false),
    // TLS 1.3 / QUIC early-data (0-RTT) options. Defaults to disabled.
    .earlyData = z.withDefault(req.EarlyDataOptionsSchema, .{}),
    // Nested protocol-engine tuning options.
    .protocols = z.withDefault(ProtocolsSchema, .{}),
}, .{});
/// Client-wide configuration; `.{}` is a complete production configuration.
pub const Config = ConfigSchema.Value;

const maxRetryDelayMs: u64 = 60_000;

fn retryDelayMs(baseMs: u64, retryNumber: u64) u64 {
    var delay = @min(baseMs, maxRetryDelayMs);
    var exponent = retryNumber -| 1;
    while (exponent > 0 and delay < maxRetryDelayMs) : (exponent -= 1) {
        delay = @min(std.math.mul(u64, delay, 2) catch maxRetryDelayMs, maxRetryDelayMs);
    }
    return delay;
}

fn shortWeekday(value: []const u8) ?u3 {
    if (std.mem.eql(u8, value, "Mon")) return 1;
    if (std.mem.eql(u8, value, "Tue")) return 2;
    if (std.mem.eql(u8, value, "Wed")) return 3;
    if (std.mem.eql(u8, value, "Thu")) return 4;
    if (std.mem.eql(u8, value, "Fri")) return 5;
    if (std.mem.eql(u8, value, "Sat")) return 6;
    if (std.mem.eql(u8, value, "Sun")) return 7;
    return null;
}

fn fullWeekday(value: []const u8) ?u3 {
    if (std.mem.eql(u8, value, "Monday")) return 1;
    if (std.mem.eql(u8, value, "Tuesday")) return 2;
    if (std.mem.eql(u8, value, "Wednesday")) return 3;
    if (std.mem.eql(u8, value, "Thursday")) return 4;
    if (std.mem.eql(u8, value, "Friday")) return 5;
    if (std.mem.eql(u8, value, "Saturday")) return 6;
    if (std.mem.eql(u8, value, "Sunday")) return 7;
    return null;
}

fn httpMonth(value: []const u8) ?u4 {
    if (std.mem.eql(u8, value, "Jan")) return 1;
    if (std.mem.eql(u8, value, "Feb")) return 2;
    if (std.mem.eql(u8, value, "Mar")) return 3;
    if (std.mem.eql(u8, value, "Apr")) return 4;
    if (std.mem.eql(u8, value, "May")) return 5;
    if (std.mem.eql(u8, value, "Jun")) return 6;
    if (std.mem.eql(u8, value, "Jul")) return 7;
    if (std.mem.eql(u8, value, "Aug")) return 8;
    if (std.mem.eql(u8, value, "Sep")) return 9;
    if (std.mem.eql(u8, value, "Oct")) return 10;
    if (std.mem.eql(u8, value, "Nov")) return 11;
    if (std.mem.eql(u8, value, "Dec")) return 12;
    return null;
}

fn httpDateSeconds(weekday: u3, day: u8, month: u4, year: u16, hour: u8, minute: u8, second: u8) ?u64 {
    if (day == 0 or hour > 23 or minute > 59 or second > 60) return null;
    const month_enum: std.time.epoch.Month = @fromBackingInt(@intCast(month));
    if (day > std.time.epoch.getDaysInMonth(year, month_enum)) return null;

    var days: i64 = 0;
    if (year >= std.time.epoch.epoch_year) {
        var y: u16 = std.time.epoch.epoch_year;
        while (y < year) : (y += 1) days += std.time.epoch.getDaysInYear(y);
    } else {
        var y = year;
        while (y < std.time.epoch.epoch_year) : (y += 1) days -= std.time.epoch.getDaysInYear(y);
    }
    var m: u4 = 1;
    while (m < month) : (m += 1) days += std.time.epoch.getDaysInMonth(year, @fromBackingInt(@intCast(m)));
    days += day - 1;

    // 1970-01-01 was Thursday. A mismatched weekday is not a valid HTTP-date.
    const actual_weekday: u3 = @intCast(@mod(days + 3, 7) + 1);
    if (weekday != actual_weekday) return null;
    if (days < 0) return 0;
    const seconds = @as(u64, @intCast(days)) * std.time.epoch.secs_per_day + @as(u64, hour) * 3600 + @as(u64, minute) * 60 + second;
    return seconds;
}

fn parseHttpTime(value: []const u8) ?struct { hour: u8, minute: u8, second: u8 } {
    if (value.len != 8 or value[2] != ':' or value[5] != ':') return null;
    return .{
        .hour = std.fmt.parseInt(u8, value[0..2], 10) catch return null,
        .minute = std.fmt.parseInt(u8, value[3..5], 10) catch return null,
        .second = std.fmt.parseInt(u8, value[6..8], 10) catch return null,
    };
}

fn parseHttpDateSeconds(value: []const u8, nowSeconds: u64) ?u64 {
    if (value.len == 29 and value[3] == ',' and value[4] == ' ' and value[7] == ' ' and
        value[11] == ' ' and value[16] == ' ' and value[25] == ' ' and std.mem.eql(u8, value[26..29], "GMT"))
    {
        const weekday = shortWeekday(value[0..3]) orelse return null;
        const day = std.fmt.parseInt(u8, value[5..7], 10) catch return null;
        const month = httpMonth(value[8..11]) orelse return null;
        const year = std.fmt.parseInt(u16, value[12..16], 10) catch return null;
        const time = parseHttpTime(value[17..25]) orelse return null;
        return httpDateSeconds(weekday, day, month, year, time.hour, time.minute, time.second);
    }

    if (std.mem.indexOfScalar(u8, value, ',')) |comma| {
        const weekday = fullWeekday(value[0..comma]) orelse return null;
        const start = comma + 2;
        if (comma + 1 >= value.len or value[comma + 1] != ' ' or value.len != start + 22) return null;
        const day = std.fmt.parseInt(u8, value[start .. start + 2], 10) catch return null;
        if (value[start + 2] != '-' or value[start + 6] != '-' or value[start + 9] != ' ' or
            value[start + 18] != ' ' or !std.mem.eql(u8, value[start + 19 .. start + 22], "GMT")) return null;
        const month = httpMonth(value[start + 3 .. start + 6]) orelse return null;
        const short_year = std.fmt.parseInt(u8, value[start + 7 .. start + 9], 10) catch return null;
        const time = parseHttpTime(value[start + 10 .. start + 18]) orelse return null;
        const now_epoch = std.time.epoch.EpochSeconds{ .secs = nowSeconds };
        const now_year_day = now_epoch.getEpochDay().calculateYearDay();
        const now_year = now_year_day.year;
        var year: u32 = (now_year / 100) * 100 + short_year;
        const now_month_day = now_year_day.calculateMonthDay();
        const now_day = @as(u8, @intCast(now_month_day.day_index)) + 1;
        const now_time = now_epoch.getDaySeconds();
        const now_hour: u8 = @intCast(now_time.getHoursIntoDay());
        const now_minute: u8 = @intCast(now_time.getMinutesIntoHour());
        const now_second: u8 = @intCast(now_time.getSecondsIntoMinute());
        const later_in_year = month > now_month_day.month.numeric() or
            (month == now_month_day.month.numeric() and
                (day > now_day or
                    (day == now_day and
                        (time.hour > now_hour or
                            (time.hour == now_hour and
                                (time.minute > now_minute or
                                    (time.minute == now_minute and time.second > now_second)))))));
        const more_than_fifty_years_ahead = year > @as(u32, now_year) + 50 or
            (year == @as(u32, now_year) + 50 and later_in_year);
        if (more_than_fifty_years_ahead) year -= 100;
        if (year > std.math.maxInt(u16)) return null;
        return httpDateSeconds(weekday, day, month, @intCast(year), time.hour, time.minute, time.second);
    }

    if (value.len == 24 and value[3] == ' ' and value[7] == ' ' and value[10] == ' ' and value[19] == ' ') {
        const weekday = shortWeekday(value[0..3]) orelse return null;
        const month = httpMonth(value[4..7]) orelse return null;
        const day = if (value[8] == ' ')
            std.fmt.parseInt(u8, value[9..10], 10) catch return null
        else
            std.fmt.parseInt(u8, value[8..10], 10) catch return null;
        const time = parseHttpTime(value[11..19]) orelse return null;
        const year = std.fmt.parseInt(u16, value[20..24], 10) catch return null;
        return httpDateSeconds(weekday, day, month, year, time.hour, time.minute, time.second);
    }
    return null;
}

fn retryAfterDelayMs(value: []const u8, nowSeconds: u64) ?u64 {
    if (value.len == 0) return null;
    var deltaSeconds: u64 = undefined;
    if (std.ascii.isDigit(value[0])) {
        deltaSeconds = std.fmt.parseInt(u64, value, 10) catch return null;
    } else if (std.ascii.isWhitespace(value[0])) {
        return null;
    } else {
        const targetSeconds = parseHttpDateSeconds(value, nowSeconds) orelse return null;
        deltaSeconds = targetSeconds -| nowSeconds;
    }
    const delayMs = std.math.mul(u64, deltaSeconds, 1000) catch maxRetryDelayMs;
    return @min(delayMs, maxRetryDelayMs);
}

fn retryableRequestError(err: Error) bool {
    return switch (err) {
        error.ConnectFailed, error.DnsFailed, error.Timeout, error.ReadFailed, error.WriteFailed => true,
        else => false,
    };
}

fn waitRetryDelay(io: std.Io, delayMs: u64, cancel: ?*const std.atomic.Value(bool)) bool {
    var remaining = delayMs;
    while (remaining > 0) {
        if (cancel) |flag| if (flag.load(.acquire)) return false;
        const quantum = @min(remaining, 25);
        clock.sleepMillis(io, quantum);
        remaining -= quantum;
    }
    if (cancel) |flag| return !flag.load(.acquire);
    return true;
}

fn requestCancelled(opts: anytype) bool {
    if (extractCancel(opts)) |flag| return flag.load(.acquire);
    return false;
}

/// Resolves protocol aliases while preserving explicit per-request false
/// values as overrides of client-wide protocol defaults.
fn resolveHttpVersion(config: Config, opts: anytype) HttpVersion {
    if (@hasField(@TypeOf(opts), "httpVersion")) {
        const raw = opts.httpVersion;
        if (@TypeOf(raw) == @TypeOf(null)) {
            // Forwarded absence inherits the client default.
        } else if (@typeInfo(@TypeOf(raw)) == .optional) {
            if (raw) |v| return normalizeHttpVersion(v);
        } else {
            return normalizeHttpVersion(raw);
        }
    }

    // A true per-request alias selects that protocol directly, matching the
    // documented precedence of request options over client configuration.
    if (requestProtocolFlag(opts, "http10") orelse false) return .http10;
    if (requestProtocolFlag(opts, "http11") orelse false) return .http11;
    if (requestProtocolFlag(opts, "http2") orelse false) return .http2;
    if (requestProtocolFlag(opts, "http3") orelse false) return .http3;

    const hasRequestOverride =
        requestProtocolFlag(opts, "http10") != null or
        requestProtocolFlag(opts, "http11") != null or
        requestProtocolFlag(opts, "http2") != null or
        requestProtocolFlag(opts, "http3") != null;

    if (hasRequestOverride) {
        const http10 = requestProtocolFlag(opts, "http10") orelse config.http10;
        const http11 = requestProtocolFlag(opts, "http11") orelse config.http11;
        const http2 = requestProtocolFlag(opts, "http2") orelse config.http2;
        const http3 = requestProtocolFlag(opts, "http3") orelse config.http3;
        if (config.httpVersion) |configured| {
            const selectedDisabled = switch (configured) {
                .http10 => requestProtocolFlag(opts, "http10") == false,
                .http11 => requestProtocolFlag(opts, "http11") == false,
                .http2 => requestProtocolFlag(opts, "http2") == false,
                .http3 => requestProtocolFlag(opts, "http3") == false,
                .auto => false,
            };
            if (!selectedDisabled) return configured;
        }
        if (http2) return .http2;
        if (http3) return .http3;
        if (!http11 and http10) return .http10;
        return .auto;
    }

    if (config.httpVersion) |v| return v;
    if (config.http2) return .http2;
    if (config.http3) return .http3;
    if (!config.http11 and config.http10) return .http10;
    return .auto;
}

fn requestProtocolFlag(opts: anytype, comptime field: []const u8) ?bool {
    if (!@hasField(@TypeOf(opts), field)) return null;
    const value = @field(opts, field);
    const T = @TypeOf(value);
    if (T == bool) return value;
    if (comptime @typeInfo(T) == .optional) {
        if (@typeInfo(T).optional.child == bool) return value;
    }
    @compileError("protocol flags must be bool or ?bool");
}

/// Resolves a request-level value against the client-wide default.
/// Generic option literals may use concrete values or typed optionals.
fn requestOverrideOr(opts: anytype, comptime field: []const u8, default: anytype) @TypeOf(default) {
    if (comptime !@hasField(@TypeOf(opts), field)) return default;
    const value = @field(opts, field);
    if (comptime @TypeOf(value) == @TypeOf(null)) return default;
    if (comptime @typeInfo(@TypeOf(value)) == .optional) return value orelse default;
    return value;
}

fn mergeTlsOptions(base: req.TlsOptions, override: anytype) req.TlsOptions {
    const T = @TypeOf(override);
    if (T == @TypeOf(null)) return base;
    if (comptime @typeInfo(T) == .optional) {
        if (override) |value| return mergeTlsOptions(base, value);
        return base;
    }
    if (@typeInfo(T) != .@"struct") @compileError("TLS overrides must be a struct or optional struct");
    return .{
        .verify = requestOverrideOr(override, "verify", base.verify),
        .caBundle = requestOverrideOr(override, "caBundle", base.caBundle),
        .caPem = requestOverrideOr(override, "caPem", base.caPem),
        .clientCertPem = requestOverrideOr(override, "clientCertPem", base.clientCertPem),
        .clientKeyPem = requestOverrideOr(override, "clientKeyPem", base.clientKeyPem),
        .allowTruncation = requestOverrideOr(override, "allowTruncation", base.allowTruncation),
    };
}

fn optionOrNull(opts: anytype, comptime field: []const u8, comptime T: type) ?T {
    if (comptime !@hasField(@TypeOf(opts), field)) return null;
    const value = @field(opts, field);
    if (comptime @typeInfo(@TypeOf(value)) == .optional) return value;
    return value;
}

const RetryPolicy = struct {
    /// Maximum retries.
    maxRetries: u32,
    delayMs: u64,
    /// Status codes that trigger retries.
    statusCodes: []const u16,
    /// Whether retries are allowed for unsafe methods.
    unsafeMethods: bool,
};

fn resolveRetryPolicy(config: Config, opts: anytype) Error!RetryPolicy {
    const maxRetries = requestOverrideOr(opts, "maxRetries", config.maxRetries);
    if (maxRetries > 100) return Error.InvalidRequestOptions;
    return .{
        .maxRetries = maxRetries,
        .delayMs = requestOverrideOr(opts, "retryMs", config.retryMs),
        .statusCodes = requestOverrideOr(opts, "retryStatusCodes", config.retryStatusCodes),
        .unsafeMethods = requestOverrideOr(opts, "retryUnsafeMethods", config.retryUnsafeMethods),
    };
}

/// Nested protocol-engine tuning.
const ProtocolsSchema = z.objectOf(.{
    // HTTP/3 transport tuning. Defaults to the HTTP/3 defaults.
    .http3 = z.withDefault(Http3OptionsSchema, .{}),
}, .{});
/// Nested protocol-engine tuning configuration.
pub const Protocols = ProtocolsSchema.Value;

/// HTTP/3 transport tuning.
const Http3OptionsSchema = z.objectOf(.{
    // QUIC connection and transport configuration. Defaults to `Config{}`.
    .quic = z.withDefault(quicModule.ConfigSchema, .{}),
}, .{});
/// HTTP/3 transport configuration.
pub const Http3Options = Http3OptionsSchema.Value;

/// DNS cache sizing and TTL controls.
const DnsCacheOptionsSchema = z.objectOf(.{
    // Enables the DNS cache. Defaults to `true`.
    .enable = z.withDefault(z.boolean(.{}), true),
    // Positive cache TTL in milliseconds. Defaults to `60000`.
    .ttlMs = z.withDefault(z.nonNegativeInt(i64, .{}), 60_000),
    // Negative cache TTL in milliseconds. Defaults to `5000`.
    .negativeTtlMs = z.withDefault(z.nonNegativeInt(i64, .{}), 5_000),
    // Maximum cached DNS entries. Defaults to `1024`.
    .maxEntries = z.withDefault(z.positiveInt(u32, .{}), 1024),
}, .{});
/// DNS cache configuration and TTL controls.
pub const DnsCacheOptions = DnsCacheOptionsSchema.Value;

/// Automatic client cookie jar options (RFC 6265).
const CookieOptionsSchema = z.objectOf(.{
    // Enables automatic cookie storage. Defaults to `true`.
    .enabled = z.withDefault(z.boolean(.{}), true),
    // Maximum cookies stored in the jar. Defaults to `4096`.
    .maxCookies = z.withDefault(z.positiveInt(usize, .{}), 4096),
    // Optional callback deciding whether a cookie domain is accepted. Defaults to `null`.
    .domainPolicy = z.withDefault(typedSchema(?*const fn (requestHost: []const u8, cookieDomain: []const u8) bool), null),
}, .{});
/// Automatic client cookie jar configuration.
pub const CookieOptions = CookieOptionsSchema.Value;

/// Canonical description of every per-request client option.
///
/// Request calls still accept a struct literal (`client.get(url, .{ ... })`)
/// because payload fields such as `.json`, `.headers`, `.form`, and
/// `.multipart` deliberately accept several concrete shapes. This type is the
/// single, compile-time source of truth for the *names* and documented
/// defaults, and [`validateRequestOptions`] rejects misspelled or unknown
/// fields at build time — there is no runtime string allowlist.
pub const RequestOptionsSchema = blk: {
    @setEvalBranchQuota(10_000);
    break :blk z.objectOf(.{
        // HTTP method override for the request.
        .method = z.optional(z.enumType(Method, .{})),
        // Additional request headers as name/value pairs.
        .headers = z.optional(z.array(req.HeaderSchema, .{})),
        // Structured query parameters appended to the URL.
        .query = z.optional(z.array(req.HeaderSchema, .{})),
        // Streaming request body source.
        .body = z.optional(typedSchema(BodySource)),
        // JSON request payload; encoded with `Content-Type: application/json`.
        .json = z.optional(typedSchema(std.json.Value)),
        // Form fields encoded as `application/x-www-form-urlencoded`.
        .form = z.optional(z.array(req.HeaderSchema, .{})),
        // Plain text request body; sent with `Content-Type: text/plain` by default.
        .text = z.optional(z.string(.{})),
        // Explicit request `Content-Type` header value.
        .contentType = z.optional(z.string(.{ .min = 1 })),
        // Multipart request payload options.
        .multipart = z.optional(MultipartOptionsSchema),
        // Overrides the client redirect policy for this request.
        .followRedirects = z.optional(z.boolean(.{})),
        // Overrides the client maximum redirect count for this request.
        .maxRedirects = z.optional(z.integer(u8, .{})),
        // Allows bare LF line endings for this request.
        .allowLfLineEndings = z.optional(z.boolean(.{})),
        // Overrides the HTTP version selection for this request.
        .httpVersion = z.optional(z.enumType(HttpVersion, .{})),
        // Forces HTTP/1.0 for this request.
        .http10 = z.optional(z.boolean(.{})),
        // Forces HTTP/1.1 for this request.
        .http11 = z.optional(z.boolean(.{})),
        // Requires HTTP/2 for this request.
        .http2 = z.optional(z.boolean(.{})),
        // Requires HTTP/3 for this request.
        .http3 = z.optional(z.boolean(.{})),
        // Overrides TLS options for this request.
        .tls = z.optional(req.TlsOptionsSchema),
        // Explicit `Cookie` header value for this request.
        .cookie = z.optional(z.string(.{})),
        // Enables or bypasses the response cache for this request.
        .cache = z.optional(z.boolean(.{})),
        // Basic credentials in `user:pass` form.
        .basicAuth = z.optional(z.string(.{})),
        // Bearer token for the `Authorization` header.
        .bearerAuth = z.optional(z.string(.{})),
        // Overrides the request timeout in milliseconds.
        .timeoutMs = z.optional(z.integer(u64, .{})),
        // Overrides the maximum response body size in bytes.
        .maxResponseSize = z.optional(z.integer(usize, .{})),
        // Overrides the maximum retry count for this request.
        .maxRetries = z.optional(z.integer(u32, .{ .max = 100 })),
        // Overrides the retry base delay in milliseconds.
        .retryMs = z.optional(z.integer(u64, .{})),
        // Overrides the retry-triggering status codes.
        .retryStatusCodes = z.optional(z.array(z.integer(u16, .{}), .{})),
        // Overrides whether unsafe methods may be retried.
        .retryUnsafeMethods = z.optional(z.boolean(.{})),
        // Overrides the proxy URL for this request.
        .proxy = z.optional(z.string(.{ .min = 1 })),
        // Overrides the multi-hop proxy chain for this request.
        .proxyChain = z.optional(z.array(z.string(.{ .min = 1 }), .{})),
        // Overrides early-data options for this request.
        .earlyData = z.optional(req.EarlyDataOptionsSchema),
        // Optional cooperative cancellation flag checked during I/O.
        .cancel = z.optional(typedSchema(*const std.atomic.Value(bool))),
        // Optional incremental response sink for HTTP/3 streaming downloads.
        .responseSink = z.optional(typedSchema(req.H3ResponseSink)),
    }, .{});
};
/// Canonical list of accepted per-request client option names and defaults.
pub const RequestOptions = RequestOptionsSchema.Value;

/// Canonical multipart request-option shape. Every member is optional so the
/// caller can use any of the supported forms: generic `.parts`, the
/// `.fields` + `.files` shorthand, a single `.file`, or a bare single-part
/// struct with `.name` and `.data` / `.value`.
const MultipartOptionsSchema = z.objectOf(.{
    // Multipart subtype such as `form-data` or `mixed`.
    .subtype = z.optional(typedSchema(encoderMod.Subtype)),
    // Explicit multipart boundary string.
    .boundary = z.optional(z.string(.{ .min = 1 })),
    // Structured multipart parts.
    .parts = z.optional(z.array(encoderMod.PartSchema, .{})),
    // Shorthand form fields.
    .fields = z.optional(z.array(encoderMod.FieldValueSchema, .{})),
    // Shorthand file fields.
    .files = z.optional(z.array(encoderMod.FileSchema, .{})),
    // Single-file shorthand payload.
    .file = z.optional(encoderMod.FileSchema),
    // Single-part name for the bare shorthand form.
    .name = z.optional(z.string(.{})),
    // Filename for the bare single-part shorthand.
    .filename = z.optional(z.string(.{})),
    // Content type for the bare single-part or file shorthand.
    .contentType = z.optional(z.string(.{ .min = 1 })),
    // Data bytes for the bare single-part shorthand.
    .data = z.optional(z.string(.{})),
    // Text value for the bare single-part shorthand.
    .value = z.optional(z.string(.{})),
}, .{});
/// Multipart request option shape.
pub const MultipartOptions = MultipartOptionsSchema.Value;

fn validateNestedOptions(comptime label: []const u8, comptime T: type, comptime Allowed: type) void {
    const info = @typeInfo(T);
    if (info == .optional) return validateNestedOptions(label, info.optional.child, Allowed);
    if (info != .@"struct") return;
    inline for (info.@"struct".field_names) |name| {
        if (comptime !@hasField(Allowed, name)) {
            @compileError("unknown " ++ label ++ " option `." ++ name ++ "`; available options are " ++ @typeName(Allowed));
        }
    }
}

fn validateRequestOptions(comptime Options: type) void {
    if (@typeInfo(Options) != .@"struct") @compileError("client request options must be a struct literal");
    inline for (@typeInfo(Options).@"struct".field_names) |name| {
        if (comptime !@hasField(RequestOptions, name)) {
            @compileError("unknown client request option `." ++ name ++ "`; available options are " ++ @typeName(RequestOptions));
        }
    }
    if (@hasField(Options, "tls")) {
        validateNestedOptions("TLS", @FieldType(Options, "tls"), req.TlsOptions);
    }
    if (@hasField(Options, "earlyData")) {
        validateNestedOptions("early-data", @FieldType(Options, "earlyData"), req.EarlyDataOptions);
    }
    if (@hasField(Options, "multipart")) {
        validateNestedOptions("multipart", @FieldType(Options, "multipart"), MultipartOptions);
    }
}

/// GraphQL options add only `.operationName` to the standard request options.
const GraphQLOptions = struct {
    operationName: ?[]const u8 = null,
};

fn validateGraphQLOptions(comptime Options: type) void {
    if (@typeInfo(Options) != .@"struct") @compileError("GraphQL options must be a struct literal");
    inline for (@typeInfo(Options).@"struct".field_names) |name| {
        if (comptime !@hasField(RequestOptions, name) and !@hasField(GraphQLOptions, name)) {
            @compileError("unknown GraphQL option `." ++ name ++ "`");
        }
    }
    if (@hasField(Options, "tls")) {
        validateNestedOptions("TLS", @FieldType(Options, "tls"), req.TlsOptions);
    }
    if (@hasField(Options, "earlyData")) {
        validateNestedOptions("early-data", @FieldType(Options, "earlyData"), req.EarlyDataOptions);
    }
}

/// Completed client response type.
pub const Response = req.Response;
/// Streaming client response type.
pub const ResponseStream = req.ResponseStream;
/// Client error set.
pub const Error = req.Error;
/// Type-erased request or response body source.
pub const BodySource = req.BodySource;
/// Body source backed by a byte slice.
pub const SliceReader = req.SliceReader;
/// Body source backed by a callback.
pub const CallbackReader = req.CallbackReader;

fn normalizeHttpVersion(val: anytype) HttpVersion {
    const T = @TypeOf(val);
    if (T == HttpVersion) return val;
    if (comptime @typeInfo(T) == .enum_literal) {
        const tag = @tagName(val);
        if (std.mem.eql(u8, tag, "http10")) return .http10;
        if (std.mem.eql(u8, tag, "http11")) return .http11;
        if (std.mem.eql(u8, tag, "http2") or std.mem.eql(u8, tag, "h2")) return .http2;
        if (std.mem.eql(u8, tag, "http3") or std.mem.eql(u8, tag, "h3")) return .http3;
        if (std.mem.eql(u8, tag, "auto")) return .auto;
    }
    return val;
}

fn normalizeMethod(raw: anytype) Method {
    const T = @TypeOf(raw);
    if (T == Method) return raw;
    if (comptime @typeInfo(T) == .enum_literal) {
        const tag = @tagName(raw);
        const methodInfo = @typeInfo(Method).@"enum";
        inline for (methodInfo.field_names, methodInfo.field_values) |fname, fvalue| {
            if (std.ascii.eqlIgnoreCase(tag, fname)) {
                return @fromBackingInt(@intCast(fvalue));
            }
        }
    }
    if (comptime @typeInfo(T) == .pointer) {
        if (Method.fromString(raw)) |m| return m;
    }
    return .GET;
}

fn extractMethod(opts: anytype) Method {
    if (@hasField(@TypeOf(opts), "method")) {
        const raw = opts.method;
        const T = @TypeOf(raw);
        if (comptime @typeInfo(T) == .optional) {
            if (raw) |m| return normalizeMethod(m);
            return .GET;
        } else {
            return normalizeMethod(raw);
        }
    }
    return .GET;
}

/// True when an optional option is present and carries a value. Used to reject
/// conflicting body options instead of silently preferring one.
fn optionPresent(opts: anytype, comptime name: []const u8) bool {
    if (!@hasField(@TypeOf(opts), name)) return false;
    const v = @field(opts, name);
    const T = @TypeOf(v);
    if (T == @TypeOf(null)) return false;
    if (comptime @typeInfo(T) == .optional) return v != null;
    return true;
}

fn extractBodySource(opts: anytype) ?req.BodySource {
    const O = @TypeOf(opts);
    if (@hasField(O, "body")) {
        const v = opts.body;
        const T = @TypeOf(v);
        if (T == req.BodySource) return v;
        if (comptime @typeInfo(T) == .optional and @typeInfo(T).optional.child == req.BodySource) return v;
    }
    return null;
}

fn requestBodyCanReplay(opts: anytype) bool {
    const source = extractBodySource(opts) orelse return true;
    return source.canReset();
}

fn resetRequestBody(opts: anytype) bool {
    const source = extractBodySource(opts) orelse return true;
    if (!source.canReset()) return false;
    source.reset() catch return false;
    return true;
}

fn extractCancel(opts: anytype) ?*const std.atomic.Value(bool) {
    const O = @TypeOf(opts);
    if (@hasField(O, "cancel")) {
        const value = opts.cancel;
        if (comptime @typeInfo(@TypeOf(value)) == .optional) return value;
        return value;
    }
    return null;
}

fn fetchForParsing(client: *Client, url: []const u8, opts: anytype) !req.Response {
    return client.get(url, opts);
}

/// `client.document.fetch(...)` — fetches and auto-detects HTML, XML, feed,
/// robots, or sitemap documents from the response media type.
pub const DocumentApi = struct {
    /// Fetches `url` and parses the body using the detected document type.
    pub fn fetch(self: *DocumentApi, url: []const u8, opts: anytype) !@import("../../parsing/document.zig").Document {
        const client: *Client = @fieldParentPtr("document", self);
        var res = try fetchForParsing(client, url, opts);
        defer res.deinit();
        return @import("../../parsing/document.zig").Parser.init(client.allocator, .{}).parse(res.body, res.header("content-type"));
    }
};

/// `client.html.fetch(...)` — fetches and parses an HTML document.
pub const HtmlApi = struct {
    /// Fetches `url` and parses the body as HTML.
    pub fn fetch(self: *HtmlApi, url: []const u8, opts: anytype) !@import("../../parsing/document.zig").Document {
        const client: *Client = @fieldParentPtr("html", self);
        var res = try fetchForParsing(client, url, opts);
        defer res.deinit();
        return @import("../../parsing/document.zig").Parser.init(client.allocator, .{}).parseHtml(res.body);
    }
};

/// `client.xml.fetch(...)` — fetches and parses an XML document.
pub const XmlApi = struct {
    /// Fetches `url` and parses the body as XML.
    pub fn fetch(self: *XmlApi, url: []const u8, opts: anytype) !@import("../../parsing/document.zig").Document {
        const client: *Client = @fieldParentPtr("xml", self);
        var res = try fetchForParsing(client, url, opts);
        defer res.deinit();
        return @import("../../parsing/document.zig").Parser.init(client.allocator, .{}).parseXml(res.body);
    }
};

/// `client.feed.fetch(...)` — fetches and parses RSS, Atom, or JSON feeds.
pub const FeedApi = struct {
    /// Fetches `url` and parses the body as a feed.
    pub fn fetch(self: *FeedApi, url: []const u8, opts: anytype) !@import("../../parsing/feed.zig").Feed {
        const client: *Client = @fieldParentPtr("feed", self);
        var res = try fetchForParsing(client, url, opts);
        defer res.deinit();
        return @import("../../parsing/feed.zig").parse(client.allocator, res.body, res.header("content-type"));
    }
};

/// `client.robots.fetch(...)` — fetches and parses a `robots.txt` file.
pub const RobotsApi = struct {
    /// Fetches `url` and parses the body as a robots file.
    pub fn fetch(self: *RobotsApi, url: []const u8, opts: anytype) !@import("../../parsing/robots.zig").RobotsFile {
        const client: *Client = @fieldParentPtr("robots", self);
        var res = try fetchForParsing(client, url, opts);
        defer res.deinit();
        return @import("../../parsing/robots.zig").parse(client.allocator, res.body);
    }
};

/// `client.sitemap.fetch(...)` — fetches and parses an XML sitemap.
pub const SitemapApi = struct {
    /// Fetches `url` and parses the body as a sitemap.
    pub fn fetch(self: *SitemapApi, url: []const u8, opts: anytype) !@import("../../parsing/sitemap.zig").Sitemap {
        const client: *Client = @fieldParentPtr("sitemap", self);
        var res = try fetchForParsing(client, url, opts);
        defer res.deinit();
        return @import("../../parsing/sitemap.zig").parse(client.allocator, res.body);
    }
};

/// Client-side TLS session cache for TLS 1.3 tickets and TLS 1.2 tickets /
/// session IDs. Reached as `client.session`, so cached resumption state is
/// inspected and managed through explicit `.{}` options:
///
/// ```zig
/// if (client.session.cache("example.com", 443, .{ .alpn = "h3" })) |session| {
///     defer session.deinit(allocator);
/// }
/// ```
pub const Session = struct {
    /// TLS 1.3 session resumption cache owned by this view.
    sessions: tlsSessionCache.SessionCache,
    /// TLS 1.2 ticket/session-ID resumption cache owned by this view.
    tls12Sessions: tls12SessionCache.Cache = .{},
    /// I/O handle used for session operations.
    io: std.Io,
    /// Default TLS options used when a call omits explicit TLS options.
    defaultTls: req.TlsOptions,

    const CacheOptionsSchema = z.objectOf(.{
        // ALPN protocol identifier used to key cached sessions. Defaults to `"h2"`.
        .alpn = z.withDefault(z.string(.{ .min = 1 }), "h2"),
        // Optional TLS options used when none are supplied at call time.
        .tls = z.optional(req.TlsOptionsSchema),
    }, .{});
    /// Options for inspecting or removing TLS sessions from the cache.
    pub const CacheOptions = CacheOptionsSchema.Value;

    /// Options for `Session.init`. The default TLS options are used as the
    /// fallback policy when `cache`/`store` are called without explicit `.tls`.
    pub const InitOptions = struct {
        tls: ?req.TlsOptions = null,
    };

    /// Initializes a session cache view with default options.
    pub fn init(allocator: Allocator, io: std.Io, options: InitOptions) Session {
        return .{
            .sessions = tlsSessionCache.SessionCache.init(allocator),
            .tls12Sessions = .{},
            .io = io,
            .defaultTls = options.tls orelse .{},
        };
    }

    /// Releases all cached TLS sessions.
    pub fn deinit(self: *Session) void {
        self.sessions.deinit();
        self.tls12Sessions.deinit();
    }

    /// Returns an owned copy of a cached session for `host`/`port`, or `null`.
    /// The caller owns the result and releases it with `ClientSession.deinit`.
    pub fn cache(self: *Session, host: []const u8, port: u16, options: CacheOptions) ?tlsSessionCache.ClientSession {
        const tls = options.tls orelse self.defaultTls;
        return self.sessions.getWithAlpnPolicy(
            host,
            port,
            @intCast(clock.millisNow(self.io)),
            options.alpn,
            req.sessionPolicyFingerprint(tls),
        );
    }

    /// Stores an owned copy of `session` for later resumption.
    pub fn store(self: *Session, host: []const u8, port: u16, session: *const tlsSessionCache.ClientSession, options: CacheOptions) void {
        const tls = options.tls orelse self.defaultTls;
        self.sessions.putWithPolicy(host, port, session, req.sessionPolicyFingerprint(tls));
    }

    /// Returns a copy of a cached TLS 1.2 session for `host`/`port`, or `null`.
    /// The caller should call `zero()` on the result when done.
    pub fn cacheTls12(self: *Session, host: []const u8, port: u16, options: CacheOptions) ?tls12Client.ClientSession {
        const tls = options.tls orelse self.defaultTls;
        return self.tls12Sessions.getWithPolicy(
            host,
            port,
            clock.millisNow(self.io),
            req.sessionPolicyFingerprint(tls),
        );
    }

    /// Stores a TLS 1.2 ticket/session-ID session for later resumption.
    pub fn storeTls12(self: *Session, host: []const u8, port: u16, session: *const tls12Client.ClientSession, options: CacheOptions) void {
        const tls = options.tls orelse self.defaultTls;
        self.tls12Sessions.putWithPolicy(host, port, session, req.sessionPolicyFingerprint(tls));
    }
};

/// Pooled HTTP/1.0, HTTP/1.1, HTTP/2, and HTTP/3 client.
///
/// The client owns its connection pool, DNS cache, and TLS session cache and
/// borrows the allocator and `std.Io` supplied to `init`. Request methods take
/// a `.{}` options literal; unknown option names are rejected at compile time.
pub const Client = struct {
    /// HTML parsing API facade.
    pub const Document = DocumentApi;
    /// HTML document parsing helpers.
    pub const Html = HtmlApi;
    /// XML parsing helpers.
    pub const Xml = XmlApi;
    /// RSS, Atom, and JSON feed parsing helpers.
    pub const Feed = FeedApi;
    /// robots.txt parsing helpers.
    pub const Robots = RobotsApi;
    /// XML sitemap parsing helpers.
    pub const Sitemap = SitemapApi;

    /// HTML and XML document parsing helpers.
    document: DocumentApi = .{},
    /// HTML parsing helpers.
    html: HtmlApi = .{},
    /// XML parsing helpers.
    xml: XmlApi = .{},
    /// Feed parsing helpers.
    feed: FeedApi = .{},
    /// robots.txt parsing helpers.
    robots: RobotsApi = .{},
    /// Sitemap parsing helpers.
    sitemap: SitemapApi = .{},
    allocator: Allocator,
    io: std.Io,
    pool: Pool,
    config: Config,
    dnsCache: ?dnsCache.Cache = null,
    /// Automatic RFC 6265 cookie jar when `config.cookies.enabled` is true.
    cookies: ?cookieJarMod.Jar = null,
    /// RFC 9111 HTTP response cache when `config.cache.enabled` is true.
    httpCache: ?httpCacheMod.HttpCache = null,
    /// Origin-keyed TLS 1.3 and TLS 1.2 session caches for automatic
    /// resumption on the native TLS paths. Reached as `client.session`.
    session: Session,
    /// False when the configuration failed schema validation; requests then
    /// fail with `error.InvalidConfig` instead of running with bad bounds.
    configValid: bool = true,

    /// Creates a client from an explicit allocator, shared I/O, and a partial
    /// or full `.{}` config. Omitted fields keep their declared defaults.
    ///
    /// ```zig
    /// var client = httpx.Client.init(allocator, io, .{ .timeoutMs = 5_000 });
    /// defer client.deinit();
    /// ```
    pub fn init(allocator: Allocator, io: std.Io, config: Config) Client {
        var scratch: [4096]u8 = undefined;
        const configValid = blk: {
            // A scratch-buffer overflow means validation could not run; fail
            // closed so bad bounds are never accepted.
            const issue = z.checkFirst(ConfigSchema, config, &scratch, .{}) catch break :blk false;
            break :blk issue == null;
        };
        var c = Client{
            .allocator = allocator,
            .io = io,
            .pool = Pool.init(allocator, io, config.pool),
            .config = config,
            .session = Session.init(allocator, io, .{ .tls = config.tls }),
            .configValid = configValid,
        };
        if (config.dnsCache.enable) {
            c.dnsCache = dnsCache.Cache.init(
                allocator,
                io,
                .{
                    .ttlMs = config.dnsCache.ttlMs,
                    .negativeTtlMs = config.dnsCache.negativeTtlMs,
                    .maxEntries = config.dnsCache.maxEntries,
                },
                req.systemLookupStrings,
                null,
            );
        }
        if (config.cookies.enabled) {
            c.cookies = cookieJarMod.Jar.init(allocator, io, .{
                .maxCookies = config.cookies.maxCookies,
                .domainPolicy = config.cookies.domainPolicy,
            });
        }
        if (config.cache.enabled) {
            c.httpCache = httpCacheMod.HttpCache.init(allocator, io, config.cache);
        }
        return c;
    }

    /// Releases the DNS cache, cookie jar, HTTP cache, connection pool, and TLS session cache.
    pub fn deinit(self: *Client) void {
        if (self.dnsCache) |*cache| cache.deinit();
        if (self.cookies) |*jar| jar.deinit();
        if (self.httpCache) |*hc| hc.deinit();
        self.pool.deinit();
        self.session.deinit();
    }

    /// GET request. `url` is the first argument; `opts` is request options.
    ///   const res = try client.get("https://example.com/api", .{});
    pub fn get(self: *Client, url: []const u8, opts: anytype) Error!Response {
        return self.doRequestWithOverride(.GET, url, opts);
    }

    /// POST request. `url` is the first argument; `opts` carries body/json/form.
    ///   const res = try client.post("https://example.com/api", .{ .json = payload });
    pub fn post(self: *Client, url: []const u8, opts: anytype) Error!Response {
        return self.doRequestWithOverride(.POST, url, opts);
    }

    /// PUT request.
    ///   const res = try client.put("https://example.com/api/1", .{ .json = payload });
    pub fn put(self: *Client, url: []const u8, opts: anytype) Error!Response {
        return self.doRequestWithOverride(.PUT, url, opts);
    }

    /// PATCH request.
    ///   const res = try client.patch("https://example.com/api/1", .{ .json = payload });
    pub fn patch(self: *Client, url: []const u8, opts: anytype) Error!Response {
        return self.doRequestWithOverride(.PATCH, url, opts);
    }

    /// DELETE request.
    ///   const res = try client.delete("https://example.com/api/1", .{});
    pub fn delete(self: *Client, url: []const u8, opts: anytype) Error!Response {
        return self.doRequestWithOverride(.DELETE, url, opts);
    }

    /// HEAD request — response has no body.
    ///   const res = try client.head("https://example.com/api", .{});
    pub fn head(self: *Client, url: []const u8, opts: anytype) Error!Response {
        return self.doRequestWithOverride(.HEAD, url, opts);
    }

    /// OPTIONS request.
    ///   const res = try client.options("https://example.com/api", .{});
    pub fn options(self: *Client, url: []const u8, opts: anytype) Error!Response {
        return self.doRequestWithOverride(.OPTIONS, url, opts);
    }

    /// Generic request with explicit method in opts (.method = .GET / .POST / ...).
    ///   const res = try client.request("https://example.com/", .{ .method = .GET });
    /// Fetch-style convenience operation backed by the same native request
    /// transport as `request`. It does not apply browser-only policies;
    /// response ownership and supported options are identical.
    pub fn fetch(self: *Client, url: []const u8, opts: anytype) Error!Response {
        return self.request(url, opts);
    }

    /// Sends a generic request; `.method` selects the method and defaults to GET.
    pub fn request(self: *Client, url: []const u8, opts: anytype) Error!Response {
        const m: Method = extractMethod(opts);
        return self.doRequestWithOverride(m, url, opts);
    }

    /// Streaming request returning an incremental unbuffered `ResponseStream`.
    pub fn requestStream(self: *Client, url: []const u8, opts: anytype) Error!ResponseStream {
        const m: Method = extractMethod(opts);
        return self.doRequestStream(m, url, opts);
    }

    /// One request in a batched client call.
    pub const BatchRequest = struct {
        /// HTTP method for the batch request. Defaults to `GET`.
        method: Method = .GET,
        /// Request URL.
        url: []const u8,
        /// Optional request body bytes.
        body: ?[]const u8 = null,
        headers: []const req.Header = &.{},
        /// Optional TLS options for this batch item.
        tls: ?req.TlsOptions = null,
    };

    const BatchOptionsSchema = z.objectOf(.{
        .httpVersion = z.optional(z.enumType(HttpVersion, .{})),
        .http10 = z.optional(z.boolean(.{})),
        .http11 = z.optional(z.boolean(.{})),
        .http2 = z.optional(z.boolean(.{})),
        .http3 = z.optional(z.boolean(.{})),
        .tls = z.optional(req.TlsOptionsSchema),
        .maxRetries = z.optional(z.integer(u32, .{ .max = 100 })),
        .retryMs = z.optional(z.integer(u64, .{})),
        .retryStatusCodes = z.optional(z.array(z.integer(u16, .{}), .{})),
        .retryUnsafeMethods = z.optional(z.boolean(.{})),
    }, .{});
    /// Options applied to a batch of requests.
    pub const BatchOptions = BatchOptionsSchema.Value;

    fn validateBatchOptions(comptime Options: type) void {
        if (@typeInfo(Options) != .@"struct") @compileError("batch options must be a struct literal");
        inline for (@typeInfo(Options).@"struct".field_names) |name| {
            if (comptime !@hasField(BatchOptions, name)) {
                @compileError("unknown client batch option `." ++ name ++ "`; available options are " ++ @typeName(BatchOptions));
            }
        }
        if (@hasField(Options, "tls")) validateNestedOptions("TLS", @FieldType(Options, "tls"), req.TlsOptions);
    }

    /// Outcome of one request in a batch.
    pub const BatchResult = union(enum) {
        /// Successful response.
        ok: Response,
        /// Request error.
        err: Error,
        /// Releases owned resources and resets the value.
        pub fn deinit(self: *BatchResult) void {
            switch (self.*) {
                .ok => |*r| r.deinit(),
                .err => {},
            }
        }
    };

    /// Executes a batch of requests. When all requests target the same origin
    /// over HTTP/2 (`httpVersion = .http2`), they are multiplexed concurrently
    /// over a single pooled HTTP/2 connection; otherwise each request runs
    /// through `self.request`. Caller owns the returned slice and must call
    /// `deinit()` on each `.ok` result and free the slice with `client.allocator`.
    pub fn batch(self: *Client, requests: []const BatchRequest, opts: anytype) Error![]BatchResult {
        validateBatchOptions(@TypeOf(opts));
        if (!self.configValid) return Error.InvalidConfig;
        const retry = try resolveRetryPolicy(self.config, opts);
        const results = self.allocator.alloc(BatchResult, requests.len) catch return Error.OutOfMemory;
        if (requests.len == 0) return results;

        var completed: usize = 0;
        errdefer {
            for (results[0..completed]) |*r| r.deinit();
            self.allocator.free(results);
        }

        // Retry-enabled batches use the standard request path so each result
        // gets the same replay, cancellation, and Retry-After behavior as a
        // standalone call. The multiplexed path remains available otherwise.
        const batchVersion = resolveHttpVersion(self.config, opts);
        const wantH2 = batchVersion == .http2;
        const wantH3 = batchVersion == .http3;
        const batchTls = if (@hasField(@TypeOf(opts), "tls"))
            mergeTlsOptions(self.config.tls orelse req.TlsOptions{}, opts.tls)
        else
            self.config.tls orelse req.TlsOptions{};
        var sameTls = true;
        for (requests) |r| {
            if (r.tls) |itemTls| {
                if (!std.meta.eql(itemTls, batchTls)) sameTls = false;
            }
        }

        if (retry.maxRetries == 0 and sameTls and wantH3 and requests.len > 1) {
            if (try self.tryBatchHttp3Multiplex(requests, results, batchTls)) {
                return results;
            }
        }

        if (retry.maxRetries == 0 and sameTls and wantH2 and requests.len > 1) {
            if (try self.tryBatchHttp2Multiplex(requests, results, batchTls)) {
                return results;
            }
        }

        for (requests, 0..) |r, i| {
            const res = self.doRequestWithOverride(r.method, r.url, .{
                .body = r.body,
                .headers = r.headers,
                .tls = if (r.tls) |itemTls| itemTls else batchTls,
                .httpVersion = batchVersion,
                .maxRetries = retry.maxRetries,
                .retryMs = retry.delayMs,
                .retryStatusCodes = retry.statusCodes,
                .retryUnsafeMethods = retry.unsafeMethods,
            });
            results[i] = if (res) |ok| .{ .ok = ok } else |e| .{ .err = e };
            completed += 1;
        }
        return results;
    }

    fn tryBatchHttp3Multiplex(self: *Client, requests: []const BatchRequest, results: []BatchResult, tlsOpts: req.TlsOptions) Error!bool {
        const uriMod = @import("../../common/http/root.zig").uri;
        const h3t = @import("../../protocols/http3/root.zig").transport;

        const firstUri = uriMod.parse(requests[0].url) catch return false;
        if (!std.ascii.eqlIgnoreCase(firstUri.scheme, "https")) return false;
        if (firstUri.host.len == 0 or firstUri.host.len > 255) return false;
        const port = uriMod.effectivePort(&firstUri);

        for (requests[1..]) |r| {
            const u = uriMod.parse(r.url) catch return false;
            if (!std.ascii.eqlIgnoreCase(u.scheme, firstUri.scheme)) return false;
            if (!std.ascii.eqlIgnoreCase(u.host, firstUri.host)) return false;
            if (uriMod.effectivePort(&u) != port) return false;
        }

        const policy = req.sessionPolicyFingerprint(tlsOpts);
        const timeoutMs: u64 = self.config.timeoutMs orelse 30_000;

        const pc = self.pool.acquireH3(firstUri.host, port, policy) orelse blk: {
            const addr = addressMod.Address.parseIp(firstUri.host) catch return false;
            var dst = addr;
            dst.port = port;
            break :blk h3t.PooledConn.connect(
                self.allocator,
                self.io,
                firstUri.host,
                port,
                dst.toStd(null),
                .{
                    .verify = tlsOpts.verify,
                    .caPem = tlsOpts.caPem,
                    .timeoutMs = timeoutMs,
                    .quic = self.config.protocols.http3.quic,
                },
            ) catch return false;
        };
        defer {
            if (pc.isReusable()) {
                self.pool.releaseH3(firstUri.host, port, policy, pc);
            } else {
                pc.deinit();
            }
        }

        const sids = self.allocator.alloc(?u64, requests.len) catch return Error.OutOfMemory;
        defer self.allocator.free(sids);
        // Keep SliceReader backing structs alive until waitResponse finishes
        // pumping request bodies on every multiplexed stream.
        const readers = self.allocator.alloc(req.SliceReader, requests.len) catch return Error.OutOfMemory;
        defer self.allocator.free(readers);

        var authBuf: [300]u8 = undefined;
        const authority = if (std.mem.indexOfScalar(u8, firstUri.host, ':') != null)
            std.fmt.bufPrint(&authBuf, "[{s}]:{d}", .{ firstUri.host, port }) catch return false
        else
            std.fmt.bufPrint(&authBuf, "{s}:{d}", .{ firstUri.host, port }) catch return false;

        for (requests, 0..) |r, i| {
            const u = uriMod.parse(r.url) catch {
                sids[i] = null;
                results[i] = .{ .err = Error.InvalidUrl };
                continue;
            };
            const path = if (u.query.len > 0)
                std.fmt.allocPrint(self.allocator, "{s}?{s}", .{ u.path, u.query }) catch return Error.OutOfMemory
            else
                u.path;
            defer if (u.query.len > 0) self.allocator.free(path);

            const bodySource: ?req.BodySource = if (r.body) |body| blk: {
                readers[i] = req.SliceReader.init(body);
                break :blk readers[i].source();
            } else null;

            const sid = pc.client.startRequestStreaming(
                r.method.toString(),
                "https",
                authority,
                path,
                r.headers,
                bodySource,
                &pc.pump,
                pc.dest,
                timeoutMs,
                @min(self.config.maxResponseSize orelse req.maxResponseBodySize, req.maxResponseBodySize),
            ) catch |err| {
                sids[i] = null;
                results[i] = .{ .err = switch (err) {
                    error.OutOfMemory => Error.OutOfMemory,
                    error.ResponseTooLarge => Error.ResponseTooLarge,
                    error.Timeout => Error.Timeout,
                    else => Error.ProtocolViolation,
                } };
                continue;
            };
            sids[i] = sid;
        }

        for (requests, 0..) |_, i| {
            const sid = sids[i] orelse continue;
            var h3Resp = pc.client.waitResponse(sid, &pc.pump, pc.dest, timeoutMs) catch |e| {
                results[i] = .{ .err = switch (e) {
                    error.OutOfMemory => Error.OutOfMemory,
                    error.ResponseTooLarge => Error.ResponseTooLarge,
                    error.Timeout => Error.Timeout,
                    else => Error.ProtocolViolation,
                } };
                continue;
            };
            const headers = self.allocator.alloc(req.Header, h3Resp.headers.len) catch {
                h3Resp.deinit();
                for (results[0..i]) |*prev| {
                    switch (prev.*) {
                        .ok => |*ok| ok.deinit(),
                        .err => {},
                    }
                }
                return Error.OutOfMemory;
            };
            for (h3Resp.headers, 0..) |h, hi| {
                headers[hi] = .{ .name = h.name, .value = h.value };
            }
            self.allocator.free(h3Resp.headers);
            for (h3Resp.trailers) |t| {
                self.allocator.free(t.name);
                self.allocator.free(t.value);
            }
            self.allocator.free(h3Resp.trailers);
            results[i] = .{ .ok = .{
                .allocator = self.allocator,
                .status = h3Resp.status,
                .version = .http3,
                .headers = headers,
                .body = h3Resp.body,
            } };
        }
        return true;
    }

    fn tryBatchHttp2Multiplex(self: *Client, requests: []const BatchRequest, results: []BatchResult, tlsOpts: req.TlsOptions) Error!bool {
        const uriMod = @import("../../common/http/root.zig").uri;
        const h2t = @import("../../protocols/http2/root.zig").transport;

        const firstUri = uriMod.parse(requests[0].url) catch return false;
        const isTls = std.ascii.eqlIgnoreCase(firstUri.scheme, "https");
        if (!isTls and !std.ascii.eqlIgnoreCase(firstUri.scheme, "http")) return false;
        if (firstUri.host.len == 0 or firstUri.host.len > 255) return false;
        const port = uriMod.effectivePort(&firstUri);

        for (requests[1..]) |r| {
            const u = uriMod.parse(r.url) catch return false;
            if (!std.ascii.eqlIgnoreCase(u.scheme, firstUri.scheme)) return false;
            if (!std.ascii.eqlIgnoreCase(u.host, firstUri.host)) return false;
            if (uriMod.effectivePort(&u) != port) return false;
        }

        const h2Policy = req.sessionPolicyFingerprint(tlsOpts);
        const pc = self.pool.acquireH2WithPolicy(firstUri.host, port, isTls, h2Policy) orelse blk: {
            const addr = addressMod.Address.parseIp(firstUri.host) catch return false;
            var dst = addr;
            dst.port = port;
            if (!isTls) {
                var sock = tcp.connectAddress(self.io, &dst) catch return false;
                break :blk h2t.PooledConn.wrapPlain(self.allocator, sock) catch {
                    sock.close();
                    return false;
                };
            }
            const tlsClientMod = @import("../../protocols/tls/root.zig").client;
            var tlsOwner = tlsClientMod.Client.init(self.allocator, self.io, .{}) catch return false;
            defer tlsOwner.deinit();
            const box = self.allocator.create(h2t.TlsBox) catch return Error.OutOfMemory;
            var boxOwned = true;
            defer if (boxOwned) self.allocator.destroy(box);
            box.sock = tcp.connectAddressStream(self.io, &dst) catch return false;
            var sockOwned = true;
            defer if (sockOwned) box.sock.close();
            box.conn = tlsOwner.connect(&box.sock, firstUri.host, .{
                .verify = tlsOpts.verify,
                .caPem = tlsOpts.caPem,
                .caBundle = tlsOpts.caBundle,
                .clientCertPem = tlsOpts.clientCertPem,
                .clientKeyPem = tlsOpts.clientKeyPem,
                .minVersion = tlsOpts.minVersion,
                .maxVersion = tlsOpts.maxVersion,
                .alpn = &.{.h2},
                .allowTruncation = tlsOpts.allowTruncation,
            }) catch return false;
            var connOwned = true;
            defer if (connOwned) box.conn.deinit();
            if (box.conn.alpn() != .h2) {
                return Error.AlpnNegotiationFailed;
            }
            const wrapped = h2t.PooledConn.wrapTls(self.allocator, box) catch return false;
            connOwned = false;
            sockOwned = false;
            boxOwned = false;
            break :blk wrapped;
        };
        defer {
            if (pc.isReusable()) {
                self.pool.releaseH2WithPolicy(firstUri.host, port, isTls, h2Policy, pc);
            } else {
                pc.deinit();
            }
        }

        const sids = self.allocator.alloc(?u31, requests.len) catch return Error.OutOfMemory;
        defer self.allocator.free(sids);

        var authBuf: [300]u8 = undefined;
        const authority = if (std.mem.indexOfScalar(u8, firstUri.host, ':') != null)
            std.fmt.bufPrint(&authBuf, "[{s}]:{d}", .{ firstUri.host, port }) catch return false
        else
            std.fmt.bufPrint(&authBuf, "{s}:{d}", .{ firstUri.host, port }) catch return false;

        for (requests, 0..) |r, i| {
            const u = uriMod.parse(r.url) catch {
                sids[i] = null;
                results[i] = .{ .err = Error.InvalidUrl };
                continue;
            };
            const path = if (u.query.len > 0)
                std.fmt.allocPrint(self.allocator, "{s}?{s}", .{ u.path, u.query }) catch return Error.OutOfMemory
            else
                u.path;
            defer if (u.query.len > 0) self.allocator.free(path);

            const sid = pc.client.beginRequest(
                r.method.toString(),
                path,
                r.headers,
                if (isTls) "https" else "http",
                authority,
                r.body,
                self.config.maxResponseSize orelse h2t.maxResponseBodySize,
            ) catch {
                sids[i] = null;
                results[i] = .{ .err = Error.ProtocolViolation };
                continue;
            };
            if (r.body) |b| {
                if (b.len > 0) {
                    var sent: usize = 0;
                    _ = pc.client.sendRequestBody(sid, b, &sent) catch |e| {
                        sids[i] = null;
                        results[i] = .{ .err = switch (e) {
                            error.OutOfMemory => Error.OutOfMemory,
                            else => Error.WriteFailed,
                        } };
                        continue;
                    };
                }
            }
            sids[i] = sid;
        }

        for (requests, 0..) |_, i| {
            const sid = sids[i] orelse continue;
            const h2Resp = pc.client.awaitResponse(sid) catch |e| {
                results[i] = .{ .err = switch (e) {
                    error.OutOfMemory => Error.OutOfMemory,
                    error.ResponseTooLarge => Error.ResponseTooLarge,
                    else => Error.ProtocolViolation,
                } };
                continue;
            };
            for (h2Resp.trailers) |t| {
                self.allocator.free(t.name);
                self.allocator.free(t.value);
            }
            self.allocator.free(h2Resp.trailers);
            results[i] = .{ .ok = .{
                .allocator = self.allocator,
                .status = h2Resp.status,
                .version = .http2,
                .headers = h2Resp.headers,
                .body = h2Resp.body,
            } };
        }
        return true;
    }

    /// Opens a WebSocket session reusing this client's allocator and `std.Io`.
    /// Release the returned session with `deinit`.
    pub fn ws(self: *Client, url: []const u8, config: wsMod.client.Config) !wsMod.Session {
        return wsMod.client.open(self.allocator, self.io, url, config);
    }

    /// Opens a Server-Sent Events (SSE) stream using `Accept: text/event-stream`
    /// and `Cache-Control: no-cache`, merging any caller-supplied request options
    /// (timeouts, headers, TLS, auth, cancel, proxy, etc.).
    /// Release the returned stream with `deinit`.
    pub fn sse(self: *Client, url: []const u8, opts: anytype) Error!ResponseStream {
        const defaultSseHeaders = [_]req.Header{
            .{ .name = "accept", .value = "text/event-stream" },
            .{ .name = "cache-control", .value = "no-cache" },
        };
        const T = @TypeOf(opts);
        if (@typeInfo(T) != .@"struct") @compileError("options must be a struct");
        const hasHeaders = @hasField(T, "headers");
        var mergedHeaders: std.ArrayList(req.Header) = .empty;
        defer mergedHeaders.deinit(self.allocator);
        try mergedHeaders.appendSlice(self.allocator, &defaultSseHeaders);
        if (hasHeaders) {
            const extra = @field(opts, "headers");
            const ExtraT = @TypeOf(extra);
            if (@typeInfo(ExtraT) == .optional) {
                if (extra) |eh| try mergedHeaders.appendSlice(self.allocator, eh);
            } else {
                try mergedHeaders.appendSlice(self.allocator, extra);
            }
        }
        return self.requestStream(url, .{
            .method = .GET,
            .headers = mergedHeaders.items,
            .timeoutMs = if (@hasField(T, "timeoutMs")) opts.timeoutMs else @as(?u64, null),
            .tls = if (@hasField(T, "tls")) opts.tls else @as(?req.TlsOptions, null),
            .basicAuth = if (@hasField(T, "basicAuth")) opts.basicAuth else @as(?[]const u8, null),
            .bearerAuth = if (@hasField(T, "bearerAuth")) opts.bearerAuth else @as(?[]const u8, null),
            .proxy = if (@hasField(T, "proxy")) opts.proxy else @as(?[]const u8, null),
            .proxyChain = if (@hasField(T, "proxyChain")) opts.proxyChain else @as([]const []const u8, &.{}),
            .cancel = if (@hasField(T, "cancel")) opts.cancel else @as(?*const std.atomic.Value(bool), null),
            .http10 = if (@hasField(T, "http10")) opts.http10 else @as(?bool, null),
            .http11 = if (@hasField(T, "http11")) opts.http11 else @as(?bool, null),
            .http2 = if (@hasField(T, "http2")) opts.http2 else @as(?bool, null),
            .http3 = if (@hasField(T, "http3")) opts.http3 else @as(?bool, null),
            .followRedirects = if (@hasField(T, "followRedirects")) opts.followRedirects else @as(?bool, null),
            .maxRedirects = if (@hasField(T, "maxRedirects")) opts.maxRedirects else @as(?u8, null),
            .allowLfLineEndings = if (@hasField(T, "allowLfLineEndings")) opts.allowLfLineEndings else @as(?bool, null),
            .maxResponseSize = if (@hasField(T, "maxResponseSize")) opts.maxResponseSize else @as(?usize, null),
        });
    }

    /// Streams a download to disk with progress reporting, resume, and verification.
    pub fn download(self: *Client, url: []const u8, opts: DownloadOptions) DownloadError!DownloadResult {
        var dl = DownloadCore.Downloader.init(self.allocator, self);
        return dl.download(url, opts);
    }

    /// Queries remote file metadata (size, filename, Content-Type, ETag, Range support) without downloading.
    pub fn lookupFileInfo(self: *Client, url: []const u8, downloadOptions: DownloadOptions) DownloadError!RemoteFileInfo {
        return DownloadCore.lookupFileInfo(self, url, downloadOptions);
    }

    /// Executes a GraphQL query or mutation against a remote endpoint.
    ///
    /// `variables` is either `null`, a pre-encoded JSON object string, or any
    /// Zig value. Struct variables are serialized with their exact field names,
    /// so quoted identifiers such as `@"user-id"` reach the server unchanged.
    /// `opts` may supply `.operationName`, `.headers`, `.timeoutMs`,
    /// `.bearerAuth`, `.tls`, and the other request options.
    pub fn graphql(self: *Client, url: []const u8, queryStr: []const u8, variables: anytype, opts: anytype) !Response {
        validateGraphQLOptions(@TypeOf(opts));
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const aa = arena.allocator();

        var payload = try std.json.ObjectMap.init(aa, &.{}, &.{});
        try payload.put(aa, "query", .{ .string = queryStr });

        const VarsType = @TypeOf(variables);
        if (VarsType != @TypeOf(null)) {
            const value: std.json.Value = if (VarsType == []const u8 or VarsType == []u8)
                std.json.parseFromSliceLeaky(std.json.Value, aa, variables, .{}) catch return error.InvalidGraphQLVariables
            else blk: {
                const encoded = std.json.Stringify.valueAlloc(aa, variables, .{}) catch return error.OutOfMemory;
                break :blk std.json.parseFromSliceLeaky(std.json.Value, aa, encoded, .{}) catch return error.InvalidGraphQLVariables;
            };
            try payload.put(aa, "variables", value);
        }

        if (@hasField(@TypeOf(opts), "operationName")) {
            const raw = opts.operationName;
            if (@typeInfo(@TypeOf(raw)) == .optional) {
                if (raw) |name| try payload.put(aa, "operationName", .{ .string = name });
            } else {
                try payload.put(aa, "operationName", .{ .string = raw });
            }
        }

        const payloadJson = try std.json.Stringify.valueAlloc(self.allocator, std.json.Value{ .object = payload }, .{});
        defer self.allocator.free(payloadJson);

        const gqlHeaders = [_]req.Header{
            .{ .name = "content-type", .value = mediaTypeMod.applicationJson },
            .{ .name = "accept", .value = mediaTypeMod.applicationJson },
        };
        // Caller headers, when present, are the complete set (same replace
        // semantics as every other operation); otherwise the JSON defaults
        // apply. Transport and auth options pass through.
        const timeout: ?u64 = if (@hasField(@TypeOf(opts), "timeoutMs")) opts.timeoutMs else null;
        const bearer: ?[]const u8 = if (@hasField(@TypeOf(opts), "bearerAuth")) opts.bearerAuth else null;

        return self.doRequestWithOverride(.POST, url, .{
            .body = payloadJson,
            .headers = if (@hasField(@TypeOf(opts), "headers")) opts.headers else @as([]const req.Header, &gqlHeaders),
            .query = optionOrNull(opts, "query", []const req.Header),
            .followRedirects = optionOrNull(opts, "followRedirects", bool),
            .maxRedirects = optionOrNull(opts, "maxRedirects", u8),
            .allowLfLineEndings = optionOrNull(opts, "allowLfLineEndings", bool),
            .timeoutMs = timeout,
            .maxResponseSize = optionOrNull(opts, "maxResponseSize", usize),
            .bearerAuth = bearer,
            .basicAuth = optionOrNull(opts, "basicAuth", []const u8),
            .cookie = optionOrNull(opts, "cookie", []const u8),
            .tls = if (@hasField(@TypeOf(opts), "tls")) opts.tls else null,
            .proxy = optionOrNull(opts, "proxy", []const u8),
            .httpVersion = optionOrNull(opts, "httpVersion", HttpVersion),
            .http10 = optionOrNull(opts, "http10", bool),
            .http11 = optionOrNull(opts, "http11", bool),
            .http2 = optionOrNull(opts, "http2", bool),
            .http3 = optionOrNull(opts, "http3", bool),
            .earlyData = if (@hasField(@TypeOf(opts), "earlyData")) opts.earlyData else null,
            .cancel = optionOrNull(opts, "cancel", *const std.atomic.Value(bool)),
            .maxRetries = optionOrNull(opts, "maxRetries", u32),
            .retryMs = optionOrNull(opts, "retryMs", u64),
            .retryStatusCodes = optionOrNull(opts, "retryStatusCodes", []const u16),
            .retryUnsafeMethods = optionOrNull(opts, "retryUnsafeMethods", bool),
        });
    }

    /// Starts a fluent `RequestBuilder` for a single request.
    pub fn builder(self: *Client, m: Method, url: []const u8) RequestBuilder {
        return RequestBuilder.init(self, m, url);
    }

    /// Fluent request builder returned by `Client.builder`.
    ///
    /// Chain setters, then call `send` or `sendStream`. The builder borrows
    /// header/query/body values; call `deinit` when finished.
    pub const RequestBuilder = struct {
        client: *Client,
        method: Method,
        url: []const u8,
        /// Builder-owned request headers.
        headersList: std.ArrayList(req.Header),
        /// Builder-owned query parameters.
        queryList: std.ArrayList(req.Header),
        bodyBytes: ?[]const u8 = null,
        jsonAllocated: ?[]u8 = null,
        /// Optional timeout in milliseconds. Defaults to `null`.
        timeoutMsValue: ?u64 = null,
        /// Optional maximum retry count. Defaults to `null`.
        maxRetriesValue: ?u32 = null,
        /// Optional retry delay in milliseconds. Defaults to `null`.
        retryMsValue: ?u64 = null,
        /// Optional retry status codes. Defaults to `null`.
        retryStatusCodesValue: ?[]const u16 = null,
        /// Optional unsafe-method retry flag. Defaults to `null`.
        retryUnsafeMethodsValue: ?bool = null,
        /// Optional bearer token. Defaults to `null`.
        bearerAuthValue: ?[]const u8 = null,
        /// Optional basic-auth credentials. Defaults to `null`.
        basicAuthValue: ?[]const u8 = null,
        /// Builder-owned cancellation flag.
        cancelValue: ?*const std.atomic.Value(bool) = null,

        /// Creates a builder for one request on `client`.
        pub fn init(client: *Client, m: Method, url: []const u8) RequestBuilder {
            return .{
                .client = client,
                .method = m,
                .url = url,
                .headersList = std.ArrayList(req.Header).empty,
                .queryList = std.ArrayList(req.Header).empty,
            };
        }

        /// Frees builder-owned header/query lists and encoded JSON.
        pub fn deinit(self: *RequestBuilder) void {
            if (self.jsonAllocated) |j| self.client.allocator.free(j);
            self.headersList.deinit(self.client.allocator);
            self.queryList.deinit(self.client.allocator);
        }

        /// Appends one request header.
        pub fn header(self: *RequestBuilder, name: []const u8, value: []const u8) !*RequestBuilder {
            try self.headersList.append(self.client.allocator, .{ .name = name, .value = value });
            return self;
        }

        /// Appends every header in `hdrs`.
        pub fn headers(self: *RequestBuilder, hdrs: []const req.Header) !*RequestBuilder {
            for (hdrs) |h| {
                _ = try self.header(h.name, h.value);
            }
            return self;
        }

        /// Appends one query parameter.
        pub fn query(self: *RequestBuilder, name: []const u8, value: []const u8) !*RequestBuilder {
            try self.queryList.append(self.client.allocator, .{ .name = name, .value = value });
            return self;
        }

        /// Sets the per-request timeout in milliseconds.
        pub fn timeoutMs(self: *RequestBuilder, ms: u64) *RequestBuilder {
            self.timeoutMsValue = ms;
            return self;
        }

        /// Sets the maximum number of retries for this request (0 through 100).
        pub fn maxRetries(self: *RequestBuilder, count: u32) *RequestBuilder {
            self.maxRetriesValue = count;
            return self;
        }

        /// Sets the initial retry delay in milliseconds for this request.
        pub fn retryMs(self: *RequestBuilder, ms: u64) *RequestBuilder {
            self.retryMsValue = ms;
            return self;
        }

        /// Sets response status codes that trigger retries for this request.
        pub fn retryStatusCodes(self: *RequestBuilder, codes: []const u16) *RequestBuilder {
            self.retryStatusCodesValue = codes;
            return self;
        }

        /// Allows retries for POST, PATCH, and CONNECT when the body can replay.
        pub fn retryUnsafeMethods(self: *RequestBuilder, allow: bool) *RequestBuilder {
            self.retryUnsafeMethodsValue = allow;
            return self;
        }

        /// Sets a Bearer token for the `Authorization` header.
        pub fn bearerAuth(self: *RequestBuilder, tok: []const u8) *RequestBuilder {
            self.bearerAuthValue = tok;
            return self;
        }

        /// Sets a `user:password` pair for Basic authentication.
        pub fn basicAuth(self: *RequestBuilder, creds: []const u8) *RequestBuilder {
            self.basicAuthValue = creds;
            return self;
        }

        /// Attaches a cooperative cancellation flag.
        pub fn cancel(self: *RequestBuilder, flag: *const std.atomic.Value(bool)) *RequestBuilder {
            self.cancelValue = flag;
            return self;
        }

        /// Sets raw body bytes.
        pub fn body(self: *RequestBuilder, b: []const u8) *RequestBuilder {
            self.bodyBytes = b;
            return self;
        }

        /// Sets the body and its `Content-Type`.
        pub fn contentType(self: *RequestBuilder, ct: []const u8) !*RequestBuilder {
            _ = try self.header("content-type", ct);
            return self;
        }

        /// Sets a pre-encoded `application/x-www-form-urlencoded` body.
        pub fn form(self: *RequestBuilder, encoded: []const u8) !*RequestBuilder {
            self.bodyBytes = encoded;
            _ = try self.header("content-type", mediaTypeMod.formUrlEncoded);
            return self;
        }

        /// Serializes `value` as JSON and sets `Content-Type: application/json`.
        /// Field names are the exact Zig names, quoted identifiers included.
        pub fn json(self: *RequestBuilder, value: anytype) !*RequestBuilder {
            if (self.jsonAllocated) |j| {
                self.client.allocator.free(j);
                self.jsonAllocated = null;
            }
            const jBytes = try req.jsonBody(self.client.allocator, value);
            self.jsonAllocated = jBytes;
            self.bodyBytes = jBytes;
            _ = try self.header("content-type", mediaTypeMod.applicationJson);
            return self;
        }

        /// Sends the buffered request and returns the complete response.
        pub fn send(self: *RequestBuilder) !Response {
            return self.client.doRequestWithOverride(self.method, self.url, .{
                .headers = self.headersList.items,
                .query = self.queryList.items,
                .body = self.bodyBytes orelse "",
                .timeoutMs = self.timeoutMsValue,
                .maxRetries = self.maxRetriesValue,
                .retryMs = self.retryMsValue,
                .retryStatusCodes = self.retryStatusCodesValue,
                .retryUnsafeMethods = self.retryUnsafeMethodsValue,
                .bearerAuth = self.bearerAuthValue,
                .basicAuth = self.basicAuthValue,
                .cancel = self.cancelValue,
            });
        }

        /// Sends the request and returns an incremental `ResponseStream`.
        pub fn sendStream(self: *RequestBuilder) !ResponseStream {
            return self.client.doRequestStream(self.method, self.url, .{
                .headers = self.headersList.items,
                .query = self.queryList.items,
                .body = self.bodyBytes orelse "",
                .timeoutMs = self.timeoutMsValue,
                .maxRetries = self.maxRetriesValue,
                .retryMs = self.retryMsValue,
                .retryStatusCodes = self.retryStatusCodesValue,
                .retryUnsafeMethods = self.retryUnsafeMethodsValue,
                .bearerAuth = self.bearerAuthValue,
                .basicAuth = self.basicAuthValue,
                .cancel = self.cancelValue,
            });
        }
    };

    /// Safely updates an executable or asset on disk with rollback preservation.
    pub fn updateFile(self: *Client, url: []const u8, opts: anytype) DownloadError!DownloadResult {
        const updateOptions: UpdateOptions = if (@TypeOf(opts) == UpdateOptions) opts else blk: {
            var o = UpdateOptions{};
            const updateOptsInfo = @typeInfo(@TypeOf(opts)).@"struct";
            inline for (updateOptsInfo.field_names) |fname| {
                if (comptime std.mem.eql(u8, fname, "verify")) {
                    const v = @field(opts, fname);
                    if (@TypeOf(v) == VerifyOptions) {
                        o.verify = v;
                    } else {
                        const verifyInfo = @typeInfo(@TypeOf(v)).@"struct";
                        inline for (verifyInfo.field_names) |vfname| {
                            if (@hasField(VerifyOptions, vfname)) {
                                @field(o.verify, vfname) = @field(v, vfname);
                            }
                        }
                    }
                } else if (@hasField(UpdateOptions, fname)) {
                    @field(o, fname) = @field(opts, fname);
                }
            }
            break :blk o;
        };
        return DownloadCore.updateFile(self.allocator, self, url, updateOptions);
    }

    /// Returns true if the internet is reachable from this machine.
    ///
    /// Performs a TCP connect to the documented default endpoints (Cloudflare
    /// and Google DNS over TCP, port 53) using the client's own `io` backend.
    /// IPv4 is tried before IPv6. `opts.timeoutMs` applies to each endpoint,
    /// and the check stops at the first success. See `net.connectivity` for
    /// the full semantics; use `client.checkHosts` to check infrastructure you
    /// control instead of the public defaults.
    ///
    /// Example:
    /// ```zig
    /// if (!client.isOnline(.{})) return error.NoInternet;
    /// ```
    pub fn isOnline(self: *Client, opts: ConnectivityOptions) bool {
        return self.checkConnectivity(opts).isOnline();
    }

    /// Checks internet reachability using the documented default endpoints,
    /// reusing this client's allocator and `io` backend.
    ///
    /// This is the high-level entry point. It returns a `ConnectivityResult`
    /// with `.family`, `.latencyMs`, `.isOnline()`, and `.endpointStr()`.
    /// `latencyMs` is TCP handshake time only. A successful connect proves the
    /// selected endpoint and port are reachable; it does not prove every
    /// internet service is usable. The result borrows no caller memory.
    ///
    /// Example:
    /// ```zig
    /// const r = client.checkConnectivity(.{ .timeoutMs = 2000 });
    /// if (r.isOnline()) std.debug.print("online via {s} ({?d}ms)\r\n", .{ r.endpointStr(), r.latencyMs });
    /// ```
    pub fn checkConnectivity(self: *Client, opts: ConnectivityOptions) ConnectivityResult {
        return connectivity.check(self.io, opts);
    }

    /// Checks an explicit list of textual IP endpoints such as
    /// `"10.0.0.5:443"` or `"[::1]:8443"`, reusing this client's `io` backend.
    ///
    /// Entries must be IP literals with a port; malformed entries and
    /// hostnames are skipped, and no DNS lookup is performed. Use this instead
    /// of constructing internal `address.Address` arrays in application code.
    /// `hosts` is borrowed for the duration of the call and is never retained.
    ///
    /// Example:
    /// ```zig
    /// const r = client.checkHosts(&.{ "10.0.0.5:443", "[::1]:8443" }, .{});
    /// ```
    pub fn checkHosts(self: *Client, hosts: []const []const u8, opts: ConnectivityOptions) ConnectivityResult {
        return connectivity.checkHosts(self.io, hosts, opts);
    }

    /// Resolves a hostname or IP address to structured Address results,
    /// reusing the client's internal allocator, std.Io networking backend,
    /// and thread-safe DNS cache.
    ///
    /// Basic usage:
    ///   var addresses = try client.resolve("httpbun.com", .{});
    ///   defer addresses.deinit();
    ///   for (addresses.items) |addr| {
    ///       std.debug.print("Resolved: {f}\r\n", .{addr});
    ///   }
    ///
    /// IPv4-only:
    ///   var addresses = try client.resolve("httpbun.com", .{ .family = .ipv4 });
    ///   defer addresses.deinit();
    pub fn resolve(self: *Client, host: []const u8, resolveOpts: ResolveOptions) Error!ResolvedAddresses {
        var outList = std.ArrayList(addressMod.Address).empty;
        errdefer outList.deinit(self.allocator);

        // 1. Literal IP check (no DNS query needed)
        if (addressMod.Address.parseIp(host)) |parsed| {
            var addr = parsed;
            addr.port = resolveOpts.port;
            const matchesFamily = switch (resolveOpts.family) {
                .any => true,
                .ipv4 => addr.family == .ip4,
                .ipv6 => addr.family == .ip6,
            };
            if (matchesFamily) {
                outList.append(self.allocator, addr) catch return Error.OutOfMemory;
                return .{
                    .allocator = self.allocator,
                    .items = outList.toOwnedSlice(self.allocator) catch return Error.OutOfMemory,
                };
            } else {
                return Error.DnsFailed;
            }
        } else |_| {}

        // 2. Cached lookup when enabled
        if (resolveOpts.useCache and self.dnsCache != null) {
            if (self.dnsCache.?.resolve(host)) |cachedStrs| {
                defer {
                    for (cachedStrs) |s| self.allocator.free(s);
                    self.allocator.free(cachedStrs);
                }
                for (cachedStrs) |s| {
                    if (req.parseAddrString(s, resolveOpts.port)) |parsed| {
                        outList.append(self.allocator, parsed) catch return Error.OutOfMemory;
                    }
                }
            } else |_| {}
        }

        // 3. Fallback to fresh OS resolution if un-cached
        if (outList.items.len == 0) {
            const resolver = netResolve.Resolver.init(self.allocator, self.io, .{});
            const resolvedRaw = resolver.lookup(host, .{ .port = resolveOpts.port }) catch |err| switch (err) {
                error.HostNotFound => return Error.DnsFailed,
                error.OutOfMemory => return Error.OutOfMemory,
                else => return Error.DnsFailed,
            };
            defer self.allocator.free(resolvedRaw);
            for (resolvedRaw) |addr| {
                outList.append(self.allocator, addr) catch return Error.OutOfMemory;
            }
        }

        // 4. Apply family filter if requested
        if (resolveOpts.family != .any) {
            var filtered = std.ArrayList(addressMod.Address).empty;
            errdefer filtered.deinit(self.allocator);
            for (outList.items) |addr| {
                const matches = switch (resolveOpts.family) {
                    .any => true,
                    .ipv4 => addr.family == .ip4,
                    .ipv6 => addr.family == .ip6,
                };
                if (matches) {
                    filtered.append(self.allocator, addr) catch return Error.OutOfMemory;
                }
            }
            outList.deinit(self.allocator);
            if (filtered.items.len == 0) return Error.DnsFailed;
            return .{
                .allocator = self.allocator,
                .items = filtered.toOwnedSlice(self.allocator) catch return Error.OutOfMemory,
            };
        }

        if (outList.items.len == 0) return Error.DnsFailed;
        return .{
            .allocator = self.allocator,
            .items = outList.toOwnedSlice(self.allocator) catch return Error.OutOfMemory,
        };
    }

    /// Resolves a URL string (e.g. "https://httpbun.com/get") by extracting its hostname and port.
    /// The URL's effective port always wins; other options come from `opts`.
    pub fn resolveUrl(self: *Client, urlStr: []const u8, opts: anytype) Error!ResolvedAddresses {
        const uriMod = @import("../../common/http/root.zig").uri;
        const u = uriMod.parse(urlStr) catch return Error.InvalidUrl;
        const p = uriMod.effectivePort(&u);
        if (p == 0) return Error.InvalidUrl;
        if (@TypeOf(opts) == ResolveOptions) {
            var o = opts;
            o.port = p;
            return self.resolve(u.host, o);
        }
        // Anonymous options: copy known fields, then stamp the URL port.
        var r = ResolveOptions{};
        const resolveUrlOptsInfo = @typeInfo(@TypeOf(opts)).@"struct";
        inline for (resolveUrlOptsInfo.field_names) |fname| {
            if (comptime std.mem.eql(u8, fname, "port")) continue;
            if (@hasField(ResolveOptions, fname)) {
                @field(r, fname) = @field(opts, fname);
            }
        }
        r.port = p;
        return self.resolve(u.host, r);
    }

    /// Executes a DNS over HTTPS (DoH, RFC 8484) query using this client's pooled
    /// native HTTP/TLS transport. Defaults to POST `application/dns-message` to
    /// `https://cloudflare-dns.com/dns-query`; set `.useGet = true` for RFC 8484
    /// GET `?dns=<base64url>` requests.
    pub fn queryDoh(self: *Client, name: []const u8, qtype: dnsResolver.RecordType, opts: dnsResolver.DohOptions) !dnsResolver.Response {
        var scratch: [1024]u8 = undefined;
        const issue = z.checkFirst(dnsResolver.DohOptionsSchema, opts, &scratch, .{}) catch return Error.InvalidConfig;
        if (issue != null) return Error.InvalidConfig;

        // RFC 8484 Section 6 recommends DNS ID 0 for HTTP cacheability.
        const id: u16 = 0;
        const pkt = try dnsResolver.buildQuery(self.allocator, id, name, qtype);
        defer self.allocator.free(pkt);

        const acceptHdrs = [_]req.Header{
            .{ .name = "Accept", .value = dnsResolver.DOH_MEDIA_TYPE },
        };

        var httpRes = if (opts.useGet) blkGet: {
            const b64 = try dnsResolver.encodeDohParam(self.allocator, pkt);
            defer self.allocator.free(b64);
            const sep: []const u8 = if (std.mem.indexOfScalar(u8, opts.endpoint, '?') != null) "&" else "?";
            const url = try std.fmt.allocPrint(self.allocator, "{s}{s}dns={s}", .{ opts.endpoint, sep, b64 });
            defer self.allocator.free(url);
            break :blkGet try self.get(url, .{
                .headers = &acceptHdrs,
                .timeoutMs = opts.timeoutMs,
            });
        } else try self.post(opts.endpoint, .{
            .headers = &acceptHdrs,
            .contentType = dnsResolver.DOH_MEDIA_TYPE,
            .body = pkt,
            .timeoutMs = opts.timeoutMs,
        });
        defer httpRes.deinit();

        if (httpRes.status < 200 or httpRes.status >= 300) return Error.MalformedResponse;
        return try dnsResolver.parseVerifiedResponse(self.allocator, httpRes.body, id, name, qtype);
    }

    /// Graceful connection drain (purge pool, but don't destroy the client).
    pub fn close(self: *Client) void {
        self.pool.purge();
    }

    /// Full reset (close + clear DNS cache, HTTP cache, and cookie jar).
    pub fn reset(self: *Client) void {
        self.close();
        if (self.httpCache) |*hc| hc.clear();
        if (self.cookies) |*jar| {
            jar.deinit();
            jar.* = cookieJarMod.Jar.init(self.allocator, self.io, .{
                .maxCookies = self.config.cookies.maxCookies,
                .domainPolicy = self.config.cookies.domainPolicy,
            });
        }
        if (self.dnsCache) |*dc| {
            dc.deinit();
            dc.* = dnsCache.Cache.init(
                self.allocator,
                self.io,
                .{
                    .ttlMs = self.config.dnsCache.ttlMs,
                    .negativeTtlMs = self.config.dnsCache.negativeTtlMs,
                    .maxEntries = self.config.dnsCache.maxEntries,
                },
                req.systemLookupStrings,
                null,
            );
        }
    }

    fn doRequest(self: *Client, method: Method, url: []const u8, opts: anytype) Error!Response {
        return self.doRequestWithOverride(method, url, opts);
    }

    fn doRequestStream(self: *Client, method: Method, urlOverride: []const u8, opts: anytype) Error!ResponseStream {
        if (!self.configValid) return error.InvalidConfig;
        const retry = try resolveRetryPolicy(self.config, opts);
        const maxAttempts = @as(u64, retry.maxRetries) + 1;
        const methodCanReplay = retry.unsafeMethods or switch (method) {
            .GET, .HEAD, .OPTIONS, .TRACE, .PUT, .DELETE => true,
            .POST, .PATCH, .CONNECT => false,
        };
        const canReplay = methodCanReplay and requestBodyCanReplay(opts);
        var attempt: u32 = 0;
        while (@as(u64, attempt) < maxAttempts) : (attempt += 1) {
            if (requestCancelled(opts)) return Error.Cancelled;
            var result = self.doRequestInner(true, method, urlOverride, opts) catch |err| {
                const retryNumber = @as(u64, attempt) + 1;
                if (err == Error.Cancelled or requestCancelled(opts)) return Error.Cancelled;
                if (!canReplay or !retryableRequestError(err) or retryNumber >= maxAttempts) return err;
                if (!resetRequestBody(opts)) return err;
                if (!waitRetryDelay(self.io, retryDelayMs(retry.delayMs, retryNumber), extractCancel(opts))) return Error.Cancelled;
                continue;
            };
            const retryNumber = @as(u64, attempt) + 1;
            if (canReplay and retry.maxRetries > 0 and retryNumber < maxAttempts) {
                var shouldRetry = false;
                for (retry.statusCodes) |code| {
                    if (result.status == code) {
                        shouldRetry = true;
                        break;
                    }
                }
                if (shouldRetry) {
                    if (requestCancelled(opts)) return result;
                    if (!resetRequestBody(opts)) return result;
                    const retryAfterMs = if (result.header("Retry-After")) |value|
                        retryAfterDelayMs(value, @intCast(@max(0, std.Io.Clock.real.now(self.io).toSeconds())))
                    else
                        null;
                    result.deinit();
                    const delayMs = retryAfterMs orelse retryDelayMs(retry.delayMs, retryNumber);
                    if (!waitRetryDelay(self.io, delayMs, extractCancel(opts))) return Error.Cancelled;
                    continue;
                }
            }
            return result;
        }
        unreachable;
    }

    fn doRequestWithOverride(self: *Client, method: Method, urlOverride: []const u8, opts: anytype) Error!Response {
        if (!self.configValid) return error.InvalidConfig;
        const retry = try resolveRetryPolicy(self.config, opts);
        var attempt: u32 = 0;
        const maxAttempts = @as(u64, retry.maxRetries) + 1;
        // RFC 9110 Section 9.2.2: only idempotent methods may be replayed
        // automatically. POST/PATCH/CONNECT need an explicit opt-in.
        const methodCanReplay = retry.unsafeMethods or switch (method) {
            .GET, .HEAD, .OPTIONS, .TRACE, .PUT, .DELETE => true,
            .POST, .PATCH, .CONNECT => false,
        };
        const canReplay = methodCanReplay and requestBodyCanReplay(opts);
        while (@as(u64, attempt) < maxAttempts) : (attempt += 1) {
            if (requestCancelled(opts)) return Error.Cancelled;
            var result = self.doRequestInner(false, method, urlOverride, opts) catch |err| {
                const retryNumber = @as(u64, attempt) + 1;
                if (err == Error.Cancelled or requestCancelled(opts)) return Error.Cancelled;
                if (!canReplay or !retryableRequestError(err) or retryNumber >= maxAttempts) return err;
                if (!resetRequestBody(opts)) return err;
                if (!waitRetryDelay(self.io, retryDelayMs(retry.delayMs, retryNumber), extractCancel(opts))) return Error.Cancelled;
                continue;
            };
            const retryNumber = @as(u64, attempt) + 1;
            if (canReplay and retry.maxRetries > 0 and retryNumber < maxAttempts) {
                var shouldRetry = false;
                for (retry.statusCodes) |code| {
                    if (result.status == code) {
                        shouldRetry = true;
                        break;
                    }
                }
                if (shouldRetry) {
                    if (requestCancelled(opts)) return result;
                    if (!resetRequestBody(opts)) return result;
                    const retryAfterMs = if (result.header("Retry-After")) |value|
                        retryAfterDelayMs(value, @intCast(@max(0, std.Io.Clock.real.now(self.io).toSeconds())))
                    else
                        null;
                    result.deinit();
                    const delayMs = retryAfterMs orelse retryDelayMs(retry.delayMs, retryNumber);
                    if (!waitRetryDelay(self.io, delayMs, extractCancel(opts))) return Error.Cancelled;
                    continue;
                }
            }
            return result;
        }
        unreachable;
    }

    fn doRequestInner(self: *Client, comptime streaming: bool, method: Method, urlOverride: []const u8, opts: anytype) if (streaming) Error!ResponseStream else Error!Response {
        validateRequestOptions(@TypeOf(opts));
        // Track allocations for header/query string conversions that need freeing.
        var allocatedStrings: std.ArrayList([]u8) = .empty;
        defer {
            for (allocatedStrings.items) |s| self.allocator.free(s);
            allocatedStrings.deinit(self.allocator);
        }

        var hdrs: std.ArrayList(req.Header) = .empty;
        defer hdrs.deinit(self.allocator);

        var userHasContentType = false;

        // Headers: support both []const Header and struct literal
        if (@hasField(@TypeOf(opts), "headers")) {
            const H = @TypeOf(opts.headers);
            if (comptime @typeInfo(H) == .pointer and @typeInfo(H).pointer.size == .slice) {
                for (opts.headers) |h| {
                    if (std.ascii.eqlIgnoreCase(h.name, "content-type")) userHasContentType = true;
                    hdrs.append(self.allocator, h) catch return Error.OutOfMemory;
                }
            } else if (comptime @typeInfo(H) == .pointer and @typeInfo(H).pointer.size == .one and @typeInfo(@typeInfo(H).pointer.child) == .array) {
                // `&.{ ... }` yields a pointer to an array, not a slice.
                for (opts.headers[0..]) |h| {
                    if (std.ascii.eqlIgnoreCase(h.name, "content-type")) userHasContentType = true;
                    hdrs.append(self.allocator, .{ .name = h.name, .value = h.value }) catch return Error.OutOfMemory;
                }
            } else if (comptime @typeInfo(H) == .pointer and @typeInfo(H).pointer.size == .one and
                @typeInfo(@typeInfo(H).pointer.child) == .@"struct" and
                @typeInfo(@typeInfo(H).pointer.child).@"struct".is_tuple)
            {
                // `&.{ .{ .name = ..., .value = ... } }` is a pointer to a tuple.
                inline for (opts.headers.*) |h| {
                    if (std.ascii.eqlIgnoreCase(h.name, "content-type")) userHasContentType = true;
                    hdrs.append(self.allocator, .{ .name = h.name, .value = h.value }) catch return Error.OutOfMemory;
                }
            } else if (comptime @typeInfo(H) == .@"struct") {
                const headersInfo = @typeInfo(H).@"struct";
                inline for (headersInfo.field_names) |fname| {
                    const normName = comptime blk: {
                        if (std.mem.eql(u8, fname, "contentType")) break :blk "Content-Type";
                        if (std.mem.eql(u8, fname, "userAgent")) break :blk "User-Agent";
                        if (std.mem.eql(u8, fname, "authorization")) break :blk "Authorization";
                        if (std.mem.eql(u8, fname, "acceptEncoding")) break :blk "Accept-Encoding";
                        break :blk fname;
                    };
                    if (std.ascii.eqlIgnoreCase(normName, "content-type")) userHasContentType = true;
                    const v = @field(opts.headers, fname);
                    const valStr: []const u8 = blk: {
                        const T = @TypeOf(v);
                        const info = @typeInfo(T);
                        switch (info) {
                            .int, .comptime_int => {
                                const s = std.fmt.allocPrint(self.allocator, "{d}", .{v}) catch return Error.OutOfMemory;
                                allocatedStrings.append(self.allocator, s) catch {
                                    self.allocator.free(s);
                                    return Error.OutOfMemory;
                                };
                                break :blk s;
                            },
                            .float, .comptime_float => {
                                const s = std.fmt.allocPrint(self.allocator, "{d}", .{v}) catch return Error.OutOfMemory;
                                allocatedStrings.append(self.allocator, s) catch {
                                    self.allocator.free(s);
                                    return Error.OutOfMemory;
                                };
                                break :blk s;
                            },
                            .bool => break :blk if (v) "true" else "false",
                            .pointer => |ptr| {
                                if (ptr.size == .slice and ptr.child == u8) break :blk v;
                                // String literals decay to array pointers (*const [N(:0)]u8),
                                // not slices — slice them instead of {any}-formatting bytes.
                                if (ptr.size == .one and @typeInfo(ptr.child) == .array and @typeInfo(ptr.child).array.child == u8) break :blk v[0..];
                                const s = std.fmt.allocPrint(self.allocator, "{any}", .{v}) catch return Error.OutOfMemory;
                                allocatedStrings.append(self.allocator, s) catch {
                                    self.allocator.free(s);
                                    return Error.OutOfMemory;
                                };
                                break :blk s;
                            },
                            else => {
                                const s = std.fmt.allocPrint(self.allocator, "{any}", .{v}) catch return Error.OutOfMemory;
                                allocatedStrings.append(self.allocator, s) catch {
                                    self.allocator.free(s);
                                    return Error.OutOfMemory;
                                };
                                break :blk s;
                            },
                        }
                    };
                    hdrs.append(self.allocator, .{ .name = normName, .value = valStr }) catch return Error.OutOfMemory;
                }
            }
        }

        // Content-Type inference (only if not already explicitly provided in headers).
        // Passed via `req.Request.contentType` rather than appending to `hdrs` so
        // ordinary POST/PUT/PATCH requests avoid heap-allocating `hdrs` and take
        // the zero-allocation HTTP/1.1 fast path.
        var inferredCt: ?[]const u8 = null;
        if (!userHasContentType) {
            var ct: ?[]const u8 = blk: {
                if (@hasField(@TypeOf(opts), "contentType")) {
                    const v = opts.contentType;
                    if (@typeInfo(@TypeOf(v)) == .optional) {
                        if (v) |val| break :blk val;
                    } else break :blk v;
                }
                break :blk null;
            };
            const hasJson = blk: {
                if (!@hasField(@TypeOf(opts), "json")) break :blk false;
                const v = opts.json;
                const T = @TypeOf(v);
                if (comptime @typeInfo(T) == .optional) break :blk v != null;
                break :blk true;
            };
            const hasForm = blk: {
                if (!@hasField(@TypeOf(opts), "form")) break :blk false;
                const v = opts.form;
                const T = @TypeOf(v);
                if (comptime @typeInfo(T) == .optional) break :blk v != null else break :blk true;
            };
            if (ct == null and hasJson) ct = mediaTypeMod.applicationJson;
            if (ct == null and hasForm) ct = mediaTypeMod.formUrlEncoded;
            inferredCt = ct;
        }

        // Query: support both []const Header and struct literal
        var queryList: std.ArrayList(req.Header) = .empty;
        defer queryList.deinit(self.allocator);
        if (@hasField(@TypeOf(opts), "query")) {
            const Q = @TypeOf(opts.query);
            if (comptime @typeInfo(Q) == .pointer and @typeInfo(Q).pointer.size == .slice) {
                for (opts.query) |q| queryList.append(self.allocator, q) catch return Error.OutOfMemory;
            } else if (comptime @typeInfo(Q) == .pointer and @typeInfo(Q).pointer.size == .one and @typeInfo(@typeInfo(Q).pointer.child) == .array) {
                // `&.{ ... }` yields a pointer to an array, not a slice.
                for (opts.query[0..]) |q| queryList.append(self.allocator, .{ .name = q.name, .value = q.value }) catch return Error.OutOfMemory;
            } else if (comptime @typeInfo(Q) == .pointer and @typeInfo(Q).pointer.size == .one and
                @typeInfo(@typeInfo(Q).pointer.child) == .@"struct" and
                @typeInfo(@typeInfo(Q).pointer.child).@"struct".is_tuple)
            {
                inline for (opts.query.*) |q| queryList.append(self.allocator, .{ .name = q.name, .value = q.value }) catch return Error.OutOfMemory;
            } else if (comptime @typeInfo(Q) == .@"struct") {
                const queryInfo = @typeInfo(Q).@"struct";
                inline for (queryInfo.field_names) |fname| {
                    const v = @field(opts.query, fname);
                    const vs: []const u8 = blk: {
                        const T = @TypeOf(v);
                        const info = @typeInfo(T);
                        switch (info) {
                            .int, .comptime_int => {
                                const s = std.fmt.allocPrint(self.allocator, "{d}", .{v}) catch return Error.OutOfMemory;
                                allocatedStrings.append(self.allocator, s) catch {
                                    self.allocator.free(s);
                                    return Error.OutOfMemory;
                                };
                                break :blk s;
                            },
                            .float, .comptime_float => {
                                const s = std.fmt.allocPrint(self.allocator, "{d}", .{v}) catch return Error.OutOfMemory;
                                allocatedStrings.append(self.allocator, s) catch {
                                    self.allocator.free(s);
                                    return Error.OutOfMemory;
                                };
                                break :blk s;
                            },
                            .bool => break :blk if (v) "true" else "false",
                            .pointer => |ptr| {
                                if (ptr.size == .slice and ptr.child == u8) break :blk v;
                                // String literals decay to array pointers (*const [N(:0)]u8),
                                // not slices — slice them instead of {any}-formatting bytes.
                                if (ptr.size == .one and @typeInfo(ptr.child) == .array and @typeInfo(ptr.child).array.child == u8) break :blk v[0..];
                                const s = std.fmt.allocPrint(self.allocator, "{any}", .{v}) catch return Error.OutOfMemory;
                                allocatedStrings.append(self.allocator, s) catch {
                                    self.allocator.free(s);
                                    return Error.OutOfMemory;
                                };
                                break :blk s;
                            },
                            else => {
                                const s = std.fmt.allocPrint(self.allocator, "{any}", .{v}) catch return Error.OutOfMemory;
                                allocatedStrings.append(self.allocator, s) catch {
                                    self.allocator.free(s);
                                    return Error.OutOfMemory;
                                };
                                break :blk s;
                            },
                        }
                    };
                    queryList.append(self.allocator, .{ .name = fname, .value = vs }) catch return Error.OutOfMemory;
                }
            }
        }

        // Exactly one body-producing option may be supplied. Silently picking
        // one of several would send a different request than the caller wrote.
        var bodyOptionCount: usize = 0;
        if (optionPresent(opts, "json")) bodyOptionCount += 1;
        if (optionPresent(opts, "form")) bodyOptionCount += 1;
        if (optionPresent(opts, "body")) bodyOptionCount += 1;
        if (optionPresent(opts, "text")) bodyOptionCount += 1;
        if (optionPresent(opts, "multipart")) bodyOptionCount += 1;
        if (bodyOptionCount > 1) return Error.InvalidRequestBody;

        // A multipart request owns its Content-Type: the generated boundary is
        // part of the framing, so a manual value would be wrong or duplicated.
        if (optionPresent(opts, "multipart") and (userHasContentType or optionPresent(opts, "contentType")))
            return Error.InvalidRequestBody;

        // Body handling: support typed json via struct
        var jsonBuf: ?[]u8 = null;
        defer if (jsonBuf) |b| self.allocator.free(b);
        var bodyVal: []const u8 = "";
        var bodyKind: req.BodyKind = .none;
        const hasJsonField = @hasField(@TypeOf(opts), "json");
        if (hasJsonField) {
            const v = opts.json;
            const T = @TypeOf(v);
            const isOpt = comptime @typeInfo(T) == .optional;
            const isPresent = if (isOpt) v != null else true;
            if (isPresent) {
                const payload = if (isOpt) v.? else v;
                const J = @TypeOf(payload);
                if (J == []const u8 or J == []u8) {
                    bodyVal = payload;
                    bodyKind = .json;
                } else {
                    jsonBuf = req.jsonBody(self.allocator, payload) catch |err| {
                        if (err == error.OutOfMemory) return Error.OutOfMemory;
                        return Error.InvalidJsonBody;
                    };
                    if (jsonBuf) |b| {
                        bodyVal = b;
                        bodyKind = .json;
                    }
                }
            }
        }
        if (bodyKind == .none and @hasField(@TypeOf(opts), "form")) {
            const v = opts.form;
            const T = @TypeOf(v);
            if (comptime @typeInfo(T) == .optional) {
                if (v) |val| {
                    bodyVal = val;
                    bodyKind = .form;
                }
            } else {
                bodyVal = v;
                bodyKind = .form;
            }
        }
        if (bodyKind == .none and @hasField(@TypeOf(opts), "body")) {
            const v = opts.body;
            const T = @TypeOf(v);
            if (T != req.BodySource and (comptime @typeInfo(T) != .optional or @typeInfo(T).optional.child != req.BodySource)) {
                if (comptime @typeInfo(T) == .optional) {
                    if (v) |val| {
                        bodyVal = val;
                        bodyKind = .raw;
                    }
                } else {
                    bodyVal = v;
                    bodyKind = .raw;
                }
            }
        }
        if (bodyKind == .none and @hasField(@TypeOf(opts), "text")) {
            const v = opts.text;
            const T = @TypeOf(v);
            if (comptime @typeInfo(T) == .optional) {
                if (v) |val| {
                    bodyVal = val;
                    bodyKind = .raw;
                }
            } else {
                bodyVal = v;
                bodyKind = .raw;
            }
        }

        // Multipart upload support. The encoded framing is produced lazily by
        // a pull-based body source: headers are copied once, payload bytes stay
        // in the caller's slices, and no full-body buffer is allocated.
        const mpEncoder = @import("../../web/http/multipart/root.zig").encoder;
        var multipartCtBuf: [192]u8 = undefined;
        var multipartBody: ?mpEncoder.StreamingBody = null;
        defer if (multipartBody) |*b| b.deinit();
        if (comptime @hasField(@TypeOf(opts), "multipart")) {
            if (optionPresent(opts, "multipart")) {
                const mpOptionsArg = opts.multipart;
                const mpOptions = if (comptime @typeInfo(@TypeOf(mpOptionsArg)) == .optional) mpOptionsArg.? else mpOptionsArg;
                var encoder = mpEncoder.init(self.allocator, self.io, mpOptions) catch return Error.WriteFailed;
                defer encoder.deinit();
                const ctVal = encoder.contentType(&multipartCtBuf);
                if (ctVal.len == 0) return Error.WriteFailed;
                multipartBody = mpEncoder.StreamingBody.init(self.allocator, encoder.boundary(), encoder.options.parts) catch |err| switch (err) {
                    error.OutOfMemory => return Error.OutOfMemory,
                    else => return Error.WriteFailed,
                };
                hdrs.append(self.allocator, .{ .name = "Content-Type", .value = ctVal }) catch return Error.OutOfMemory;
            }
        }

        // Request protocol selections, including explicit false aliases,
        // override the client defaults before falling back to auto.
        const reqHttpVersion = resolveHttpVersion(self.config, opts);
        const reqBodySource = if (multipartBody) |*b| b.source() else extractBodySource(opts);
        if (reqHttpVersion == .http10) {
            if (reqBodySource) |source| {
                // HTTP/1.0 has no chunked transfer coding. An unknown-length
                // producer cannot be delimited without closing the connection
                // before the response, so reject it before opening a socket.
                if (source.contentLength == null) return Error.InvalidRequestOptions;
            }
        }

        const reqTls: ?req.TlsOptions = blk: {
            if (!@hasField(@TypeOf(opts), "tls")) {
                // No per-request TLS: use the client default, or system trust.
                if (self.config.tls) |cTls| break :blk cTls;
                break :blk req.TlsOptions{};
            }
            const v = opts.tls;
            const T = @TypeOf(v);
            // Untyped null (forwarded absence) inherits the client default.
            if (T == @TypeOf(null)) {
                if (self.config.tls) |cTls| break :blk cTls;
                break :blk req.TlsOptions{};
            }
            if (@typeInfo(T) == .optional) {
                // Explicit null inherits the client default (null = no override).
                break :blk v orelse if (self.config.tls) |cTls| cTls else req.TlsOptions{};
            } else {
                // Anonymous struct: merge per field over the client default so
                // specifying one sub-option keeps the rest.
                const base = if (self.config.tls) |cTls| cTls else req.TlsOptions{};
                break :blk req.TlsOptions{
                    .verify = if (@hasField(@TypeOf(v), "verify")) v.verify else base.verify,
                    .caBundle = if (@hasField(@TypeOf(v), "caBundle")) v.caBundle else base.caBundle,
                    .caPem = if (@hasField(@TypeOf(v), "caPem")) v.caPem else base.caPem,
                    .clientCertPem = if (@hasField(@TypeOf(v), "clientCertPem")) v.clientCertPem else base.clientCertPem,
                    .clientKeyPem = if (@hasField(@TypeOf(v), "clientKeyPem")) v.clientKeyPem else base.clientKeyPem,
                    .allowTruncation = if (@hasField(@TypeOf(v), "allowTruncation")) v.allowTruncation else base.allowTruncation,
                    .minVersion = if (@hasField(@TypeOf(v), "minVersion")) v.minVersion else base.minVersion,
                    .maxVersion = if (@hasField(@TypeOf(v), "maxVersion")) v.maxVersion else base.maxVersion,
                };
            }
        };
        const reqCookie: ?[]const u8 = if (@hasField(@TypeOf(opts), "cookie")) opts.cookie else null;
        const reqBasicAuth: ?[]const u8 = if (@hasField(@TypeOf(opts), "basicAuth")) opts.basicAuth else null;
        const reqBearerAuth: ?[]const u8 = if (@hasField(@TypeOf(opts), "bearerAuth")) opts.bearerAuth else null;
        // Null means "inherit the client default" (uniform orelse semantics:
        // only a non-null value overrides).
        const reqTimeout: ?u64 = blk: {
            if (@hasField(@TypeOf(opts), "timeoutMs")) {
                const v = opts.timeoutMs;
                break :blk if (@typeInfo(@TypeOf(v)) == .optional) v orelse self.config.timeoutMs else v;
            }
            break :blk self.config.timeoutMs;
        };
        const reqMaxSize: ?usize = blk: {
            if (@hasField(@TypeOf(opts), "maxResponseSize")) {
                const v = opts.maxResponseSize;
                break :blk if (@typeInfo(@TypeOf(v)) == .optional) v orelse self.config.maxResponseSize else v;
            }
            break :blk self.config.maxResponseSize;
        };
        const reqProxy: ?[]const u8 = blk: {
            if (@hasField(@TypeOf(opts), "proxy")) {
                const v = opts.proxy;
                break :blk if (@typeInfo(@TypeOf(v)) == .optional) v orelse self.config.proxy else v;
            }
            break :blk self.config.proxy;
        };
        const reqProxyChain: []const []const u8 = blk: {
            if (@hasField(@TypeOf(opts), "proxyChain")) {
                const v = opts.proxyChain;
                const T = @TypeOf(v);
                if (comptime @typeInfo(T) == .optional) break :blk v orelse self.config.proxyChain;
                if (comptime @typeInfo(T) == .pointer and @typeInfo(T).pointer.size == .one and @typeInfo(@typeInfo(T).pointer.child) == .array) {
                    break :blk v[0..];
                }
                break :blk v;
            }
            break :blk self.config.proxyChain;
        };

        const targetUrl: []const u8 = urlOverride;
        const useHttpCache = !streaming and self.httpCache != null and requestOverrideOr(opts, "cache", true);
        var cacheUrlBuf: ?[]u8 = null;
        defer if (cacheUrlBuf) |cu| self.allocator.free(cu);
        const cacheUrl: []const u8 = if (useHttpCache) blk: {
            if (queryList.items.len == 0) break :blk targetUrl;
            const qSuffix = req.buildTarget(self.allocator, "", "", queryList.items) catch break :blk targetUrl;
            defer self.allocator.free(qSuffix);
            if (qSuffix.len <= 1) break :blk targetUrl;
            const sep: []const u8 = if (std.mem.indexOfScalar(u8, targetUrl, '?') != null) "&" else "?";
            cacheUrlBuf = std.fmt.allocPrint(self.allocator, "{s}{s}{s}", .{ targetUrl, sep, qSuffix[1..] }) catch break :blk targetUrl;
            break :blk cacheUrlBuf.?;
        } else targetUrl;

        const origHdrLen = hdrs.items.len;
        var hadRevalidation = false;
        if (useHttpCache) {
            const hc = &self.httpCache.?;
            if (method == .POST or method == .PUT or method == .DELETE or method == .PATCH) {
                hc.invalidate(cacheUrl);
            } else if (method == .GET or method == .HEAD) {
                switch (hc.lookup(self.allocator, method, cacheUrl, hdrs.items[0..origHdrLen])) {
                    .hit => |cachedResp| {
                        self.emitClientEvent(.{
                            .kind = .requestCompleted,
                            .level = .info,
                            .method = @tagName(method),
                            .url = targetUrl,
                            .status = cachedResp.status,
                        });
                        return cachedResp;
                    },
                    .onlyIfCachedMiss => {
                        const emptyHdrs = self.allocator.alloc(req.Header, 0) catch return Error.OutOfMemory;
                        errdefer self.allocator.free(emptyHdrs);
                        const emptyBody = self.allocator.dupe(u8, "Gateway Timeout") catch return Error.OutOfMemory;
                        return .{
                            .allocator = self.allocator,
                            .status = 504,
                            .version = .http11,
                            .headers = emptyHdrs,
                            .body = emptyBody,
                        };
                    },
                    .revalidate => |revalVal| {
                        var reval = revalVal;
                        defer reval.deinit(self.allocator);
                        if (hc.lookupStaleWhileRevalidate(self.allocator, method, cacheUrl, hdrs.items[0..origHdrLen])) |swr| {
                            if (swr.ifNoneMatch) |v| self.allocator.free(v);
                            if (swr.ifModifiedSince) |v| self.allocator.free(v);
                            self.emitClientEvent(.{
                                .kind = .requestCompleted,
                                .level = .info,
                                .method = @tagName(method),
                                .url = targetUrl,
                                .status = swr.response.status,
                            });
                            return swr.response;
                        }
                        hadRevalidation = true;
                        if (reval.ifNoneMatch) |inm| {
                            var hasInm = false;
                            for (hdrs.items) |h| {
                                if (std.ascii.eqlIgnoreCase(h.name, "if-none-match")) {
                                    hasInm = true;
                                    break;
                                }
                            }
                            if (!hasInm) {
                                const dup = self.allocator.dupe(u8, inm) catch return Error.OutOfMemory;
                                allocatedStrings.append(self.allocator, dup) catch {
                                    self.allocator.free(dup);
                                    return Error.OutOfMemory;
                                };
                                hdrs.append(self.allocator, .{ .name = "If-None-Match", .value = dup }) catch return Error.OutOfMemory;
                            }
                        }
                        if (reval.ifModifiedSince) |ims| {
                            var hasIms = false;
                            for (hdrs.items) |h| {
                                if (std.ascii.eqlIgnoreCase(h.name, "if-modified-since")) {
                                    hasIms = true;
                                    break;
                                }
                            }
                            if (!hasIms) {
                                const dup = self.allocator.dupe(u8, ims) catch return Error.OutOfMemory;
                                allocatedStrings.append(self.allocator, dup) catch {
                                    self.allocator.free(dup);
                                    return Error.OutOfMemory;
                                };
                                hdrs.append(self.allocator, .{ .name = "If-Modified-Since", .value = dup }) catch return Error.OutOfMemory;
                            }
                        }
                    },
                    .miss => {
                        if (hc.lookupStaleWhileRevalidate(self.allocator, method, cacheUrl, hdrs.items[0..origHdrLen])) |swr| {
                            if (swr.ifNoneMatch) |v| self.allocator.free(v);
                            if (swr.ifModifiedSince) |v| self.allocator.free(v);
                            self.emitClientEvent(.{
                                .kind = .requestCompleted,
                                .level = .info,
                                .method = @tagName(method),
                                .url = targetUrl,
                                .status = swr.response.status,
                            });
                            return swr.response;
                        }
                    },
                }
            }
        }

        const reqArgs: req.Request = .{
            .method = method,
            .url = targetUrl,
            .headers = hdrs.items,
            .query = queryList.items,
            .contentType = inferredCt,
            .bodyKind = bodyKind,
            .body = bodyVal,
            .followRedirects = blk: {
                if (@hasField(@TypeOf(opts), "followRedirects")) {
                    const v = opts.followRedirects;
                    if (@typeInfo(@TypeOf(v)) == .optional) {
                        break :blk v orelse self.config.followRedirects;
                    } else {
                        break :blk v;
                    }
                }
                break :blk self.config.followRedirects;
            },
            .maxRedirects = blk: {
                if (@hasField(@TypeOf(opts), "maxRedirects")) {
                    const v = opts.maxRedirects;
                    if (@typeInfo(@TypeOf(v)) == .optional) {
                        break :blk v orelse self.config.maxRedirects;
                    } else {
                        break :blk v;
                    }
                }
                break :blk self.config.maxRedirects;
            },
            .dnsCache = if (self.dnsCache) |*cache| cache else null,
            .pool = &self.pool,
            .cookieJar = if (self.cookies) |*jar| jar else null,
            .sessionCache = &self.session.sessions,
            .tls12SessionCache = &self.session.tls12Sessions,
            .earlyData = blk: {
                if (@hasField(@TypeOf(opts), "earlyData")) {
                    const v = opts.earlyData;
                    const T = @TypeOf(v);
                    if (T == req.EarlyDataOptions) break :blk v;
                    if (@typeInfo(T) == .optional and v != null) break :blk v.?;
                    if (comptime @typeInfo(T) == .@"struct") {
                        break :blk req.EarlyDataOptions{
                            .enabled = if (@hasField(T, "enabled")) v.enabled else self.config.earlyData.enabled,
                            .allowUnsafeMethods = if (@hasField(T, "allowUnsafeMethods")) v.allowUnsafeMethods else self.config.earlyData.allowUnsafeMethods,
                        };
                    }
                }
                break :blk self.config.earlyData;
            },
            .allowLfLineEndings = requestOverrideOr(opts, "allowLfLineEndings", self.config.allowLfLineEndings),
            .httpVersion = reqHttpVersion,
            .tls = reqTls,
            .cookie = reqCookie,
            .basicAuth = reqBasicAuth,
            .bearerAuth = reqBearerAuth,
            .timeoutMs = reqTimeout,
            .maxResponseSize = reqMaxSize,
            .proxy = reqProxy,
            .proxyChain = reqProxyChain,
            .bodySource = reqBodySource,
            .responseSink = if (@hasField(@TypeOf(opts), "responseSink")) blk: {
                const v = opts.responseSink;
                const T = @TypeOf(v);
                if (T == req.H3ResponseSink) break :blk v;
                if (@typeInfo(T) == .optional) break :blk v;
                if (comptime @typeInfo(T) == .@"struct") {
                    break :blk req.H3ResponseSink{
                        .ctx = if (@hasField(T, "ctx")) v.ctx else null,
                        .onInformational = if (@hasField(T, "onInformational")) v.onInformational else null,
                        .onHeaders = if (@hasField(T, "onHeaders")) v.onHeaders else null,
                        .onData = if (@hasField(T, "onData")) v.onData else null,
                        .onTrailers = if (@hasField(T, "onTrailers")) v.onTrailers else null,
                        .onComplete = if (@hasField(T, "onComplete")) v.onComplete else null,
                    };
                }
                break :blk null;
            } else null,
            .cancel = extractCancel(opts),
            .quic = self.config.protocols.http3.quic,
        };
        const reqTimeSec: u64 = if (useHttpCache) @intCast(@max(0, @divTrunc(clock.millisNow(self.io), 1000))) else 0;
        const result = if (streaming)
            req.requestStream(self.allocator, self.io, reqArgs)
        else
            req.request(self.allocator, self.io, reqArgs);
        const respTimeSec: u64 = if (useHttpCache) @intCast(@max(0, @divTrunc(clock.millisNow(self.io), 1000))) else 0;
        if (result) |respVal| {
            var finalResp = respVal;
            if (!streaming and useHttpCache) {
                const hc = &self.httpCache.?;
                if (finalResp.status == 304 and hadRevalidation) {
                    if (hc.applyNotModified(self.allocator, method, cacheUrl, hdrs.items[0..origHdrLen], &finalResp, reqTimeSec, respTimeSec)) |refreshed| {
                        finalResp.deinit();
                        finalResp = refreshed;
                    }
                } else if (finalResp.status == 500 or finalResp.status == 502 or finalResp.status == 503 or finalResp.status == 504) {
                    if (hc.lookupStaleIfError(self.allocator, method, cacheUrl, hdrs.items[0..origHdrLen])) |staleResp| {
                        finalResp.deinit();
                        finalResp = staleResp;
                    }
                } else {
                    hc.store(method, cacheUrl, hdrs.items[0..origHdrLen], &finalResp, reqTimeSec, respTimeSec);
                }
            }
            self.emitClientEvent(.{
                .kind = .requestCompleted,
                .level = .info,
                .method = @tagName(method),
                .url = targetUrl,
                .status = finalResp.status,
            });
            return finalResp;
        } else |e| {
            const allowStaleOnErr = switch (e) {
                Error.Cancelled,
                Error.OutOfMemory,
                Error.InvalidUrl,
                Error.InvalidConfig,
                Error.TlsCertificateNotVerified,
                Error.TlsHandshakeFailed,
                Error.ResponseTooLarge,
                => false,
                else => true,
            };
            if (allowStaleOnErr and !streaming and useHttpCache) {
                const hc = &self.httpCache.?;
                if (hc.lookupStaleIfError(self.allocator, method, cacheUrl, hdrs.items[0..origHdrLen])) |staleResp| {
                    self.emitClientEvent(.{
                        .kind = .requestCompleted,
                        .level = .info,
                        .method = @tagName(method),
                        .url = targetUrl,
                        .status = staleResp.status,
                    });
                    return staleResp;
                }
            }
            self.emitClientEvent(.{
                .kind = .requestFailed,
                .level = .err,
                .method = @tagName(method),
                .url = targetUrl,
                .message = @errorName(e),
            });
            return e;
        }
    }

    fn emitClientEvent(self: *const Client, event: logging.ClientEvent) void {
        const logCfg = self.config.logging;
        const customCb = logCfg.callback orelse self.config.eventCallback;
        if (logCfg.handler == null and customCb == null and !logCfg.enabled) return;
        if (@backingInt(event.level) < @backingInt(logCfg.level)) return;
        // Always redact userinfo and sensitive query params before invoking any sink.
        var redactedBuf: [512]u8 = undefined;
        var ev = event;
        if (ev.url.len > 0) ev.url = logging.redactUrl(ev.url, &redactedBuf);
        if (logCfg.handler) |h| {
            h.emit(ev);
        } else if (customCb) |cb| {
            cb(ev);
        } else if (logCfg.enabled) {
            logging.defaultClientLog(self.io, logCfg.color, ev);
        }
    }
};

test "explicit client init/deinit" {
    const io = std.Io.Threaded.global_single_threaded.io();
    var c = Client.init(std.testing.allocator, io, .{});
    defer c.deinit();
    // Force type-checking of Client.sse against RequestOptions validation.
    _ = &Client.sse;
    const SseCheck = struct {
        fn check(cli: *Client) Error!ResponseStream {
            return cli.sse("http://127.0.0.1:1/events", .{ .timeoutMs = @as(?u64, 50) });
        }
    };
    _ = &SseCheck.check;
}

test "client exposes shared request and fetch entry points" {
    try std.testing.expect(@hasDecl(Client, "request"));
    try std.testing.expect(@hasDecl(Client, "fetch"));
}

test "client rejects conflicting multipart and ordinary body options" {
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(allocator, io, .{});
    defer client.deinit();

    try std.testing.expectError(Error.InvalidRequestBody, client.post("http://127.0.0.1:1/", .{
        .json = .{ .ok = true },
        .multipart = .{},
    }));
}

test "client multipart sends fields and files through the shared encoder" {
    if (builtin.single_threaded) return;
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const MultipartHeader = @import("../../web/http/multipart/root.zig").encoder.Header;
    var listener = try tcp.Listener.bind(io, 0);
    defer listener.close(io);

    const Capture = struct {
        bytes: [4096]u8 = undefined,
        len: usize = 0,
    };
    const Server = struct {
        fn run(listener_ptr: *tcp.Listener, capture: *Capture, server_io: std.Io) void {
            var conn = listener_ptr.accept(server_io) catch return;
            defer conn.close();
            conn.setReadTimeoutMs(3000);
            while (capture.len < capture.bytes.len) {
                const n = conn.read(capture.bytes[capture.len..]) catch return;
                if (n == 0) break;
                capture.len += n;
                if (std.mem.indexOf(u8, capture.bytes[0..capture.len], "file-content\r\n--test-boundary--\r\n") != null) break;
            }
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK") catch {};
        }
    };

    var capture = Capture{};
    const thread = try std.Thread.spawn(.{}, Server.run, .{ &listener, &capture, io });
    defer {
        releaseAcceptor(&listener, io);
        thread.join();
    }

    const part_headers = [_]MultipartHeader{
        .{ .name = "X-Part-Source", .value = "client" },
    };
    const fields = [_]struct { name: []const u8, value: []const u8 }{
        .{ .name = "title", .value = "hello" },
    };
    const files = [_]struct {
        name: []const u8,
        filename: []const u8,
        contentType: []const u8,
        data: []const u8,
        headers: []const MultipartHeader,
    }{
        .{ .name = "upload", .filename = "a.txt", .contentType = "text/plain", .data = "file-content", .headers = &part_headers },
    };

    var client = Client.init(allocator, io, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/multipart", .{listener.localPort()});
    var response = try client.post(url, .{ .multipart = .{
        .boundary = "test-boundary",
        .fields = &fields,
        .files = &files,
    } });
    defer response.deinit();

    try std.testing.expectEqual(@as(u16, 200), response.status);
    const request_bytes = capture.bytes[0..capture.len];
    try std.testing.expect(std.mem.indexOf(u8, request_bytes, "Content-Type: multipart/form-data; boundary=\"test-boundary\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, request_bytes, "name=\"title\"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello") != null);
    try std.testing.expect(std.mem.indexOf(u8, request_bytes, "X-Part-Source: client") != null);
    try std.testing.expect(std.mem.indexOf(u8, request_bytes, "filename=\"a.txt\"") != null);
}

test "client rejects a manual Content-Type for multipart requests" {
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(allocator, io, .{});
    defer client.deinit();

    try std.testing.expectError(Error.InvalidRequestBody, client.post("http://127.0.0.1:1/", .{
        .contentType = "multipart/form-data",
        .multipart = .{ .fields = .{.{ .name = "a", .value = "b" }} },
    }));
    try std.testing.expectError(Error.InvalidRequestBody, client.post("http://127.0.0.1:1/", .{
        .headers = &.{.{ .name = "Content-Type", .value = "multipart/form-data" }},
        .multipart = .{ .fields = .{.{ .name = "a", .value = "b" }} },
    }));
}

test "client streams multipart bodies with an exact Content-Length" {
    if (builtin.single_threaded) return;
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const mpEncoder = @import("../../web/http/multipart/root.zig").encoder;
    var listener = try tcp.Listener.bind(io, 0);
    defer listener.close(io);

    const Capture = struct {
        bytes: [4096]u8 = undefined,
        len: usize = 0,
    };
    const Server = struct {
        fn run(listener_ptr: *tcp.Listener, capture: *Capture, server_io: std.Io) void {
            var conn = listener_ptr.accept(server_io) catch return;
            defer conn.close();
            conn.setReadTimeoutMs(3000);
            while (capture.len < capture.bytes.len) {
                const n = conn.read(capture.bytes[capture.len..]) catch return;
                if (n == 0) break;
                capture.len += n;
                if (std.mem.indexOf(u8, capture.bytes[0..capture.len], "--len-boundary--\r\n") != null) break;
            }
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK") catch {};
        }
    };

    const fields = [_]mpEncoder.FieldValue{.{ .name = "title", .value = "hello" }};
    const files = [_]mpEncoder.File{.{
        .name = "upload",
        .filename = "a.bin",
        .data = "streamed-file-content",
    }};
    var reference = try mpEncoder.init(allocator, io, .{
        .boundary = "len-boundary",
        .fields = &fields,
        .files = &files,
    });
    defer reference.deinit();
    const expected = try reference.encodeAlloc();
    defer allocator.free(expected);

    var capture = Capture{};
    const thread = try std.Thread.spawn(.{}, Server.run, .{ &listener, &capture, io });
    defer {
        releaseAcceptor(&listener, io);
        thread.join();
    }

    var client = Client.init(allocator, io, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/multipart", .{listener.localPort()});
    var response = try client.post(url, .{ .multipart = .{
        .boundary = "len-boundary",
        .fields = &fields,
        .files = &files,
    } });
    defer response.deinit();
    try std.testing.expectEqual(@as(u16, 200), response.status);

    const request_bytes = capture.bytes[0..capture.len];
    var cl_buf: [64]u8 = undefined;
    const cl_header = try std.fmt.bufPrint(&cl_buf, "Content-Length: {d}\r\n", .{expected.len});
    try std.testing.expect(std.mem.indexOf(u8, request_bytes, cl_header) != null);
    try std.testing.expect(std.mem.indexOf(u8, request_bytes, "Transfer-Encoding: chunked") == null);
    try std.testing.expect(std.mem.endsWith(u8, request_bytes, expected));
}

test "client http3 quic options propagate to a real quic connection" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{
        .protocols = .{ .http3 = .{ .quic = .{
            .maxIdleMs = 1_234,
            .initialMaxData = 4096,
            .initialMaxStreamsBidi = 7,
            .maxUdpPayload = 1400,
        } } },
    });
    defer client.deinit();

    try std.testing.expectEqual(@as(u64, 1_234), client.config.protocols.http3.quic.maxIdleMs);

    const conn = try quicModule.Connection.init(a, io, client.config.protocols.http3.quic);
    defer conn.deinit();
    try std.testing.expectEqual(quicModule.Role.client, conn.role);
    try std.testing.expectEqual(@as(u64, 4096), conn.maxData);
    try std.testing.expectEqual(@as(u64, 7), conn.maxStreamsBidiLocal);
    try std.testing.expectEqual(@as(u64, 1_234), conn.effectiveIdleTimeoutMs());
}

test "dns cache serves second hostname request from cache" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();
    // Direct cache resolves avoid the localhost HTTP roundtrip which
    // hangs on Linux/macOS (dual-stack connect) and previously panicked
    // Windows (accept CANCELLED => unreachable). The HTTP path is
    // already covered by keep-alive / connection-close tests; the
    // FakeResolver unit test covers coalescing deterministically.
    const r1 = client.dnsCache.?.resolve("localhost") catch |err| return err;
    defer {
        for (r1) |addr| a.free(addr);
        a.free(r1);
    }
    try std.testing.expect(r1.len >= 1);

    const r2 = client.dnsCache.?.resolve("localhost") catch |err| return err;
    defer {
        for (r2) |addr| a.free(addr);
        a.free(r2);
    }
    try std.testing.expect(r2.len >= 1);

    const s = client.dnsCache.?.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 1), s.started);
    try std.testing.expect(s.hits >= 1);
}

test "disabled dns cache never stores" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{ .dnsCache = .{ .enable = false } });
    defer client.deinit();
    try std.testing.expect(client.dnsCache == null);
}

test "client httpVersion forwarded from opts" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{ .httpVersion = .http11 });
    defer client.deinit();
    try std.testing.expectEqual(HttpVersion.http11, client.config.httpVersion.?);
}

test "client anytype headers struct literal" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();
    // Use invalid port to reach ConnectFailed quickly (API shape test, no network needed)
    const res = client.get("http://127.0.0.1:1/", .{ .headers = .{ .X_Custom = "value", .X_Int = 42 } });
    try std.testing.expectError(Error.ConnectFailed, res);
}

test "client anytype query struct literal" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();
    const res = client.get("http://127.0.0.1:1/", .{ .query = .{ .page = 2, .active = true } });
    try std.testing.expectError(Error.ConnectFailed, res);
}

test "struct headers/query string literals serialize as strings on the wire" {
    if (builtin.single_threaded) return;
    // Regression test: string literals in struct-form headers/query decay to
    // array pointers (*const [N:0]u8), which were {any}-formatted as byte
    // dumps ("{ 66, 101, ... }") instead of sent as strings.
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();

    var addr = try addressMod.Address.parseIp("127.0.0.1");
    addr.port = 0;
    var listener = try tcp.Listener.bindAddress(io, &addr);
    defer listener.close(io);
    const port = listener.localPort();

    const Capture = struct {
        buf: [4096]u8 = (@as([4096]u8, @splat(0))),
        len: usize = 0,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This(), l: *tcp.Listener, ioIn: std.Io) void {
            var conn = l.accept(ioIn) catch return;
            defer conn.close();
            var total: usize = 0;
            while (total < self.buf.len) {
                const n = conn.read(self.buf[total..]) catch break;
                if (n == 0) break;
                total += n;
                if (std.mem.indexOf(u8, self.buf[0..total], "\r\n\r\n") != null) break;
            }
            self.len = total;
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch {};
            self.done.store(true, .release);
        }
    };
    var cap = Capture{};
    const t = try std.Thread.spawn(.{}, Capture.run, .{ &cap, &listener, io });
    defer t.join();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/", .{port});
    var res = try client.get(url, .{
        .headers = .{ .authorization = "Bearer my-token", .xCount = 42, .xFlag = true },
        .query = .{ .page = 2, .tag = "hi" },
    });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);

    // Bounded wait: if the capture thread died without recording, fail
    // the test instead of spinning forever.
    var waitedMs: usize = 0;
    while (!cap.done.load(.acquire) and waitedMs < 10_000) : (waitedMs += 1) {
        clock.sleepMillis(io, 1);
    }
    try std.testing.expect(cap.done.load(.acquire));
    const raw = cap.buf[0..cap.len];
    try std.testing.expect(std.mem.indexOf(u8, raw, "Authorization: Bearer my-token") != null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "xCount: 42") != null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "xFlag: true") != null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "page=2") != null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "tag=hi") != null);
    // No {any}-formatted byte dumps anywhere on the wire.
    try std.testing.expect(std.mem.indexOf(u8, raw, "{") == null);
}

test "client typed json struct" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();
    const Payload = struct { name: []const u8, age: u32 };
    const res = client.post("http://127.0.0.1:1/", .{ .json = Payload{ .name = "Alice", .age = 30 } });
    try std.testing.expectError(Error.ConnectFailed, res);
}

test "client unified request with typed json" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();
    const CreateUser = struct { name: []const u8, email: []const u8 };
    const res = client.request("http://127.0.0.1:1/", .{
        .method = .POST,
        .json = CreateUser{ .name = "Example User", .email = "user@example.com" },
    });
    try std.testing.expectError(Error.ConnectFailed, res);
}

test "response bytes and jsonAlloc" {
    const a = std.testing.allocator;
    var headers = try a.alloc(req.Header, 1);
    headers[0] = .{
        .name = try a.dupe(u8, "Content-Type"),
        .value = try a.dupe(u8, "application/json"),
    };
    const bodyStr = "{\"id\":101,\"name\":\"Example User\"}";
    const bodyBytes = try a.dupe(u8, bodyStr);

    var resp = Response{
        .allocator = a,
        .status = 200,
        .headers = headers,
        .body = bodyBytes,
    };
    defer resp.deinit();

    try std.testing.expectEqualStrings(bodyStr, resp.bytes());
    try std.testing.expectEqualStrings(bodyStr, resp.text());

    const User = struct { id: u64, name: []const u8 };
    const parsed = try resp.jsonAlloc(User, a);
    defer parsed.deinit();
    try std.testing.expectEqual(@as(u64, 101), parsed.value.id);
    try std.testing.expectEqualStrings("Example User", parsed.value.name);

    const userLeaky = try resp.json(User);
    try std.testing.expectEqual(@as(u64, 101), userLeaky.id);
    try std.testing.expectEqualStrings("Example User", userLeaky.name);
}

test "client request with socks5 proxy connects through mock server" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const socks5mod = @import("../../net/socks/root.zig").socks5;
    var mock = try socks5mod.MockSocksServer.start(ctx.io, false, 0x00);
    defer mock.deinit();

    var proxyUrlBuf: [64]u8 = undefined;
    const proxyUrl = try std.fmt.bufPrint(&proxyUrlBuf, "socks5://127.0.0.1:{d}", .{mock.port});

    var client = Client.init(a, ctx.io, .{ .proxy = proxyUrl });
    defer client.deinit();

    // Fetch through the mock proxy - verifies handshake was routed through SOCKS
    try std.testing.expectError(error.MalformedResponse, client.request("http://127.0.0.1:8080/test", .{ .timeoutMs = 500 }));
    try std.testing.expect(mock.recordedAtyp.load(.acquire) != 0);
}

test "client request with socks4 proxy connects through mock server" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const socks4mod = @import("../../net/socks/root.zig").socks4;
    var mock = try socks4mod.MockSocks4Server.start(ctx.io, 0x5A);
    defer mock.deinit();

    var proxyUrlBuf: [64]u8 = undefined;
    const proxyUrl = try std.fmt.bufPrint(&proxyUrlBuf, "socks4://127.0.0.1:{d}", .{mock.port});

    var client = Client.init(a, ctx.io, .{ .proxy = proxyUrl });
    defer client.deinit();

    try std.testing.expectError(error.MalformedResponse, client.request("http://127.0.0.1:8080/test", .{ .timeoutMs = 500 }));
    try std.testing.expectEqual(@as(u32, 0x7F000001), mock.recordedIp);
}

test "http CONNECT proxy tunnels with origin-form request target" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const proxyPort = listener.localPort();

    const Mock = struct {
        var connectLine: [128]u8 = undefined;
        var connectLen: usize = 0;
        var tunneledLine: [128]u8 = undefined;
        var tunneledLen: usize = 0;

        fn readLine(sock: *tcp.Socket, buf: []u8) !usize {
            var n: usize = 0;
            while (n < buf.len) {
                const m = try sock.read(buf[n..][0..1]);
                if (m == 0) break;
                n += m;
                if (n >= 2 and buf[n - 2] == '\r' and buf[n - 1] == '\n') break;
            }
            return n;
        }

        fn run(lst: *tcp.Listener, io2: std.Io) void {
            var sock = lst.accept(io2) catch return;
            defer sock.close();
            // 1. CONNECT request line.
            var lineBuf: [256]u8 = undefined;
            const n = readLine(&sock, &lineBuf) catch return;
            const take = @min(n, connectLine.len);
            @memcpy(connectLine[0..take], lineBuf[0..take]);
            connectLen = take;
            // Drain remaining CONNECT headers.
            while (true) {
                const m = readLine(&sock, &lineBuf) catch return;
                if (m <= 2) break;
            }
            sock.writeAll("HTTP/1.1 200 Connection Established\r\n\r\n") catch return;
            // 2. First tunneled request line (must be origin-form).
            const t = readLine(&sock, &tunneledLine) catch return;
            tunneledLen = t;
            sock.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch {};
        }
    };
    Mock.connectLen = 0;
    Mock.tunneledLen = 0;
    const th = try std.Thread.spawn(.{}, Mock.run, .{ &listener, ctx.io });
    defer th.join();

    var proxyUrlBuf: [64]u8 = undefined;
    const proxyUrl = try std.fmt.bufPrint(&proxyUrlBuf, "http://127.0.0.1:{d}", .{proxyPort});
    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();

    var res = try client.get("http://127.0.0.1:9/proxied/path", .{ .proxy = proxyUrl, .timeoutMs = 10_000 });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("ok", res.body);

    // CONNECT carried host:port of the TARGET…
    try std.testing.expect(std.mem.startsWith(u8, Mock.connectLine[0..Mock.connectLen], "CONNECT 127.0.0.1:9 "));
    // …while the tunneled request uses the relative origin-form target.
    try std.testing.expect(std.mem.startsWith(u8, Mock.tunneledLine[0..Mock.tunneledLen], "GET /proxied/path "));
    try std.testing.expect(std.mem.indexOf(u8, Mock.tunneledLine[0..Mock.tunneledLen], "https://") == null);
}

test "http CONNECT proxy with credentials sends Proxy-Authorization" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const proxyPort = listener.localPort();

    const Mock = struct {
        var head: [512]u8 = undefined;
        var headLen: usize = 0;

        fn readLine(sock: *tcp.Socket, buf: []u8) !usize {
            var n: usize = 0;
            while (n < buf.len) {
                const m = try sock.read(buf[n..][0..1]);
                if (m == 0) break;
                n += m;
                if (n >= 2 and buf[n - 2] == '\r' and buf[n - 1] == '\n') break;
            }
            return n;
        }

        fn run(lst: *tcp.Listener, io2: std.Io) void {
            var sock = lst.accept(io2) catch return;
            defer sock.close();
            // Capture the whole CONNECT head (request line + headers).
            var lineBuf: [256]u8 = undefined;
            while (true) {
                const m = readLine(&sock, &lineBuf) catch return;
                const take = @min(m, head.len - headLen);
                @memcpy(head[headLen..][0..take], lineBuf[0..take]);
                headLen += take;
                if (m <= 2) break;
            }
            sock.writeAll("HTTP/1.1 200 Connection Established\r\n\r\n") catch return;
            // Drain the tunneled request head, then answer.
            while (true) {
                const m = readLine(&sock, &lineBuf) catch return;
                if (m <= 2) break;
            }
            sock.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch {};
        }
    };
    Mock.headLen = 0;
    const th = try std.Thread.spawn(.{}, Mock.run, .{ &listener, ctx.io });
    defer th.join();

    var proxyUrlBuf: [96]u8 = undefined;
    const proxyUrl = try std.fmt.bufPrint(&proxyUrlBuf, "http://user:pass@127.0.0.1:{d}", .{proxyPort});
    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();

    var res = try client.get("http://127.0.0.1:9/authed/path", .{ .proxy = proxyUrl, .timeoutMs = 10_000 });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);

    // "user:pass" base64s to dXNlcjpwYXNz (RFC 7617).
    const head = Mock.head[0..Mock.headLen];
    try std.testing.expect(std.mem.indexOf(u8, head, "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n") != null);
    // Credentials stay on the CONNECT hop, never leak into the tunnel.
    try std.testing.expect(std.mem.indexOf(u8, head, "CONNECT 127.0.0.1:9 ") != null);
}

test "http CONNECT proxy 407 maps to ProxyAuthRequired" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const proxyPort = listener.localPort();

    const Mock = struct {
        fn readLine(sock: *tcp.Socket, buf: []u8) !usize {
            var n: usize = 0;
            while (n < buf.len) {
                const m = try sock.read(buf[n..][0..1]);
                if (m == 0) break;
                n += m;
                if (n >= 2 and buf[n - 2] == '\r' and buf[n - 1] == '\n') break;
            }
            return n;
        }

        fn run(lst: *tcp.Listener, io2: std.Io) void {
            var sock = lst.accept(io2) catch return;
            defer sock.close();
            var lineBuf: [256]u8 = undefined;
            while (true) {
                const m = readLine(&sock, &lineBuf) catch return;
                if (m <= 2) break;
            }
            sock.writeAll("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n") catch return;
        }
    };
    const th = try std.Thread.spawn(.{}, Mock.run, .{ &listener, ctx.io });
    defer th.join();

    var proxyUrlBuf: [64]u8 = undefined;
    const proxyUrl = try std.fmt.bufPrint(&proxyUrlBuf, "http://127.0.0.1:{d}", .{proxyPort});
    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();

    const err = client.get("http://127.0.0.1:9/needs-auth", .{ .proxy = proxyUrl, .timeoutMs = 10_000 });
    try std.testing.expectError(error.ProxyAuthRequired, err);
}

test "HTTPS rejects an untrusted server certificate by default" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const tlsServerMod = @import("../../protocols/tls/root.zig").server;
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, cert: []const u8, key: []const u8) void {
            var conn = lst.accept(io2) catch return;
            defer conn.close();
            var server = tlsServerMod.Server.init(std.heap.page_allocator, io2, .{
                .certificatePem = cert,
                .privateKeyPem = key,
            }) catch return;
            defer server.deinit();
            var tlsConn = server.accept(&conn) catch return;
            defer tlsConn.deinit();
            var requestByte: [1]u8 = undefined;
            _ = tlsConn.read(&requestByte) catch {};
        }
    };
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, certPem, keyPem });
    defer thread.join();

    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();
    var urlBuf: [96]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://localhost:{d}/", .{port});
    try std.testing.expectError(error.TlsCertificateNotVerified, client.get(url, .{
        .httpVersion = .http11,
        .timeoutMs = 5_000,
    }));
}

test "client get over https negotiates h2 end to end" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const h2t = @import("../../protocols/http2/root.zig").transport;
    const tlsServerMod = @import("../../protocols/tls/root.zig").server;
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, path: []const u8, _: []const h2t.Header, _: []const h2t.Header, _: []const u8) anyerror!h2t.HandlerResponse {
            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/secure")) {
                return .{ .status = 200, .body = "secure-h2" };
            }
            return .{ .status = 404, .body = "nope" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, out: *?anyerror) void {
            var conn = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer conn.close();
            var srv = tlsServerMod.Server.init(std.heap.page_allocator, io2, .{
                .certificatePem = certPem,
                .privateKeyPem = keyPem,
            }) catch |e| {
                out.* = e;
                return;
            };
            defer srv.deinit();
            var tlsConn = srv.accept(&conn) catch |e| {
                out.* = e;
                return;
            };
            defer tlsConn.deinit();
            h2t.serveTlsConnection(std.heap.page_allocator, &tlsConn, H.handle, null) catch |e| {
                out.* = e;
                return;
            };
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &result });
    defer th.join();

    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/secure", .{port});
    var res = try client.get(url, .{
        .httpVersion = .http2,
        .tls = .{ .verify = .caBundle, .caPem = certPem },
        .timeoutMs = 15_000,
    });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("secure-h2", res.body);
    try std.testing.expect(res.version == .http2);
}

test "client pools h2c sessions across sequential requests" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const h2t = @import("../../protocols/http2/root.zig").transport;
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, path: []const u8, _: []const h2t.Header, _: []const h2t.Header, _: []const u8) anyerror!h2t.HandlerResponse {
            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/a")) {
                return .{ .status = 200, .body = "first" };
            }
            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/b")) {
                return .{ .status = 200, .body = "second" };
            }
            return .{ .status = 404, .body = "nope" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io) void {
            // ONE connection serves both requests: reuse is observable
            // only when the client parks instead of closing.
            var conn = lst.accept(io2) catch return;
            defer conn.close();
            h2t.serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io });
    defer th.join();

    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const urlA = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/a", .{port});
    var r1 = try client.get(urlA, .{ .httpVersion = .http2, .timeoutMs = 15_000 });
    defer r1.deinit();
    try std.testing.expectEqual(@as(u16, 200), r1.status);
    try std.testing.expectEqualStrings("first", r1.body);

    const urlB = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/b", .{port});
    var r2 = try client.get(urlB, .{ .httpVersion = .http2, .timeoutMs = 15_000 });
    defer r2.deinit();
    try std.testing.expectEqual(@as(u16, 200), r2.status);
    try std.testing.expectEqualStrings("second", r2.body);

    // The second request must have reused the parked session: one miss
    // (first dial), one hit (second request), one session parked.
    const st = client.pool.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 1), st.misses);
    try std.testing.expectEqual(@as(u64, 1), st.hits);
    try std.testing.expectEqual(@as(u64, 2), st.released);
    try std.testing.expectEqual(@as(usize, 1), client.pool.parkedCount());
}

test "client multiplexes concurrent HTTP/2 requests in batch over one connection" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const h2t = @import("../../protocols/http2/root.zig").transport;
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, _: []const u8, path: []const u8, _: []const h2t.Header, _: []const h2t.Header, _: []const u8) anyerror!h2t.HandlerResponse {
            if (std.mem.eql(u8, path, "/1")) return .{ .status = 200, .body = "one" };
            if (std.mem.eql(u8, path, "/2")) return .{ .status = 200, .body = "two" };
            if (std.mem.eql(u8, path, "/3")) return .{ .status = 200, .body = "three" };
            return .{ .status = 404, .body = "nope" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io) void {
            var conn = lst.accept(io2) catch return;
            defer conn.close();
            h2t.serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io });
    defer th.join();

    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();

    var u1Buf: [64]u8 = undefined;
    var u2Buf: [64]u8 = undefined;
    var u3Buf: [64]u8 = undefined;
    const url1 = try std.fmt.bufPrint(&u1Buf, "http://127.0.0.1:{d}/1", .{port});
    const url2 = try std.fmt.bufPrint(&u2Buf, "http://127.0.0.1:{d}/2", .{port});
    const url3 = try std.fmt.bufPrint(&u3Buf, "http://127.0.0.1:{d}/3", .{port});

    const reqs = [_]Client.BatchRequest{
        .{ .url = url1 },
        .{ .url = url2 },
        .{ .url = url3 },
    };
    const results = try client.batch(&reqs, .{ .httpVersion = .http2 });
    defer {
        for (results) |*r| r.deinit();
        a.free(results);
    }

    try std.testing.expectEqual(@as(usize, 3), results.len);
    try std.testing.expectEqualStrings("one", results[0].ok.body);
    try std.testing.expectEqualStrings("two", results[1].ok.body);
    try std.testing.expectEqualStrings("three", results[2].ok.body);
    try std.testing.expectEqual(@as(usize, 1), client.pool.parkedCount());
}

test "batch retries each result using per-batch retry policy" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    const port = listener.localPort();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, out: *?anyerror) void {
            for (0..3) |attempt| {
                var conn = lst.accept(io) catch |err| {
                    out.* = err;
                    return;
                };
                defer conn.close();
                var request: [4096]u8 = undefined;
                var used: usize = 0;
                while (std.mem.indexOf(u8, request[0..used], "\r\n\r\n") == null) {
                    if (used == request.len) {
                        out.* = error.RequestTooLarge;
                        return;
                    }
                    const n = conn.read(request[used..]) catch |err| {
                        out.* = err;
                        return;
                    };
                    if (n == 0) {
                        out.* = error.UnexpectedEof;
                        return;
                    }
                    used += n;
                }
                const response = if (attempt == 0)
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                else
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                conn.writeAll(response) catch |err| {
                    out.* = err;
                    return;
                };
            }
            out.* = null;
        }
    };
    var serverResult: ?anyerror = error.NotRun;
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &serverResult });
    var joined = false;
    defer {
        listener.close(ctx.io);
        if (!joined) thread.join();
    }

    var client = Client.init(a, ctx.io, .{});
    errdefer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/batch", .{port});
    const requests = [_]Client.BatchRequest{
        .{ .url = url },
        .{ .url = url },
    };
    const results = try client.batch(&requests, .{
        .httpVersion = .http11,
        .tls = .{ .verify = .caBundle },
        .maxRetries = 1,
        .retryMs = 0,
        .retryStatusCodes = &.{503},
    });
    errdefer {
        for (results) |*result| result.deinit();
        a.free(results);
    }
    try std.testing.expectEqual(@as(usize, 2), results.len);
    for (results) |*result| {
        switch (result.*) {
            .ok => |response| {
                try std.testing.expectEqual(@as(u16, 200), response.status);
                try std.testing.expectEqualStrings("ok", response.body);
            },
            .err => |err| return err,
        }
    }

    for (results) |*result| result.deinit();
    a.free(results);
    client.deinit();
    thread.join();
    joined = true;
    try std.testing.expect(serverResult == null);
}

test "client enforces configured response size on h2c" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const h2t = @import("../../protocols/http2/root.zig").transport;
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, _: []const u8, _: []const u8, _: []const h2t.Header, _: []const h2t.Header, _: []const u8) anyerror!h2t.HandlerResponse {
            return .{ .status = 200, .body = "too large" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io) void {
            var conn = lst.accept(io2) catch return;
            defer conn.close();
            h2t.serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io });
    defer th.join();

    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/limit", .{port});
    try std.testing.expectError(
        Error.ResponseTooLarge,
        client.get(url, .{ .httpVersion = .http2, .maxResponseSize = 3, .timeoutMs = 15_000 }),
    );
}

test "client reaps h2 streams past maxConcurrentStreams" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const h2t = @import("../../protocols/http2/root.zig").transport;
    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, path: []const u8, _: []const h2t.Header, _: []const h2t.Header, _: []const u8) anyerror!h2t.HandlerResponse {
            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/p")) {
                return .{ .status = 200, .body = "pong" };
            }
            return .{ .status = 404, .body = "nope" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, out: *?anyerror) void {
            // ONE connection serves all requests: reuse is observable
            // only when the client parks instead of closing. Serving ends
            // at client EOF, so `join` after `client.deinit()` below can
            // never hang.
            var conn = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer conn.close();
            h2t.serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch |e| {
                out.* = e;
                return;
            };
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &result });
    // No defer join: explicit teardown below guarantees client EOF before
    // join (errdefer covers failure paths). A deferred join plus an
    // explicit join double-joins on Windows (INVALID_HANDLE).

    var client = Client.init(a, ctx.io, .{});
    errdefer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/p", .{port});
    // 250 sequential requests on one pooled session: completed streams
    // must be reaped (both sides), or the server falsely hits its
    // maxConcurrentStreams=100 admission cap and kills the connection.
    // testing.allocator additionally proves no per-stream memory leaks.
    var i: usize = 0;
    while (i < 250) : (i += 1) {
        var res = try client.get(url, .{ .httpVersion = .http2, .timeoutMs = 15_000 });
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
        try std.testing.expectEqualStrings("pong", res.body);
    }
    const st = client.pool.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 1), st.misses);
    try std.testing.expectEqual(@as(u64, 249), st.hits);
    try std.testing.expectEqual(@as(u64, 250), st.released);
    try std.testing.expectEqual(@as(usize, 1), client.pool.parkedCount());
    client.deinit();
    th.join();
    try std.testing.expect(result == null);
}

test "client pools h2-tls sessions across sequential requests" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const h2t = @import("../../protocols/http2/root.zig").transport;
    const tlsServerMod = @import("../../protocols/tls/root.zig").server;
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, path: []const u8, _: []const h2t.Header, _: []const h2t.Header, _: []const u8) anyerror!h2t.HandlerResponse {
            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/s")) {
                return .{ .status = 200, .body = "secure-pooled" };
            }
            return .{ .status = 404, .body = "nope" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, out: *?anyerror) void {
            var conn = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer conn.close();
            var srv = tlsServerMod.Server.init(std.heap.page_allocator, io2, .{
                .certificatePem = certPem,
                .privateKeyPem = keyPem,
            }) catch |e| {
                out.* = e;
                return;
            };
            defer srv.deinit();
            var tlsConn = srv.accept(&conn) catch |e| {
                out.* = e;
                return;
            };
            defer tlsConn.deinit();
            h2t.serveTlsConnection(std.heap.page_allocator, &tlsConn, H.handle, null) catch |e| {
                out.* = e;
                return;
            };
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &result });

    var client = Client.init(a, ctx.io, .{});
    // No defer: the client is torn down explicitly below so the server
    // observes EOF and exits BEFORE the join (errdefer covers failures).
    errdefer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/s", .{port});
    var r1 = try client.get(url, .{
        .httpVersion = .http2,
        .tls = .{ .verify = .caBundle, .caPem = certPem },
        .timeoutMs = 15_000,
    });
    defer r1.deinit();
    try std.testing.expectEqualStrings("secure-pooled", r1.body);

    // A second request over the SAME TLS+H2 session: no new handshake.
    var r2 = try client.get(url, .{
        .httpVersion = .http2,
        .tls = .{ .verify = .caBundle, .caPem = certPem },
        .timeoutMs = 15_000,
    });
    defer r2.deinit();
    try std.testing.expectEqualStrings("secure-pooled", r2.body);

    const st = client.pool.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 1), st.misses);
    try std.testing.expectEqual(@as(u64, 1), st.hits);

    client.deinit();
    th.join();
    try std.testing.expect(result == null);
}

test "client resumes h2-tls across fresh handshakes via session cache" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const h2t = @import("../../protocols/http2/root.zig").transport;
    const tlsServerMod = @import("../../protocols/tls/root.zig").server;
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, path: []const u8, _: []const h2t.Header, _: []const h2t.Header, _: []const u8) anyerror!h2t.HandlerResponse {
            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/r")) {
                return .{ .status = 200, .body = "resumed-h2" };
            }
            return .{ .status = 404, .body = "nope" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, out: *?anyerror) void {
            var resumed: [2]bool = .{ false, false };
            for (0..2) |i| {
                var conn = lst.accept(io2) catch {
                    out.* = error.AcceptFailed;
                    return;
                };
                defer conn.close();
                var srv = tlsServerMod.Server.init(std.heap.page_allocator, io2, .{
                    .certificatePem = certPem,
                    .privateKeyPem = keyPem,
                    .ticketKeys = .{ .current = (@as([32]u8, @splat(0x5E))) },
                }) catch |e| {
                    out.* = e;
                    return;
                };
                defer srv.deinit();
                var tlsConn = srv.accept(&conn) catch |e| {
                    out.* = e;
                    return;
                };
                defer tlsConn.deinit();
                resumed[i] = tlsConn.resumed;
                h2t.serveTlsConnection(std.heap.page_allocator, &tlsConn, H.handle, null) catch |e| {
                    out.* = e;
                    return;
                };
            }
            if (resumed[0] or !resumed[1]) {
                out.* = error.ResumptionMismatch;
                return;
            }
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &result });

    // Pooling disabled so each get performs a fresh handshake; the
    // second must abbreviate via the session cache.
    var client = Client.init(a, ctx.io, .{ .pool = .{ .maxConnections = 0 } });
    errdefer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/r", .{port});
    var r1 = try client.get(url, .{
        .httpVersion = .http2,
        .tls = .{ .verify = .caBundle, .caPem = certPem },
        .timeoutMs = 15_000,
    });
    defer r1.deinit();
    try std.testing.expectEqualStrings("resumed-h2", r1.body);

    var r2 = try client.get(url, .{
        .httpVersion = .http2,
        .tls = .{ .verify = .caBundle, .caPem = certPem },
        .timeoutMs = 15_000,
    });
    defer r2.deinit();
    try std.testing.expectEqualStrings("resumed-h2", r2.body);

    client.deinit();
    th.join();
    try std.testing.expect(result == null);
}

test "client resumes http1-tls TLS 1.2 tickets automatically via session cache" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    const tlsServerMod = @import("../../protocols/tls/root.zig").server;
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, server_mod: type, cert: []const u8, key: []const u8, out: *?anyerror) void {
            var resumed: [2]bool = .{ false, false };
            for (0..2) |i| {
                var sock = lst.accept(io2) catch {
                    out.* = error.AcceptFailed;
                    return;
                };
                defer sock.close();
                var srv = server_mod.Server.init(std.heap.page_allocator, io2, .{
                    .certificatePem = cert,
                    .privateKeyPem = key,
                    .minVersion = .tls12,
                    .maxVersion = .tls12,
                    .ticketKeys = .{ .current = (@as([32]u8, @splat(0x6D))) },
                    .ticketLifetimeSecs = 3600,
                }) catch |e| {
                    out.* = e;
                    return;
                };
                defer srv.deinit();
                var tlsConn = srv.accept(&sock) catch |e| {
                    out.* = e;
                    return;
                };
                defer tlsConn.deinit();
                resumed[i] = tlsConn.resumed;
                var buf: [2048]u8 = undefined;
                var total: usize = 0;
                while (total < buf.len) {
                    const n = tlsConn.read(buf[total..]) catch |e| {
                        out.* = e;
                        return;
                    };
                    if (n == 0) break;
                    total += n;
                    if (std.mem.indexOf(u8, buf[0..total], "\r\n\r\n") != null) break;
                }
                tlsConn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch |e| {
                    out.* = e;
                    return;
                };
            }
            if (resumed[0] or !resumed[1]) {
                out.* = error.ResumptionMismatch;
                return;
            }
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, tlsServerMod, certPem, keyPem, &result });

    // Pooling disabled so each request performs a new TLS handshake.
    var client = Client.init(a, ctx.io, .{ .pool = .{ .maxConnections = 0 } });
    errdefer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/r", .{port});
    var r1 = try client.get(url, .{
        .httpVersion = .http11,
        .tls = .{ .verify = .none, .minVersion = .tls12 },
        .timeoutMs = 15_000,
    });
    defer r1.deinit();
    try std.testing.expectEqual(@as(u16, 200), r1.status);
    try std.testing.expectEqualStrings("ok", r1.body);

    var r2 = try client.get(url, .{
        .httpVersion = .http11,
        .tls = .{ .verify = .none, .minVersion = .tls12 },
        .timeoutMs = 15_000,
    });
    defer r2.deinit();
    try std.testing.expectEqual(@as(u16, 200), r2.status);
    try std.testing.expectEqualStrings("ok", r2.body);

    var cached = client.session.cacheTls12("127.0.0.1", port, .{
        .tls = .{ .verify = .none, .minVersion = .tls12 },
    }) orelse return error.MissingTls12CacheEntry;
    defer cached.zero();
    try std.testing.expect(cached.ticket().len > 0);

    client.deinit();
    th.join();
    try std.testing.expect(result == null);
}

test "client resumes http2-tls TLS 1.2 tickets automatically via session cache" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const h2t = @import("../../protocols/http2/root.zig").transport;
    const tlsServerMod = @import("../../protocols/tls/root.zig").server;
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, path: []const u8, _: []const h2t.Header, _: []const h2t.Header, _: []const u8) anyerror!h2t.HandlerResponse {
            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/r")) {
                return .{ .status = 200, .body = "ok" };
            }
            return .{ .status = 404, .body = "nope" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, out: *?anyerror) void {
            var resumed: [2]bool = .{ false, false };
            for (0..2) |i| {
                var conn = lst.accept(io2) catch {
                    out.* = error.AcceptFailed;
                    return;
                };
                defer conn.close();
                var srv = tlsServerMod.Server.init(std.heap.page_allocator, io2, .{
                    .certificatePem = certPem,
                    .privateKeyPem = keyPem,
                    .minVersion = .tls12,
                    .maxVersion = .tls12,
                    .ticketKeys = .{ .current = (@as([32]u8, @splat(0x6E))) },
                    .ticketLifetimeSecs = 3600,
                }) catch |e| {
                    out.* = e;
                    return;
                };
                defer srv.deinit();
                var tlsConn = srv.accept(&conn) catch |e| {
                    out.* = e;
                    return;
                };
                defer tlsConn.deinit();
                resumed[i] = tlsConn.resumed;
                h2t.serveTlsConnection(std.heap.page_allocator, &tlsConn, H.handle, null) catch |e| {
                    out.* = e;
                    return;
                };
            }
            if (resumed[0] or !resumed[1]) {
                out.* = error.ResumptionMismatch;
                return;
            }
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &result });

    var client = Client.init(a, ctx.io, .{ .pool = .{ .maxConnections = 0 } });
    errdefer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/r", .{port});
    var r1 = try client.get(url, .{
        .httpVersion = .http2,
        .tls = .{ .verify = .none, .minVersion = .tls12 },
        .timeoutMs = 15_000,
    });
    defer r1.deinit();
    try std.testing.expectEqual(@as(u16, 200), r1.status);
    try std.testing.expectEqualStrings("ok", r1.body);

    var r2 = try client.get(url, .{
        .httpVersion = .http2,
        .tls = .{ .verify = .none, .minVersion = .tls12 },
        .timeoutMs = 15_000,
    });
    defer r2.deinit();
    try std.testing.expectEqual(@as(u16, 200), r2.status);
    try std.testing.expectEqualStrings("ok", r2.body);

    var cached = client.session.cacheTls12("127.0.0.1", port, .{
        .alpn = "h2",
        .tls = .{ .verify = .none, .minVersion = .tls12 },
    }) orelse return error.MissingTls12CacheEntry;
    defer cached.zero();
    try std.testing.expect(cached.ticket().len > 0);

    client.deinit();
    th.join();
    try std.testing.expect(result == null);
}

test "client get over http3 serves loopback over real udp" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const quicConn = @import("../../protocols/quic/root.zig").connection;
    const quicEp = @import("../../protocols/quic/root.zig").transport;
    const quicHs = @import("../../protocols/quic/root.zig").handshake;
    const quicFrames = @import("../../protocols/quic/root.zig").frames;
    const h3conn = @import("../../protocols/http3/root.zig").connection;
    const h3frame = @import("../../protocols/http3/root.zig").frame;
    const h3qpack = @import("../../protocols/http3/root.zig").qpack;
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    // In-process H3/QUIC server: sequential requests on one UDP socket.
    // Pumps itself on its own thread; the client under test pumps only
    // itself (the external-peer path).
    const Server = struct {
        ep: quicEp.Endpoint = undefined,
        pump: quicEp.Pump = .{},

        // One client-bidi request stream's bytes until FIN. Control and
        // QPACK uni streams are ignored (static-table responses need no
        // decoder traffic); only client bidi streams (id % 4 == 0) latch.
        const Acc = struct {
            sid: u64 = std.math.maxInt(u64),
            buf: std.ArrayList(u8) = .empty,
            fin: bool = false,
        };

        fn onStream(c: ?*anyopaque, sid: u64, data: []const u8, fin: bool) void {
            const acc: *Acc = @ptrCast(@alignCast(c.?));
            if (acc.sid == std.math.maxInt(u64) and sid % 4 == 0) acc.sid = sid;
            if (sid != acc.sid) return;
            acc.buf.appendSlice(std.testing.allocator, data) catch return;
            if (fin) acc.fin = true;
        }

        fn sendStream(conn: *quicConn.Connection, sid: u64, bytes: []const u8, fin: bool) !void {
            const B = struct {
                var sId: u64 = 0;
                var sFin: bool = false;
                var sData: []const u8 = "";
                var cTarget: ?*quicConn.Connection = null;
                pub fn build(gpa: std.mem.Allocator, payload: *std.ArrayList(u8)) quicConn.Error!void {
                    if (cTarget) |c| {
                        while (c.takeCrypto(.application, 1200)) |chunk| {
                            quicFrames.encode(payload, gpa, .{ .crypto = .{ .offset = chunk.offset, .data = chunk.data } }) catch
                                return quicConn.Error.OutOfMemory;
                            _ = c.consumeCrypto(.application, chunk.data.len);
                        }
                    }
                    quicFrames.encode(payload, gpa, .{ .stream = .{ .id = sId, .offset = 0, .data = sData, .fin = sFin } }) catch
                        return quicConn.Error.OutOfMemory;
                }
            };
            B.cTarget = conn;
            B.sId = sid;
            B.sFin = fin;
            B.sData = bytes;
            try conn.sendFrames(.application, B.build, 0);
        }

        fn serveRequests(srv: *@This(), deadlineMs: u64, targetRequests: usize) !void {
            const alloc = std.testing.allocator;
            var qconn = try quicConn.Connection.init(alloc, std.Io.Threaded.global_single_threaded.io(), .{
                .role = .server,
            });
            defer qconn.deinit();
            srv.ep.conn = qconn;
            var drv = quicHs.Handshake.init(alloc, std.Io.Threaded.global_single_threaded.io(), .{
                .role = .server,
                .certChainPem = certPem,
                .privateKeyPem = keyPem,
                .ticketKeys = .{ .current = @as([32]u8, @splat(0x42)) },
            });
            defer drv.deinit();
            qconn.tls = .{ .ctx = &drv, .start = quicHs.Handshake.clientStart, .onData = quicHs.Handshake.onData };
            try quicHs.serve(.{ .ep = &srv.ep, .pump = &srv.pump, .hs = &drv, .deadlineMs = deadlineMs });

            var h3 = h3conn.Connection.init(alloc, .{ .role = .server });
            defer h3.deinit();
            var acc = Acc{};
            defer acc.buf.deinit(alloc);
            qconn.cbs = .{ .ctx = &acc, .onStreamData = onStream };
            const start: u64 = @intCast(clock.millisNow(srv.ep.io));
            var served: usize = 0;
            while (served < targetRequests) {
                const now: u64 = @intCast(clock.millisNow(srv.ep.io));
                if (now -| start > deadlineMs) return error.Timeout;
                try quicHs.feedPumped(.{ .ep = &srv.ep, .pump = &srv.pump, .dest = null, .quantumMs = 500, .nowMs = now });
                if (!acc.fin) continue;
                // Decode request HEADERS, route by :path, respond.
                var off: usize = 0;
                const fr = try h3frame.parseFrame(acc.buf.items, &off);
                const fields = try h3.qdec.decodeSectionCounted(fr.payload, 0, null);
                defer h3.qdec.freeFields(fields);
                var path: []const u8 = "";
                var method: []const u8 = "";
                for (fields) |f| {
                    if (std.mem.eql(u8, f.name, ":path")) path = f.value;
                    if (std.mem.eql(u8, f.name, ":method")) method = f.value;
                }
                const isHello = std.mem.eql(u8, path, "/hello");
                var requestBody: []const u8 = "";
                if (off < acc.buf.items.len) {
                    const dataFrame = try h3frame.parseFrame(acc.buf.items, &off);
                    if (dataFrame.frameType != 0x0) return error.InvalidRequestFrame;
                    requestBody = dataFrame.payload;
                }
                const isUpload = std.mem.eql(u8, method, "POST") and
                    std.mem.eql(u8, path, "/upload") and
                    std.mem.eql(u8, requestBody, "h3 request payload");
                var qenc = h3qpack.Encoder.init(alloc);
                defer qenc.deinit();
                var rs = h3conn.RequestStream{ .id = acc.sid, .allocator = alloc, .qpack = &qenc };
                const rhead = try rs.buildResponseHeaders(if (isHello or isUpload) 200 else 404, &.{});
                defer alloc.free(rhead);
                const responseBody = if (isHello) "hello-h3" else if (isUpload) "body-received" else "not-found";
                const rdata = try rs.buildData(responseBody);
                defer alloc.free(rdata);
                var wire = std.ArrayList(u8).empty;
                defer wire.deinit(alloc);
                if (served == 1) {
                    const rm = try drv.engine.deriveResumptionMaster();
                    const nst = try drv.engine.produceNewSessionTicket(rm[0..], drv.engine.selectedSuite, 3600, 1_000);
                    defer alloc.free(nst);
                    _ = try qconn.queueCrypto(.application, nst);
                }
                try wire.appendSlice(alloc, rhead);
                try wire.appendSlice(alloc, rdata);
                try sendStream(qconn, acc.sid, wire.items, true);
                _ = try srv.ep.flush(null);

                served += 1;
                acc.sid = std.math.maxInt(u64);
                acc.buf.clearRetainingCapacity();
                acc.fin = false;
            }
        }

        fn serveOnly(srv: *@This(), deadlineMs: u64) !void {
            const alloc = std.testing.allocator;
            var qconn = try quicConn.Connection.init(alloc, std.Io.Threaded.global_single_threaded.io(), .{
                .role = .server,
            });
            defer qconn.deinit();
            srv.ep.conn = qconn;
            var drv = quicHs.Handshake.init(alloc, std.Io.Threaded.global_single_threaded.io(), .{ .role = .server, .certChainPem = certPem, .privateKeyPem = keyPem });
            defer drv.deinit();
            qconn.tls = .{ .ctx = &drv, .start = quicHs.Handshake.clientStart, .onData = quicHs.Handshake.onData };
            try quicHs.serve(.{ .ep = &srv.ep, .pump = &srv.pump, .hs = &drv, .deadlineMs = deadlineMs });
        }

        fn run(srv: *@This(), out: *?anyerror) void {
            serveRequests(srv, 15_000, 3) catch |e| {
                out.* = e;
                return;
            };
            // Fourth connection: untrusted client. It fails chain
            // verification and goes quiet, so the server must time out
            // (never complete). A completed third handshake would mean
            // the client accepted a forged chain — catastrophic.
            if (serveOnly(srv, 5_000)) {
                out.* = error.UnexpectedSuccess;
            } else |e| {
                out.* = if (e == error.HandshakeTimeout) null else e;
            }
        }
    };

    // Placeholder conn: replaced by each serveOne before any feeding.
    var placeholder = try quicConn.Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .{
        .role = .server,
    });
    defer placeholder.deinit();
    var srv = Server{};
    srv.ep = try quicEp.Endpoint.init(a, ctx.io, placeholder, .{});
    const port = srv.ep.localPort();
    defer srv.ep.deinit();
    try srv.pump.start(&srv.ep, a);
    defer srv.pump.stop();

    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Server.run, .{ &srv, &result });
    var serverJoined = false;
    defer if (!serverJoined) th.join();

    // Explicit teardown (no defer join): the server exits on its own
    // after three requests, so join-then-assert is exact. errdefer covers
    // failures (server times out internally and exits by itself).
    var client = Client.init(a, ctx.io, .{ .tls = .{ .verify = .caBundle, .caPem = certPem } });
    errdefer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/hello", .{port});
    var res = try client.get(url, .{
        .httpVersion = .http3,
        .tls = .{ .verify = .caBundle, .caPem = certPem },
        .timeoutMs = 15_000,
    });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("hello-h3", res.body);
    try std.testing.expect(res.version == .http3);

    const url404 = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/missing", .{port});
    var res404 = try client.get(url404, .{
        .httpVersion = .http3,
        .tls = .{ .verify = .caBundle, .caPem = certPem },
        .timeoutMs = 15_000,
    });
    defer res404.deinit();
    try std.testing.expectEqual(@as(u16, 404), res404.status);

    const uploadUrl = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/upload", .{port});
    var uploadResponse = try client.post(uploadUrl, .{
        .body = "h3 request payload",
        .httpVersion = .http3,
        .tls = .{ .verify = .caBundle, .caPem = certPem },
        .timeoutMs = 15_000,
    });
    defer uploadResponse.deinit();
    try std.testing.expectEqual(@as(u16, 200), uploadResponse.status);
    try std.testing.expectEqualStrings("body-received", uploadResponse.body);
    // Verified: requests 2 and 3 hit the pool and reused the established HTTP/3 QUIC connection
    try std.testing.expectEqual(@as(u64, 2), client.pool.statsSnapshot().hits);

    // Untrusted chain fails fast and loudly (no 15s deadline burn: the
    // doomed handshake aborts as soon as the driver rejects the chain).
    const bad = client.get(url, .{
        .httpVersion = .http3,
        .tls = .{ .verify = .caBundle, .caPem = "-----BEGIN CERTIFICATE-----\r\nAAAA\r\n-----END CERTIFICATE-----" },
        .timeoutMs = 15_000,
    });
    try std.testing.expectError(Error.TlsCertificateNotVerified, bad);

    client.deinit();
    th.join();
    serverJoined = true;
    // Server side: three clean serves, then the quiet-abort timeout.
    try std.testing.expect(result == null);
}

test "client get over mtls presents certificate through high-level api" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    var listener = try tcp.Listener.bind(ctx.io, 0);
    defer listener.close(ctx.io);
    const port = listener.localPort();

    // Plain HTTPS/1.1 server that *requires* a client certificate.
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, out: *?anyerror) void {
            var conn = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer conn.close();
            const tlsServerMod = @import("../../protocols/tls/root.zig").server;
            var srv = tlsServerMod.Server.init(std.heap.page_allocator, io2, .{
                .certificatePem = certPem,
                .privateKeyPem = keyPem,
                .clientAuth = .required,
                .clientCaPem = certPem,
            }) catch |e| {
                out.* = e;
                return;
            };
            defer srv.deinit();
            var tlsConn = srv.accept(&conn) catch |e| {
                out.* = e;
                return;
            };
            defer tlsConn.deinit();
            var buf: [256]u8 = undefined;
            var headLen: usize = 0;
            while (headLen < buf.len) {
                const n = tlsConn.read(buf[headLen..]) catch |e| {
                    out.* = e;
                    return;
                };
                if (n == 0) {
                    out.* = error.EarlyClose;
                    return;
                }
                headLen += n;
                if (std.mem.indexOf(u8, buf[0..headLen], "\r\n\r\n") != null) break;
            }
            const body = "mutual-high-level";
            var respBuf: [256]u8 = undefined;
            const resp = std.fmt.bufPrint(&respBuf, "HTTP/1.0 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body }) catch {
                out.* = error.NoSpace;
                return;
            };
            tlsConn.writeAll(resp) catch |e| {
                out.* = e;
                return;
            };
            out.* = if (tlsConn.alpn == .@"http/1.0") null else error.AlpnNegotiationFailed;
        }
    };
    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &result });
    defer th.join();

    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/", .{port});
    var res = try client.get(url, .{
        .httpVersion = .http10,
        .tls = .{
            .verify = .caBundle,
            .caPem = certPem,
            .clientCertPem = certPem,
            .clientKeyPem = keyPem,
        },
        .timeoutMs = 15_000,
    });
    defer res.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("mutual-high-level", res.body);
    try std.testing.expectEqual(HttpVersion.http10, res.version);
}

test "HTTP/1.0 rejects request streams without a known content length before dialing" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();

    const EmptyProducer = struct {
        fn read(_: *anyopaque, _: []u8) anyerror!usize {
            return 0;
        }
    };
    var producerContext: u8 = 0;
    var producer = CallbackReader{
        .ctx = &producerContext,
        .readCb = EmptyProducer.read,
    };
    const body = producer.source();

    try std.testing.expectError(Error.InvalidRequestOptions, client.post("http://127.0.0.1:1/", .{
        .httpVersion = .http10,
        .body = body,
    }));
}

test "HTTP/1.0 frames known-length streaming uploads with Content-Length" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    const port = listener.localPort();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, out: *?anyerror) void {
            var conn = lst.accept(io) catch |err| {
                out.* = err;
                return;
            };
            defer conn.close();

            var wire: [1024]u8 = undefined;
            var used: usize = 0;
            var headerEnd: ?usize = null;
            while (headerEnd == null or used < headerEnd.? + 4 + "legacy-body".len) {
                if (used == wire.len) {
                    out.* = error.RequestTooLarge;
                    return;
                }
                const n = conn.read(wire[used..]) catch |err| {
                    out.* = err;
                    return;
                };
                if (n == 0) {
                    out.* = error.UnexpectedEof;
                    return;
                }
                used += n;
                if (headerEnd == null) {
                    if (std.mem.indexOf(u8, wire[0..used], "\r\n\r\n")) |end| headerEnd = end;
                }
            }

            const request = wire[0..used];
            if (!std.mem.startsWith(u8, request, "POST / HTTP/1.0\r\n") or
                std.mem.indexOf(u8, request, "Content-Length: 11\r\n") == null or
                !std.mem.endsWith(u8, request, "legacy-body"))
            {
                out.* = error.InvalidRequestFraming;
                return;
            }
            conn.writeAll("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok") catch |err| {
                out.* = err;
                return;
            };
            out.* = null;
        }
    };

    var serverResult: ?anyerror = error.NotRun;
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &serverResult });
    var joined = false;
    defer {
        listener.close(ctx.io);
        if (!joined) thread.join();
    }

    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/", .{port});
    var reader = SliceReader.init("legacy-body");
    var response = try client.post(url, .{ .httpVersion = .http10, .body = reader.source() });
    defer response.deinit();
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqual(HttpVersion.http10, response.version);
    try std.testing.expectEqualStrings("ok", response.body);

    thread.join();
    joined = true;
    try std.testing.expect(serverResult == null);
}

test "batch TLS overrides inherit omitted and null fields" {
    const base = req.TlsOptions{
        .verify = .none,
        .caPem = "base-ca",
        .clientCertPem = "client-cert",
        .clientKeyPem = "client-key",
        .allowTruncation = true,
    };
    const merged = mergeTlsOptions(base, .{ .caPem = "request-ca" });
    try std.testing.expect(merged.verify == .none);
    try std.testing.expectEqualStrings("request-ca", merged.caPem.?);
    try std.testing.expectEqualStrings("client-cert", merged.clientCertPem.?);
    try std.testing.expect(merged.allowTruncation);

    const inheritedNull = mergeTlsOptions(base, .{ .caPem = @as(?[]const u8, null) });
    try std.testing.expectEqualStrings("base-ca", inheritedNull.caPem.?);
}

test "client resolve literal IP and hostname" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();

    // 1. Literal IP resolution
    var addrs = try client.resolve("127.0.0.1", .{ .port = 80 });
    defer addrs.deinit();
    try std.testing.expect(addrs.len() >= 1);
    try std.testing.expectEqual(addressMod.Family.ip4, addrs.first().?.family);
    try std.testing.expectEqual(@as(u16, 80), addrs.first().?.port);

    // 2. Family filter for IP
    var v4Only = try client.resolve("127.0.0.1", .{ .port = 8080, .family = .ipv4 });
    defer v4Only.deinit();
    try std.testing.expectEqual(@as(usize, 1), v4Only.len());

    // 3. URL resolution
    var urlAddrs = try client.resolveUrl("http://127.0.0.1:9000/test", .{});
    defer urlAddrs.deinit();
    try std.testing.expectEqual(@as(u16, 9000), urlAddrs.first().?.port);

    // 4. Test format method on ResolvedAddresses
    var fmtBuf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&fmtBuf);
    try addrs.format(&w);
    try std.testing.expect(w.buffered().len > 0);
}

test "resolve uses safe .{} defaults and explicit overrides" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();

    // Default .{}: port 443, family any, cache on.
    var def = try client.resolve("127.0.0.1", .{});
    defer def.deinit();
    try std.testing.expectEqual(@as(u16, 443), def.first().?.port);

    // Single override leaves everything else default.
    var over = try client.resolve("127.0.0.1", .{ .port = 8080 });
    defer over.deinit();
    try std.testing.expectEqual(@as(u16, 8080), over.first().?.port);
}

test "client camelCase config options and request options" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{
        .timeoutMs = 3500,
        .followRedirects = false,
        .maxRedirects = 3,
        .allowLfLineEndings = true,
        .httpVersion = .http11,
    });
    defer client.deinit();

    try std.testing.expectEqual(@as(?u64, 3500), client.config.timeoutMs);
    try std.testing.expectEqual(false, client.config.followRedirects);
    try std.testing.expectEqual(@as(u8, 3), client.config.maxRedirects);
    try std.testing.expectEqual(true, client.config.allowLfLineEndings);
    try std.testing.expectEqual(HttpVersion.http11, client.config.httpVersion.?);

    // Test per-request camelCase options and method variants
    const res1 = client.request("http://127.0.0.1:1/", .{
        .method = .post,
        .timeoutMs = 100,
        .followRedirects = false,
        .maxRedirects = 2,
        .bearerAuth = "test-token",
        .contentType = "application/json",
        .body = "{}",
    });
    try std.testing.expectError(Error.ConnectFailed, res1);

    const res2 = client.request("http://127.0.0.1:1/", .{
        .method = .GET,
        .basicAuth = "dXNlcjpwYXNz",
        .maxResponseSize = 1024,
    });
    try std.testing.expectError(Error.ConnectFailed, res2);

    const res3 = client.request("http://127.0.0.1:1/", .{
        .method = "PUT",
        .httpVersion = .http11,
    });
    try std.testing.expectError(Error.ConnectFailed, res3);
}

test "per-request protocol flags override client defaults including false" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    var h3Client = Client.init(a, io, .{ .httpVersion = .http3 });
    defer h3Client.deinit();
    try std.testing.expectEqual(HttpVersion.http3, resolveHttpVersion(h3Client.config, .{}));
    try std.testing.expectEqual(HttpVersion.auto, resolveHttpVersion(h3Client.config, .{ .http3 = false }));
    try std.testing.expectEqual(HttpVersion.http2, resolveHttpVersion(h3Client.config, .{ .http2 = true }));
    try std.testing.expectEqual(HttpVersion.http3, resolveHttpVersion(h3Client.config, .{ .http2 = false }));
    try std.testing.expectEqual(HttpVersion.auto, resolveHttpVersion(h3Client.config, .{ .httpVersion = .auto }));

    var h2Client = Client.init(a, io, .{ .http2 = true });
    defer h2Client.deinit();
    try std.testing.expectEqual(HttpVersion.http2, resolveHttpVersion(h2Client.config, .{}));
    try std.testing.expectEqual(HttpVersion.auto, resolveHttpVersion(h2Client.config, .{ .http2 = false }));

    const noOverride: ?bool = null;
    var h3AliasClient = Client.init(a, io, .{ .http3 = true });
    defer h3AliasClient.deinit();
    try std.testing.expectEqual(HttpVersion.http3, resolveHttpVersion(h3AliasClient.config, .{ .http3 = noOverride }));
}

test "retry delay is bounded without overflowing" {
    try std.testing.expectEqual(@as(u64, 100), retryDelayMs(100, 1));
    try std.testing.expectEqual(@as(u64, 200), retryDelayMs(100, 2));
    try std.testing.expectEqual(@as(u64, 400), retryDelayMs(100, 3));
    try std.testing.expectEqual(maxRetryDelayMs, retryDelayMs(maxRetryDelayMs, 100));
    try std.testing.expectEqual(maxRetryDelayMs, retryDelayMs(std.math.maxInt(u64), 2));
}

test "Retry-After accepts all HTTP-date forms and delta-seconds within the delay cap" {
    try std.testing.expectEqual(maxRetryDelayMs, retryAfterDelayMs("999999", 100).?);
    try std.testing.expectEqual(@as(u64, 3000), retryAfterDelayMs("3", 100).?);
    try std.testing.expect(retryAfterDelayMs("18446744073709551616", 100) == null);
    try std.testing.expect(retryAfterDelayMs(" 3", 100) == null);
    try std.testing.expectEqual(@as(u64, 0), retryAfterDelayMs("Sun, 06 Nov 1994 08:49:37 GMT", 784111777).?);
    try std.testing.expectEqual(@as(u64, 0), retryAfterDelayMs("Sun, 06 Nov 1994 08:49:37 GMT", 784111778).?);
    try std.testing.expectEqual(@as(u64, 1000), retryAfterDelayMs("Sun, 06 Nov 1994 08:49:37 GMT", 784111776).?);
    try std.testing.expectEqual(@as(u64, 1000), retryAfterDelayMs("Sunday, 06-Nov-94 08:49:37 GMT", 784111776).?);
    try std.testing.expectEqual(@as(u64, 1000), retryAfterDelayMs("Sun Nov  6 08:49:37 1994", 784111776).?);
    try std.testing.expectEqual(@as(u64, 0), retryAfterDelayMs("Sunday, 06-Nov-94 08:49:37 GMT", 1_798_000_000).?);
    try std.testing.expectEqual(@as(u64, 23_000), retryAfterDelayMs("Sun, 06 Nov 1994 08:49:60 GMT", 784111777).?);
    try std.testing.expect(retryAfterDelayMs("Mon, 06 Nov 1994 08:49:37 GMT", 0) == null);
    try std.testing.expect(retryAfterDelayMs("Sun, 31 Feb 1994 08:49:37 GMT", 0) == null);
    try std.testing.expect(retryAfterDelayMs("Monday, 06-Nov-94 08:49:37 GMT", 0) == null);
    try std.testing.expect(retryAfterDelayMs("Sun Nov 31 08:49:37 1994", 0) == null);
    try std.testing.expect(retryAfterDelayMs("not a date", 0) == null);
}

test "retry policy excludes permanent client errors and respects cancellation" {
    try std.testing.expect(retryableRequestError(Error.ConnectFailed));
    try std.testing.expect(retryableRequestError(Error.Timeout));
    try std.testing.expect(retryableRequestError(Error.ReadFailed));
    try std.testing.expect(!retryableRequestError(Error.InvalidUrl));
    try std.testing.expect(!retryableRequestError(Error.CertificateHostMismatch));
    try std.testing.expect(!retryableRequestError(Error.Cancelled));

    var cancelled = std.atomic.Value(bool).init(true);
    try std.testing.expect(!waitRetryDelay(std.Io.Threaded.global_single_threaded.io(), 25, &cancelled));
    cancelled.store(false, .release);
    try std.testing.expect(waitRetryDelay(std.Io.Threaded.global_single_threaded.io(), 0, &cancelled));
}

test "client rejects retry counts above the configured safety limit" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{ .maxRetries = 101 });
    defer client.deinit();
    try std.testing.expectError(Error.InvalidConfig, client.get("http://127.0.0.1/", .{}));
}

test "per-request retry options override client defaults" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    const port = listener.localPort();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, out: *?anyerror) void {
            for (0..2) |attempt| {
                var conn = lst.accept(io) catch |err| {
                    out.* = err;
                    return;
                };
                defer conn.close();
                var request: [4096]u8 = undefined;
                var used: usize = 0;
                while (std.mem.indexOf(u8, request[0..used], "\r\n\r\n") == null) {
                    if (used == request.len) {
                        out.* = error.RequestTooLarge;
                        return;
                    }
                    const n = conn.read(request[used..]) catch |err| {
                        out.* = err;
                        return;
                    };
                    if (n == 0) {
                        out.* = error.UnexpectedEof;
                        return;
                    }
                    used += n;
                }
                const response = if (attempt == 0)
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                else
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                conn.writeAll(response) catch |err| {
                    out.* = err;
                    return;
                };
            }
            out.* = null;
        }
    };
    var serverResult: ?anyerror = error.NotRun;
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &serverResult });
    var joined = false;
    defer {
        listener.close(ctx.io);
        if (!joined) thread.join();
    }

    var client = Client.init(a, ctx.io, .{
        .maxRetries = 0,
        .retryMs = 50,
        .retryStatusCodes = &.{502},
    });
    errdefer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/retry", .{port});
    var response = try client.get(url, .{
        .httpVersion = .http11,
        .timeoutMs = 2_000,
        .maxRetries = 1,
        .retryMs = 0,
        .retryStatusCodes = &.{503},
    });
    defer response.deinit();
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqualStrings("ok", response.body);

    client.deinit();
    thread.join();
    joined = true;
    try std.testing.expect(serverResult == null);
}

test "client rejects per-request retry counts above the safety limit" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();
    try std.testing.expectError(Error.InvalidRequestOptions, client.get("http://127.0.0.1:1/", .{ .maxRetries = 101 }));
}

test "per-request retry options apply to streaming responses before handoff" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    const port = listener.localPort();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, out: *?anyerror) void {
            for (0..2) |attempt| {
                var conn = lst.accept(io) catch |err| {
                    out.* = err;
                    return;
                };
                defer conn.close();
                var request: [4096]u8 = undefined;
                var used: usize = 0;
                while (std.mem.indexOf(u8, request[0..used], "\r\n\r\n") == null) {
                    if (used == request.len) {
                        out.* = error.RequestTooLarge;
                        return;
                    }
                    const n = conn.read(request[used..]) catch |err| {
                        out.* = err;
                        return;
                    };
                    if (n == 0) {
                        out.* = error.UnexpectedEof;
                        return;
                    }
                    used += n;
                }
                const response = if (attempt == 0)
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                else
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                conn.writeAll(response) catch |err| {
                    out.* = err;
                    return;
                };
            }
            out.* = null;
        }
    };
    var serverResult: ?anyerror = error.NotRun;
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &serverResult });
    var joined = false;
    defer {
        listener.close(ctx.io);
        if (!joined) thread.join();
    }

    var client = Client.init(a, ctx.io, .{ .maxRetries = 0 });
    errdefer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/retry-stream", .{port});
    var response = try client.requestStream(url, .{
        .httpVersion = .http11,
        .maxRetries = 1,
        .retryMs = 0,
        .retryStatusCodes = &.{503},
    });
    errdefer response.deinit();
    try std.testing.expectEqual(@as(u16, 200), response.status);
    const body = try response.readAllAlloc(16);
    defer a.free(body);
    try std.testing.expectEqualStrings("ok", body);

    response.deinit();
    client.deinit();
    thread.join();
    joined = true;
    try std.testing.expect(serverResult == null);
}

test "streaming response with Connection close is not parked in the pool" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    const port = listener.localPort();

    // Two separate connections must arrive: the first response forbids
    // reuse, so parking its socket would hand the second request a dead
    // connection and fail the read.
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, out: *?anyerror) void {
            for (0..2) |_| {
                var conn = lst.accept(io) catch |err| {
                    out.* = err;
                    return;
                };
                defer conn.close();
                conn.setReadTimeoutMs(3_000);
                var request: [4096]u8 = undefined;
                var used: usize = 0;
                while (std.mem.indexOf(u8, request[0..used], "\r\n\r\n") == null) {
                    const n = conn.read(request[used..]) catch |err| {
                        out.* = err;
                        return;
                    };
                    if (n == 0) {
                        out.* = error.UnexpectedEof;
                        return;
                    }
                    used += n;
                }
                conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch |err| {
                    out.* = err;
                    return;
                };
            }
            out.* = null;
        }
    };
    var serverResult: ?anyerror = error.NotRun;
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &serverResult });
    var joined = false;
    defer {
        // Release a still-blocked accept when the client failed early.
        if (tcp.connect(ctx.io, "127.0.0.1", port)) |s| {
            var waker = s;
            waker.close();
        } else |_| {}
        if (!joined) thread.join();
        listener.close(ctx.io);
    }

    var client = Client.init(a, ctx.io, .{ .maxRetries = 0 });
    defer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/once", .{port});
    for (0..2) |_| {
        var response = try client.requestStream(url, .{ .httpVersion = .http11 });
        defer response.deinit();
        try std.testing.expectEqual(@as(u16, 200), response.status);
        const body = try response.readAllAlloc(16);
        defer a.free(body);
        try std.testing.expectEqualStrings("ok", body);
    }
    try std.testing.expectEqual(@as(usize, 0), client.pool.parkedCount());
    thread.join();
    joined = true;
    try std.testing.expect(serverResult == null);
}

test "GraphQL forwards all supported per-request transport and retry options" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    const port = listener.localPort();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, out: *?anyerror) void {
            for (0..4) |attempt| {
                var conn = lst.accept(io) catch |err| {
                    out.* = err;
                    return;
                };
                defer conn.close();
                var request: [4096]u8 = undefined;
                var used: usize = 0;
                while (std.mem.indexOf(u8, request[0..used], "\r\n\r\n") == null) {
                    if (used == request.len) {
                        out.* = error.RequestTooLarge;
                        return;
                    }
                    const n = conn.read(request[used..]) catch |err| {
                        out.* = err;
                        return;
                    };
                    if (n == 0) {
                        out.* = error.UnexpectedEof;
                        return;
                    }
                    used += n;
                }
                const response = if (attempt % 2 == 0)
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                else
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                conn.writeAll(response) catch |err| {
                    out.* = err;
                    return;
                };
            }
            out.* = null;
        }
    };
    var serverResult: ?anyerror = error.NotRun;
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &serverResult });
    var joined = false;
    defer {
        listener.close(ctx.io);
        if (!joined) thread.join();
    }

    var client = Client.init(a, ctx.io, .{ .maxRetries = 0, .retryUnsafeMethods = false });
    errdefer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/graphql", .{port});
    var response = try client.graphql(url, "query { ping }", null, .{
        .httpVersion = .http11,
        .timeoutMs = 2_000,
        .maxRetries = 1,
        .retryMs = 0,
        .retryStatusCodes = &.{503},
        .retryUnsafeMethods = true,
    });
    errdefer response.deinit();
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqualStrings("{}", response.body);

    var builder = client.builder(.GET, url);
    errdefer builder.deinit();
    _ = builder.maxRetries(1).retryMs(0).retryStatusCodes(&.{503});
    var builderResponse = try builder.send();
    errdefer builderResponse.deinit();
    try std.testing.expectEqual(@as(u16, 200), builderResponse.status);

    builderResponse.deinit();
    builder.deinit();
    response.deinit();
    client.deinit();
    thread.join();
    joined = true;
    try std.testing.expect(serverResult == null);
}

test "client retries a configured transient response for an idempotent request" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    const port = listener.localPort();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, out: *?anyerror) void {
            for (0..2) |attempt| {
                var conn = lst.accept(io) catch |err| {
                    out.* = err;
                    return;
                };
                defer conn.close();

                var request: [4096]u8 = undefined;
                var used: usize = 0;
                while (std.mem.indexOf(u8, request[0..used], "\r\n\r\n") == null) {
                    if (used == request.len) {
                        out.* = error.RequestTooLarge;
                        return;
                    }
                    const n = conn.read(request[used..]) catch |err| {
                        out.* = err;
                        return;
                    };
                    if (n == 0) {
                        out.* = error.UnexpectedEof;
                        return;
                    }
                    used += n;
                }

                const response = if (attempt == 0)
                    "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                else
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                conn.writeAll(response) catch |err| {
                    out.* = err;
                    return;
                };
            }
            out.* = null;
        }
    };
    var serverResult: ?anyerror = error.NotRun;
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &serverResult });
    var joined = false;
    defer {
        listener.close(ctx.io);
        if (!joined) thread.join();
    }

    var client = Client.init(a, ctx.io, .{ .maxRetries = 1, .retryMs = 0 });
    errdefer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/retry", .{port});
    const retryStartedAt = clock.monotonicMillis(ctx.io);
    var response = try client.get(url, .{ .httpVersion = .http11, .timeoutMs = 2_000 });
    const retryElapsedMs = clock.monotonicMillis(ctx.io) - retryStartedAt;
    defer response.deinit();
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqualStrings("ok", response.body);
    // Retry-After takes precedence over a zero configured exponential delay.
    try std.testing.expect(retryElapsedMs >= 800);

    client.deinit();
    thread.join();
    joined = true;
    try std.testing.expect(serverResult == null);
}

test "retryUnsafeMethods does not replay a non-resettable request body" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var listener = try tcp.Listener.bind(ctx.io, 0);
    const port = listener.localPort();

    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io, out: *?anyerror) void {
            var conn = lst.accept(io) catch |err| {
                out.* = err;
                return;
            };
            defer conn.close();

            var request: [4096]u8 = undefined;
            var used: usize = 0;
            while (std.mem.indexOf(u8, request[0..used], "payload") == null) {
                if (used == request.len) {
                    out.* = error.RequestTooLarge;
                    return;
                }
                const n = conn.read(request[used..]) catch |err| {
                    out.* = err;
                    return;
                };
                if (n == 0) {
                    out.* = error.UnexpectedEof;
                    return;
                }
                used += n;
            }
            conn.writeAll("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") catch |err| {
                out.* = err;
                return;
            };
            out.* = null;
        }
    };
    var serverResult: ?anyerror = error.NotRun;
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{ &listener, ctx.io, &serverResult });
    var joined = false;
    defer {
        listener.close(ctx.io);
        if (!joined) thread.join();
    }

    const Producer = struct {
        fn read(ptr: *anyopaque, buf: []u8) anyerror!usize {
            const pos: *usize = @ptrCast(@alignCast(ptr));
            const body = "payload";
            if (pos.* >= body.len) return 0;
            const n = @min(buf.len, body.len - pos.*);
            @memcpy(buf[0..n], body[pos.* .. pos.* + n]);
            pos.* += n;
            return n;
        }
    };
    var bodyPosition: usize = 0;
    const bodySource: req.BodySource = .{
        .ptr = &bodyPosition,
        .readFn = Producer.read,
        .contentLength = "payload".len,
    };

    var client = Client.init(a, ctx.io, .{ .maxRetries = 1, .retryMs = 0, .retryUnsafeMethods = false });
    errdefer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/upload", .{port});
    var response = try client.post(url, .{ .body = bodySource, .httpVersion = .http11, .timeoutMs = 2_000, .retryUnsafeMethods = true });
    defer response.deinit();
    try std.testing.expectEqual(@as(u16, 503), response.status);
    try std.testing.expect(serverResult == null);

    client.deinit();
    thread.join();
    joined = true;
}

test "normalizeMethod enum and string literals" {
    try std.testing.expectEqual(Method.GET, normalizeMethod(.GET));
    try std.testing.expectEqual(Method.GET, normalizeMethod(.get));
    try std.testing.expectEqual(Method.POST, normalizeMethod(.POST));
    try std.testing.expectEqual(Method.POST, normalizeMethod(.post));
    try std.testing.expectEqual(Method.PUT, normalizeMethod(.PUT));
    try std.testing.expectEqual(Method.PUT, normalizeMethod(.put));
    try std.testing.expectEqual(Method.DELETE, normalizeMethod(.DELETE));
    try std.testing.expectEqual(Method.DELETE, normalizeMethod(.delete));
    try std.testing.expectEqual(Method.PATCH, normalizeMethod(.PATCH));
    try std.testing.expectEqual(Method.PATCH, normalizeMethod(.patch));
    try std.testing.expectEqual(Method.HEAD, normalizeMethod(.HEAD));
    try std.testing.expectEqual(Method.HEAD, normalizeMethod(.head));
    try std.testing.expectEqual(Method.OPTIONS, normalizeMethod(.OPTIONS));
    try std.testing.expectEqual(Method.OPTIONS, normalizeMethod(.options));
    try std.testing.expectEqual(Method.TRACE, normalizeMethod(.TRACE));
    try std.testing.expectEqual(Method.TRACE, normalizeMethod(.trace));
    try std.testing.expectEqual(Method.CONNECT, normalizeMethod(.CONNECT));
    try std.testing.expectEqual(Method.CONNECT, normalizeMethod(.connect));

    try std.testing.expectEqual(Method.GET, normalizeMethod("GET"));
    try std.testing.expectEqual(Method.GET, normalizeMethod("get"));
    try std.testing.expectEqual(Method.POST, normalizeMethod("post"));
}

test "early data policy method safety defaults" {
    const isMethodSafe = struct {
        fn check(method: Method, opts: req.EarlyDataOptions) bool {
            const safe = method == .GET or method == .HEAD or method == .OPTIONS;
            return opts.enabled and (safe or opts.allowUnsafeMethods);
        }
    }.check;

    // Disabled by default
    try std.testing.expect(!isMethodSafe(.GET, .{}));
    try std.testing.expect(!isMethodSafe(.POST, .{}));

    // Enabled without allowUnsafeMethods: only safe methods allowed
    const safeOnly = req.EarlyDataOptions{ .enabled = true, .allowUnsafeMethods = false };
    try std.testing.expect(isMethodSafe(.GET, safeOnly));
    try std.testing.expect(isMethodSafe(.HEAD, safeOnly));
    try std.testing.expect(isMethodSafe(.OPTIONS, safeOnly));
    try std.testing.expect(!isMethodSafe(.POST, safeOnly));
    try std.testing.expect(!isMethodSafe(.PUT, safeOnly));
    try std.testing.expect(!isMethodSafe(.PATCH, safeOnly));
    try std.testing.expect(!isMethodSafe(.DELETE, safeOnly));

    // Enabled with allowUnsafeMethods: unsafe methods permitted
    const unsafeAllowed = req.EarlyDataOptions{ .enabled = true, .allowUnsafeMethods = true };
    try std.testing.expect(isMethodSafe(.POST, unsafeAllowed));
    try std.testing.expect(isMethodSafe(.PUT, unsafeAllowed));
    try std.testing.expect(isMethodSafe(.PATCH, unsafeAllowed));
    try std.testing.expect(isMethodSafe(.DELETE, unsafeAllowed));
}

test "client get over http3 with 0-rtt early data resumes session" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const IoContext = tcp.IoContext;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();

    const quicConn = @import("../../protocols/quic/root.zig").connection;
    const quicEp = @import("../../protocols/quic/root.zig").transport;
    const quicHs = @import("../../protocols/quic/root.zig").handshake;
    const quicFrames = @import("../../protocols/quic/root.zig").frames;
    const h3conn = @import("../../protocols/http3/root.zig").connection;
    const h3frame = @import("../../protocols/http3/root.zig").frame;
    const h3qpack = @import("../../protocols/http3/root.zig").qpack;
    const sessionMod = @import("../../protocols/tls/root.zig").session;
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    const tk = sessionMod.TicketKeys{ .current = (@as([32]u8, @splat(0x77))) };
    var replayCache = sessionMod.ReplayCache.init(a, 64);
    defer replayCache.deinit();

    const Server = struct {
        ep: quicEp.Endpoint = undefined,
        pump: quicEp.Pump = .{},

        const Acc = struct {
            sid: u64 = std.math.maxInt(u64),
            buf: std.ArrayList(u8) = .empty,
            fin: bool = false,
        };

        fn onStream(c: ?*anyopaque, sid: u64, data: []const u8, fin: bool) void {
            const acc: *Acc = @ptrCast(@alignCast(c.?));
            if (acc.sid == std.math.maxInt(u64) and sid % 4 == 0) acc.sid = sid;
            if (sid != acc.sid) return;
            acc.buf.appendSlice(std.testing.allocator, data) catch return;
            if (fin) acc.fin = true;
        }

        fn sendStream(conn: *quicConn.Connection, sid: u64, bytes: []const u8, fin: bool) !void {
            const B = struct {
                var sId: u64 = 0;
                var sFin: bool = false;
                var sData: []const u8 = "";
                var cTarget: ?*quicConn.Connection = null;
                pub fn build(gpa: std.mem.Allocator, payload: *std.ArrayList(u8)) quicConn.Error!void {
                    if (cTarget) |c| {
                        while (c.takeCrypto(.application, 1200)) |chunk| {
                            quicFrames.encode(payload, gpa, .{ .crypto = .{ .offset = chunk.offset, .data = chunk.data } }) catch
                                return quicConn.Error.OutOfMemory;
                            _ = c.consumeCrypto(.application, chunk.data.len);
                        }
                    }
                    quicFrames.encode(payload, gpa, .{ .stream = .{ .id = sId, .offset = 0, .data = sData, .fin = sFin } }) catch
                        return quicConn.Error.OutOfMemory;
                }
            };
            B.cTarget = conn;
            B.sId = sid;
            B.sFin = fin;
            B.sData = bytes;
            try conn.sendFrames(.application, B.build, 0);
        }

        fn serveOne(srv: *@This(), deadlineMs: u64, tkeys: sessionMod.TicketKeys, rcache: *sessionMod.ReplayCache, deferTicket: bool) !void {
            const alloc = std.testing.allocator;
            var qconn = try quicConn.Connection.init(alloc, std.Io.Threaded.global_single_threaded.io(), .{
                .role = .server,
            });
            defer qconn.deinit();
            srv.ep.conn = qconn;
            var drv = quicHs.Handshake.init(alloc, std.Io.Threaded.global_single_threaded.io(), .{
                .role = .server,
                .certChainPem = certPem,
                .privateKeyPem = keyPem,
                .ticketKeys = if (deferTicket) null else tkeys,
                .maxEarlyData = 0xFFFFFFFF,
                .replayCache = rcache,
            });
            defer drv.deinit();
            qconn.tls = .{ .ctx = &drv, .start = quicHs.Handshake.clientStart, .onData = quicHs.Handshake.onData };
            try quicHs.serve(.{ .ep = &srv.ep, .pump = &srv.pump, .hs = &drv, .deadlineMs = deadlineMs });

            var h3 = h3conn.Connection.init(alloc, .{ .role = .server });
            defer h3.deinit();
            var acc = Acc{};
            defer acc.buf.deinit(alloc);
            qconn.cbs = .{ .ctx = &acc, .onStreamData = onStream };
            const start: u64 = @intCast(clock.millisNow(srv.ep.io));
            while (true) {
                const now: u64 = @intCast(clock.millisNow(srv.ep.io));
                if (now -| start > deadlineMs) return error.Timeout;
                try quicHs.feedPumped(.{ .ep = &srv.ep, .pump = &srv.pump, .dest = null, .quantumMs = 500, .nowMs = now });
                if (!acc.fin) continue;
                var off: usize = 0;
                const fr = try h3frame.parseFrame(acc.buf.items, &off);
                const fields = try h3.qdec.decodeSectionCounted(fr.payload, 0, null);
                defer h3.qdec.freeFields(fields);
                var path: []const u8 = "";
                for (fields) |f| {
                    if (std.mem.eql(u8, f.name, ":path")) path = f.value;
                }
                const isEarly = std.mem.eql(u8, path, "/early");
                var qenc = h3qpack.Encoder.init(alloc);
                defer qenc.deinit();
                var rs = h3conn.RequestStream{ .id = acc.sid, .allocator = alloc, .qpack = &qenc };
                const rhead = try rs.buildResponseHeaders(200, &.{});
                defer alloc.free(rhead);
                const rdata = try rs.buildData(if (isEarly) "resumed-0rtt" else "initial-1rtt");
                defer alloc.free(rdata);
                var wire = std.ArrayList(u8).empty;
                defer wire.deinit(alloc);
                if (deferTicket) {
                    drv.engine.ticketKeys = tkeys;
                    const rm = try drv.engine.deriveResumptionMaster();
                    const nst = try drv.engine.produceNewSessionTicket(rm[0..], drv.engine.selectedSuite, 86400, @intCast(@max(clock.millisNow(srv.ep.io), 0)));
                    defer alloc.free(nst);
                    _ = try qconn.queueCrypto(.application, nst);
                }
                try wire.appendSlice(alloc, rhead);
                try wire.appendSlice(alloc, rdata);
                try sendStream(qconn, acc.sid, wire.items, true);
                _ = try srv.ep.flush(null);
                return;
            }
        }

        fn run(srv: *@This(), out: *?anyerror, tkeys: sessionMod.TicketKeys, rcache: *sessionMod.ReplayCache) void {
            serveOne(srv, 15_000, tkeys, rcache, true) catch |e| {
                out.* = e;
                return;
            };
            serveOne(srv, 15_000, tkeys, rcache, false) catch |e| {
                out.* = e;
                return;
            };
            out.* = null;
        }
    };

    var placeholder = try quicConn.Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .{
        .role = .server,
    });
    defer placeholder.deinit();
    var srv = Server{};
    srv.ep = try quicEp.Endpoint.init(a, ctx.io, placeholder, .{});
    const port = srv.ep.localPort();
    defer srv.ep.deinit();
    try srv.pump.start(&srv.ep, a);
    defer srv.pump.stop();

    var result: ?anyerror = error.NotRun;
    const th = try std.Thread.spawn(.{}, Server.run, .{ &srv, &result, tk, &replayCache });

    // Pooling disabled so each get performs a fresh handshake; the
    // TLS layer verifies 0-RTT tickets across independent sessions.
    var client = Client.init(a, ctx.io, .{ .pool = .{ .maxConnections = 0 } });
    errdefer client.deinit();

    var urlBuf: [64]u8 = undefined;
    // 1. First request: full handshake, acquires session ticket
    const url1 = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/initial", .{port});
    var res1 = try client.get(url1, .{
        .httpVersion = .http3,
        .tls = .{ .verify = .caBundle, .caPem = certPem },
        .timeoutMs = 15_000,
    });
    defer res1.deinit();
    try std.testing.expectEqual(@as(u16, 200), res1.status);
    try std.testing.expectEqualStrings("initial-1rtt", res1.body);

    // Verify session was captured in client session cache
    var cached = client.session.cache("127.0.0.1", port, .{
        .alpn = "h3",
        .tls = .{ .verify = .caBundle, .caPem = certPem },
    });
    try std.testing.expect(cached != null);
    if (cached) |*c| {
        c.deinit(a);
    }

    // 2. Second request: resumes session with early data enabled
    const url2 = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/early", .{port});
    var res2 = try client.get(url2, .{
        .httpVersion = .http3,
        .tls = .{ .verify = .caBundle, .caPem = certPem },
        .earlyData = .{ .enabled = true },
        .timeoutMs = 15_000,
    });
    defer res2.deinit();
    try std.testing.expectEqual(@as(u16, 200), res2.status);
    try std.testing.expectEqualStrings("resumed-0rtt", res2.body);

    client.deinit();
    th.join();
    try std.testing.expect(result == null);
}

test "RequestBuilder fluent API constructs and validates request" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var client = Client.init(a, io, .{});
    defer client.deinit();

    var builder = client.builder(.POST, "http://127.0.0.1:8080/test");
    defer builder.deinit();

    _ = try builder.header("X-Custom-Header", "Value123");
    _ = try builder.query("page", "2");
    _ = builder.timeoutMs(5000);
    _ = builder.bearerAuth("my-test-token");
    _ = try builder.json(.{ .user = "Alice", .active = true });

    try std.testing.expectEqual(Method.POST, builder.method);
    try std.testing.expectEqualStrings("http://127.0.0.1:8080/test", builder.url);
    try std.testing.expectEqual(@as(usize, 2), builder.headersList.items.len);
    try std.testing.expectEqualStrings("X-Custom-Header", builder.headersList.items[0].name);
    try std.testing.expectEqualStrings("Value123", builder.headersList.items[0].value);
    try std.testing.expectEqualStrings("content-type", builder.headersList.items[1].name);
    try std.testing.expectEqualStrings("application/json", builder.headersList.items[1].value);
    try std.testing.expectEqual(@as(usize, 1), builder.queryList.items.len);
    try std.testing.expectEqualStrings("page", builder.queryList.items[0].name);
    try std.testing.expectEqualStrings("2", builder.queryList.items[0].value);
    try std.testing.expectEqual(@as(?u64, 5000), builder.timeoutMsValue);
    try std.testing.expectEqualStrings("my-test-token", builder.bearerAuthValue.?);
    try std.testing.expect(std.mem.indexOf(u8, builder.bodyBytes.?, "\"user\":\"Alice\"") != null);
}

fn releaseAcceptor(l: *tcp.Listener, io: std.Io) void {
    if (tcp.connect(io, "127.0.0.1", l.localPort())) |s| {
        var waker = s;
        waker.close();
    } else |_| {}
}

test "Client request with bodySource streaming upload" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    var listener = try tcp.Listener.bind(io, 0);
    defer listener.close(io);

    const Capture = struct {
        bytes: [2048]u8 = undefined,
        len: usize = 0,
    };
    const RawServer = struct {
        fn run(listenerPtr: *tcp.Listener, capture: *Capture, s_io: std.Io) void {
            var conn = listenerPtr.accept(s_io) catch return;
            defer conn.close();
            conn.setReadTimeoutMs(3000);
            while (capture.len < capture.bytes.len) {
                const n = conn.read(capture.bytes[capture.len..]) catch return;
                if (n == 0) break;
                capture.len += n;
                if (std.mem.indexOf(u8, capture.bytes[0..capture.len], "client-streamed-payload") != null) break;
            }
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nSUCCESS") catch {};
        }
    };

    var capture = Capture{};
    const thread = try std.Thread.spawn(.{}, RawServer.run, .{ &listener, &capture, io });
    defer {
        releaseAcceptor(&listener, io);
        thread.join();
    }

    var client = Client.init(a, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/stream-test", .{listener.localPort()});

    var sr = SliceReader.init("client-streamed-payload");
    var res = try client.post(url, .{
        .body = sr.source(),
        .contentType = "text/plain",
    });
    defer res.deinit();

    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("SUCCESS", res.body);
    const reqStr = capture.bytes[0..capture.len];
    try std.testing.expect(std.mem.startsWith(u8, reqStr, "POST /stream-test HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, reqStr, "Content-Type: text/plain") != null);
    try std.testing.expect(std.mem.indexOf(u8, reqStr, "client-streamed-payload") != null);
}

test "Client HTTP method conveniences and generic method request" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    var listener = try tcp.Listener.bind(io, 0);
    const port = listener.localPort();

    const WireCapture = struct {
        method: [16]u8 = undefined,
        methodLen: usize = 0,
        path: [128]u8 = undefined,
        pathLen: usize = 0,
        body: [512]u8 = undefined,
        bodyLen: usize = 0,
        isJson: bool = false,

        fn methodSlice(self: *const @This()) []const u8 {
            return self.method[0..self.methodLen];
        }
        fn pathSlice(self: *const @This()) []const u8 {
            return self.path[0..self.pathLen];
        }
        fn bodySlice(self: *const @This()) []const u8 {
            return self.body[0..self.bodyLen];
        }
    };

    var captures: [11]WireCapture = undefined;
    for (&captures) |*c| c.* = .{};

    const MockServer = struct {
        fn run(l: *tcp.Listener, caps: []WireCapture, s_io: std.Io) void {
            for (0..caps.len) |i| {
                var conn = l.accept(s_io) catch return;
                defer conn.close();
                conn.setReadTimeoutMs(5000);

                var rawBuf: [2048]u8 = undefined;
                var totalRead: usize = 0;
                while (totalRead < rawBuf.len) {
                    const n = conn.read(rawBuf[totalRead..]) catch break;
                    if (n == 0) break;
                    totalRead += n;
                    if (std.mem.indexOf(u8, rawBuf[0..totalRead], "\r\n\r\n")) |hdrEnd| {
                        var contentLength: usize = 0;
                        const hdrSlice = rawBuf[0..hdrEnd];
                        if (std.mem.indexOf(u8, hdrSlice, "Content-Length: ") orelse std.mem.indexOf(u8, hdrSlice, "content-length: ")) |clIdx| {
                            const valStart = clIdx + 16;
                            const lineEnd = std.mem.indexOf(u8, hdrSlice[valStart..], "\r\n") orelse (hdrSlice.len - valStart);
                            contentLength = std.fmt.parseInt(usize, std.mem.trim(u8, hdrSlice[valStart .. valStart + lineEnd], " \t"), 10) catch 0;
                        }
                        const bodyStart = hdrEnd + 4;
                        const bodyRead = totalRead - bodyStart;
                        if (bodyRead < contentLength) {
                            const needed = contentLength - bodyRead;
                            var extraRead: usize = 0;
                            while (extraRead < needed and totalRead < rawBuf.len) {
                                const extra = conn.read(rawBuf[totalRead..]) catch break;
                                if (extra == 0) break;
                                totalRead += extra;
                                extraRead += extra;
                            }
                        }
                        break;
                    }
                }

                if (totalRead == 0) continue;
                var cap = &caps[i];
                const reqLineEnd = std.mem.indexOf(u8, rawBuf[0..totalRead], "\r\n") orelse continue;
                var it = std.mem.splitScalar(u8, rawBuf[0..reqLineEnd], ' ');
                if (it.next()) |m| {
                    const mlen = @min(m.len, cap.method.len);
                    @memcpy(cap.method[0..mlen], m[0..mlen]);
                    cap.methodLen = mlen;
                }
                if (it.next()) |p| {
                    const plen = @min(p.len, cap.path.len);
                    @memcpy(cap.path[0..plen], p[0..plen]);
                    cap.pathLen = plen;
                }
                if (std.mem.indexOf(u8, rawBuf[0..totalRead], "\r\n\r\n")) |hdrEnd| {
                    if (std.mem.indexOf(u8, rawBuf[0..hdrEnd], "application/json") != null) cap.isJson = true;
                    const bodyStart = hdrEnd + 4;
                    if (bodyStart < totalRead) {
                        const bslice = rawBuf[bodyStart..totalRead];
                        const blen = @min(bslice.len, cap.body.len);
                        @memcpy(cap.body[0..blen], bslice[0..blen]);
                        cap.bodyLen = blen;
                    }
                }
                conn.writeAll("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}") catch {};
            }
        }
    };

    const thread = try std.Thread.spawn(.{}, MockServer.run, .{ &listener, &captures, io });
    defer {
        releaseAcceptor(&listener, io);
        thread.join();
        listener.close(io);
    }

    var client = Client.init(a, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;

    // 1. GET
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/get", .{port});
        var res = try client.get(url, .{});
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    // 2. HEAD
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/head", .{port});
        var res = try client.head(url, .{});
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    // 3. POST
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/post", .{port});
        var res = try client.post(url, .{ .body = "post-content" });
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    // 4. POST JSON
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/post-json", .{port});
        var res = try client.post(url, .{ .json = .{ .user = "Alice", .role = "admin" } });
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    // 5. PUT
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/put", .{port});
        var res = try client.put(url, .{ .body = "put-content" });
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    // 6. PATCH
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/patch", .{port});
        var res = try client.patch(url, .{ .body = "patch-content" });
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    // 7. DELETE
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/delete", .{port});
        var res = try client.delete(url, .{});
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    // 8. OPTIONS
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/options", .{port});
        var res = try client.options(url, .{});
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    // 9. TRACE
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/trace", .{port});
        var res = try client.request(url, .{ .method = .TRACE });
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    // 10. Generic request()
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/generic", .{port});
        var res = try client.request(url, .{ .method = .GET });
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    // 11. fetch() with explicit method
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/fetch", .{port});
        var res = try client.fetch(url, .{ .method = .POST, .body = "fetch-payload" });
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }

    try std.testing.expectEqualStrings("GET", captures[0].methodSlice());
    try std.testing.expectEqualStrings("/get", captures[0].pathSlice());
    try std.testing.expectEqualStrings("HEAD", captures[1].methodSlice());
    try std.testing.expectEqualStrings("/head", captures[1].pathSlice());
    try std.testing.expectEqualStrings("POST", captures[2].methodSlice());
    try std.testing.expectEqualStrings("/post", captures[2].pathSlice());
    try std.testing.expectEqualStrings("post-content", captures[2].bodySlice());
    try std.testing.expectEqualStrings("POST", captures[3].methodSlice());
    try std.testing.expectEqualStrings("/post-json", captures[3].pathSlice());
    try std.testing.expect(captures[3].isJson);
    try std.testing.expect(std.mem.indexOf(u8, captures[3].bodySlice(), "\"user\":\"Alice\"") != null);
    try std.testing.expectEqualStrings("PUT", captures[4].methodSlice());
    try std.testing.expectEqualStrings("/put", captures[4].pathSlice());
    try std.testing.expectEqualStrings("PATCH", captures[5].methodSlice());
    try std.testing.expectEqualStrings("/patch", captures[5].pathSlice());
    try std.testing.expectEqualStrings("DELETE", captures[6].methodSlice());
    try std.testing.expectEqualStrings("/delete", captures[6].pathSlice());
    try std.testing.expectEqualStrings("OPTIONS", captures[7].methodSlice());
    try std.testing.expectEqualStrings("/options", captures[7].pathSlice());
    try std.testing.expectEqualStrings("TRACE", captures[8].methodSlice());
    try std.testing.expectEqualStrings("/trace", captures[8].pathSlice());
    try std.testing.expectEqualStrings("GET", captures[9].methodSlice());
    try std.testing.expectEqualStrings("/generic", captures[9].pathSlice());
    try std.testing.expectEqualStrings("POST", captures[10].methodSlice());
    try std.testing.expectEqualStrings("/fetch", captures[10].pathSlice());
    try std.testing.expectEqualStrings("fetch-payload", captures[10].bodySlice());
}

test "RequestBuilder send() and form payloads" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    var listener = try tcp.Listener.bind(io, 0);
    const port = listener.localPort();

    const Server = struct {
        fn run(l: *tcp.Listener, s_io: std.Io) void {
            for (0..2) |_| {
                var conn = l.accept(s_io) catch return;
                defer conn.close();
                conn.setReadTimeoutMs(3000);
                var buf: [1024]u8 = undefined;
                _ = conn.read(&buf) catch return;
                conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK") catch {};
            }
        }
    };

    const thread = try std.Thread.spawn(.{}, Server.run, .{ &listener, io });
    defer {
        releaseAcceptor(&listener, io);
        thread.join();
        listener.close(io);
    }

    var client = Client.init(a, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/b-json", .{port});
        var b = client.builder(.POST, url);
        defer b.deinit();
        _ = try b.header("X-Custom", "active");
        _ = try b.query("filter", "all");
        _ = b.timeoutMs(3000);
        _ = b.bearerAuth("token-xyz");
        _ = try b.json(.{ .search = "zig" });
        var res = try b.send();
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
    {
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/b-form", .{port});
        var b = client.builder(.POST, url);
        defer b.deinit();
        _ = try b.form("username=user&password=password123");
        var res = try b.send();
        defer res.deinit();
        try std.testing.expectEqual(@as(u16, 200), res.status);
    }
}

test "Response inspection and JSON parsing" {
    const a = std.testing.allocator;

    const StatusResponse = struct {
        status: []const u8,
    };

    const hdrs = try a.alloc(req.Header, 1);
    hdrs[0] = .{
        .name = try a.dupe(u8, "content-type"),
        .value = try a.dupe(u8, "application/json"),
    };
    const bodyBytes = try a.dupe(u8, "{\"status\":\"ok\"}");

    var resp = Response{
        .allocator = a,
        .status = 200,
        .version = .http11,
        .headers = hdrs,
        .body = bodyBytes,
    };
    defer resp.deinit();

    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expect(resp.isSuccess());
    try std.testing.expect(!resp.isClientError());
    try std.testing.expect(!resp.isServerError());
    try std.testing.expectEqualStrings("application/json", resp.contentType());
    try std.testing.expectEqualStrings("application/json", resp.header("content-type").?);

    const parsed = try resp.json(StatusResponse);
    try std.testing.expectEqualStrings("ok", parsed.status);
}

test "Client requestStream with BodySource streaming upload" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    var listener = try tcp.Listener.bind(io, 0);
    const port = listener.localPort();

    const StreamServer = struct {
        fn run(l: *tcp.Listener, s_io: std.Io) void {
            var conn = l.accept(s_io) catch return;
            defer conn.close();
            conn.setReadTimeoutMs(3000);

            var buf: [1024]u8 = undefined;
            var total: usize = 0;
            while (total < buf.len) {
                const n = conn.read(buf[total..]) catch return;
                if (n == 0) break;
                total += n;
                if (std.mem.indexOf(u8, buf[0..total], "streamed-data-payload") != null) break;
            }

            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nstream-reply") catch {};
        }
    };

    const thread = try std.Thread.spawn(.{}, StreamServer.run, .{ &listener, io });
    defer {
        releaseAcceptor(&listener, io);
        thread.join();
        listener.close(io);
    }

    var client = Client.init(a, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/stream-facade", .{port});

    var reader = SliceReader.init("streamed-data-payload");
    var res = try client.requestStream(url, .{
        .method = .POST,
        .body = reader.source(),
    });
    defer res.deinit();

    try std.testing.expectEqual(@as(u16, 200), res.status);
    var replyBuf: [64]u8 = undefined;
    const n = try res.body.read(&replyBuf);
    try std.testing.expectEqualStrings("stream-reply", replyBuf[0..n]);
}

test "Client request cancellation option aborts cooperatively" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    var client = Client.init(a, io, .{});
    defer client.deinit();

    var cancel = std.atomic.Value(bool).init(true);

    const err = client.get("http://127.0.0.1:9999/test-cancel", .{
        .cancel = &cancel,
    });
    try std.testing.expectError(req.Error.Cancelled, err);
}

test "Client multipart upload with single file struct and mime detection" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    var listener = try tcp.Listener.bind(io, 0);
    const port = listener.localPort();

    const Server = struct {
        fn run(l: *tcp.Listener, s_io: std.Io) void {
            var conn = l.accept(s_io) catch return;
            defer conn.close();

            var buf: [2048]u8 = undefined;
            var total: usize = 0;
            while (total < buf.len) {
                const n = conn.read(buf[total..]) catch return;
                if (n == 0) break;
                total += n;
                if (std.mem.indexOf(u8, buf[0..total], "hello world content") != null) break;
            }

            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK") catch {};
        }
    };

    const thread = try std.Thread.spawn(.{}, Server.run, .{ &listener, io });
    defer {
        releaseAcceptor(&listener, io);
        thread.join();
        listener.close(io);
    }

    var client = Client.init(a, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/upload-single", .{port});

    var resp = try client.post(url, .{
        .multipart = .{
            .name = "upload",
            .filename = "report.json",
            .data = "hello world content",
        },
    });
    defer resp.deinit();
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("OK", resp.body);
}

test "client request option names are validated at compile time" {
    try std.testing.expect(@hasField(RequestOptions, "method"));
    try std.testing.expect(@hasField(RequestOptions, "json"));
    try std.testing.expect(@hasField(RequestOptions, "multipart"));
    try std.testing.expect(@hasField(RequestOptions, "cancel"));
    try std.testing.expect(!@hasField(RequestOptions, "timeOutMs"));
    try std.testing.expect(!@hasField(RequestOptions, "cancelFlag"));
}

test "client RFC 9111 HTTP cache serves fresh, revalidates 304, and invalidates on POST" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var listener = try tcp.Listener.bind(ctx.io, 0);
    const port = listener.localPort();

    const State = struct {
        hits: std.atomic.Value(usize) = .init(0),
        sawIfNoneMatch: std.atomic.Value(bool) = .init(false),
    };
    var state = State{};

    const Server = struct {
        fn run(l: *tcp.Listener, io: std.Io, st: *State) void {
            while (true) {
                var conn = l.accept(io) catch return;
                defer conn.close();
                conn.setReadTimeoutMs(3000);
                var buf: [4096]u8 = undefined;
                const n = conn.read(&buf) catch return;
                if (n == 0) return;
                const reqText = buf[0..n];
                if (std.mem.startsWith(u8, reqText, "POST ")) {
                    _ = st.hits.fetchAdd(1, .monotonic);
                    conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nupdated") catch return;
                    continue;
                }
                const hit = st.hits.fetchAdd(1, .monotonic) + 1;
                if (std.mem.indexOf(u8, reqText, "/reval") != null) {
                    if (std.mem.indexOf(u8, reqText, "If-None-Match: \"v1\"") != null) {
                        st.sawIfNoneMatch.store(true, .release);
                        conn.writeAll("HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=60\r\nConnection: close\r\n\r\n") catch return;
                    } else {
                        conn.writeAll("HTTP/1.1 200 OK\r\nCache-Control: no-cache\r\nETag: \"v1\"\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello") catch return;
                    }
                    continue;
                }
                if (hit == 1) {
                    conn.writeAll("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfirst") catch return;
                } else {
                    conn.writeAll("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecond") catch return;
                }
            }
        }
    };

    const th = try std.Thread.spawn(.{}, Server.run, .{ &listener, ctx.io, &state });
    defer {
        releaseAcceptor(&listener, ctx.io);
        th.join();
        listener.close(ctx.io);
    }

    var client = Client.init(a, ctx.io, .{ .cache = .{ .enabled = true } });
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/item", .{port});

    var r1 = try client.get(url, .{});
    defer r1.deinit();
    try std.testing.expectEqualStrings("first", r1.body);
    try std.testing.expectEqual(@as(usize, 1), state.hits.load(.acquire));

    // Served from cache -> no second network request
    var r2 = try client.get(url, .{});
    defer r2.deinit();
    try std.testing.expectEqualStrings("first", r2.body);
    try std.testing.expectEqual(@as(usize, 1), state.hits.load(.acquire));

    // Unsafe POST invalidates the cached GET entry
    var rPost = try client.post(url, .{ .text = "x" });
    defer rPost.deinit();
    try std.testing.expectEqualStrings("updated", rPost.body);
    try std.testing.expectEqual(@as(usize, 2), state.hits.load(.acquire));

    // Next GET hits server again
    var r3 = try client.get(url, .{});
    defer r3.deinit();
    try std.testing.expectEqualStrings("second", r3.body);
    try std.testing.expectEqual(@as(usize, 3), state.hits.load(.acquire));

    // Revalidation: no-cache + ETag -> If-None-Match -> 304 -> refreshed 200
    var revalBuf: [64]u8 = undefined;
    const revalUrl = try std.fmt.bufPrint(&revalBuf, "http://127.0.0.1:{d}/reval", .{port});
    var rv1 = try client.get(revalUrl, .{});
    defer rv1.deinit();
    try std.testing.expectEqualStrings("hello", rv1.body);
    var rv2 = try client.get(revalUrl, .{});
    defer rv2.deinit();
    try std.testing.expectEqual(@as(u16, 200), rv2.status);
    try std.testing.expectEqualStrings("hello", rv2.body);
    try std.testing.expect(state.sawIfNoneMatch.load(.acquire));
}

test "client automatic CookieJar stores Set-Cookie and sends Cookie" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var listener = try tcp.Listener.bind(ctx.io, 0);
    const port = listener.localPort();

    var sawCookie = std.atomic.Value(bool).init(false);
    const Server = struct {
        fn run(l: *tcp.Listener, io: std.Io, flag: *std.atomic.Value(bool)) void {
            var i: usize = 0;
            while (i < 2) : (i += 1) {
                var conn = l.accept(io) catch return;
                defer conn.close();
                conn.setReadTimeoutMs(3000);
                var buf: [4096]u8 = undefined;
                const n = conn.read(&buf) catch return;
                if (n == 0) return;
                if (i == 0) {
                    conn.writeAll("HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz; Path=/\r\nContent-Length: 3\r\nConnection: close\r\n\r\none") catch return;
                } else {
                    if (std.mem.indexOf(u8, buf[0..n], "Cookie: sid=xyz") != null) {
                        flag.store(true, .release);
                    }
                    conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntwo") catch return;
                }
            }
        }
    };

    const th = try std.Thread.spawn(.{}, Server.run, .{ &listener, ctx.io, &sawCookie });
    defer {
        releaseAcceptor(&listener, ctx.io);
        th.join();
        listener.close(ctx.io);
    }

    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/login", .{port});

    var r1 = try client.get(url, .{});
    defer r1.deinit();
    var r2 = try client.get(url, .{});
    defer r2.deinit();
    try std.testing.expect(sawCookie.load(.acquire));
}

test "client pools and reuses TLS HTTP/1.1 keep-alive connections" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const serverMod = @import("../../server/http/root.zig");
    const routerMod = @import("../../web/http/router/root.zig").router;
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    var srv = try serverMod.Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .keepAlive = true,
        .tls = .{
            .certificatePem = certPem,
            .privateKeyPem = keyPem,
        },
        .protocols = .{ .http11 = true, .http2 = false, .http3 = false },
    });
    defer srv.deinit();

    const Handler = struct {
        fn ok(c: *routerMod.Context) anyerror!routerMod.Response {
            _ = c;
            return routerMod.Response.text("tls-pooled");
        }
    };
    try srv.get("/tls-pool", Handler.ok);

    const th = try srv.start();
    defer {
        srv.requestShutdown();
        th.join();
    }

    var wait: usize = 0;
    while (srv.localPort() == 0 and wait < 200) : (wait += 1) {
        clock.sleepMillis(ctx.io, 5);
    }
    const port = srv.localPort();
    try std.testing.expect(port != 0);

    var client = Client.init(a, ctx.io, .{
        .tls = .{ .verify = .caBundle, .caPem = certPem },
    });
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "https://127.0.0.1:{d}/tls-pool", .{port});

    var r1 = try client.get(url, .{});
    defer r1.deinit();
    try std.testing.expectEqual(@as(u16, 200), r1.status);
    try std.testing.expectEqualStrings("tls-pooled", r1.body);
    try std.testing.expectEqual(@as(usize, 1), client.pool.parkedCount());

    var r2 = try client.get(url, .{});
    defer r2.deinit();
    try std.testing.expectEqual(@as(u16, 200), r2.status);
    try std.testing.expectEqualStrings("tls-pooled", r2.body);
    try std.testing.expectEqual(@as(u64, 1), client.pool.statsSnapshot().hits);
}

test "Client.queryDoh resolves A records via RFC 8484 POST and GET" {
    if (builtin.single_threaded) return;
    const serverMod = @import("../../server/http/core.zig");
    const routerMod = @import("../../web/http/router/root.zig").router;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const DohHandler = struct {
        fn buildAnswer(alloc: Allocator, queryWire: []const u8) ![]u8 {
            if (queryWire.len < dnsResolver.HEADER_SIZE) return error.Truncated;
            var out = std.ArrayList(u8).empty;
            errdefer out.deinit(alloc);
            try out.appendSlice(alloc, queryWire);
            out.items[2] = 0x81;
            out.items[3] = 0x80;
            out.items[6] = 0x00;
            out.items[7] = 0x01; // ancount = 1
            // Pointer to offset 12, A/IN, TTL 60, 4-byte IPv4 93.184.216.34.
            try out.appendSlice(alloc, &.{ 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34 });
            return out.toOwnedSlice(alloc);
        }

        fn postHandler(c: *routerMod.Context) anyerror!routerMod.Response {
            return .{
                .status = 200,
                .contentType = dnsResolver.DOH_MEDIA_TYPE,
                .body = try buildAnswer(c.allocator, c.body),
            };
        }

        fn getHandler(c: *routerMod.Context) anyerror!routerMod.Response {
            const dnsParam = c.queryParam("dns") orelse return .{ .status = 400, .body = "missing dns" };
            const rawQuery = try dnsResolver.decodeDohParam(c.allocator, dnsParam);
            return .{
                .status = 200,
                .contentType = dnsResolver.DOH_MEDIA_TYPE,
                .body = try buildAnswer(c.allocator, rawQuery),
            };
        }
    };

    var srv = try serverMod.Server.init(a, ctx.io, .{ .host = "127.0.0.1", .port = 0, .keepAlive = true });
    defer srv.deinit();
    try srv.post("/dns-query", DohHandler.postHandler);
    try srv.get("/dns-query", DohHandler.getHandler);
    const th = try std.Thread.spawn(.{}, serverMod.Server.serve, .{&srv});
    defer {
        srv.stop();
        th.join();
    }

    var endpointBuf: [64]u8 = undefined;
    const endpoint = try std.fmt.bufPrint(&endpointBuf, "http://127.0.0.1:{d}/dns-query", .{srv.localPort()});
    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();

    // RFC 8484 POST
    var rPost = try client.queryDoh("example.com", .a, .{ .endpoint = endpoint });
    defer rPost.deinit();
    try std.testing.expectEqual(@as(usize, 1), rPost.answers.len);
    try std.testing.expectEqual([4]u8{ 93, 184, 216, 34 }, rPost.answers[0].addrBytes[0..4].*);

    // RFC 8484 GET ?dns=...
    var rGet = try client.queryDoh("example.com", .a, .{ .endpoint = endpoint, .useGet = true });
    defer rGet.deinit();
    try std.testing.expectEqual(@as(usize, 1), rGet.answers.len);
    try std.testing.expectEqual([4]u8{ 93, 184, 216, 34 }, rGet.answers[0].addrBytes[0..4].*);
}

test "Client tunnels HTTP request through 2-hop proxyChain end to end" {
    if (builtin.single_threaded) return;
    const serverMod = @import("../../server/http/core.zig");
    const routerMod = @import("../../web/http/router/root.zig").router;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var origin = try serverMod.Server.init(a, ctx.io, .{ .host = "127.0.0.1", .port = 0 });
    defer origin.deinit();
    try origin.get("/chained", struct {
        fn h(_: *routerMod.Context) anyerror!routerMod.Response {
            return .{ .status = 200, .body = "through-2-hops", .contentType = "text/plain" };
        }
    }.h);
    const originThread = try std.Thread.spawn(.{}, serverMod.Server.serve, .{&origin});
    defer {
        origin.stop();
        originThread.join();
    }

    const ConnectProxy = struct {
        listener: tcp.Listener,
        io: std.Io,
        hopsHandled: std.atomic.Value(usize) = .init(0),

        fn serveOne(self: *@This()) void {
            var incoming = self.listener.accept(self.io) catch return;
            defer incoming.close();
            var buf: [512]u8 = undefined;
            var len: usize = 0;
            while (len < buf.len) {
                const n = incoming.read(buf[len..]) catch return;
                if (n == 0) return;
                len += n;
                if (std.mem.indexOf(u8, buf[0..len], "\r\n\r\n") != null) break;
            }
            const firstSpace = std.mem.indexOfScalar(u8, buf[0..len], ' ') orelse return;
            const rest = buf[firstSpace + 1 .. len];
            const secondSpace = std.mem.indexOfScalar(u8, rest, ' ') orelse return;
            const authority = rest[0..secondSpace];
            const colon = std.mem.lastIndexOfScalar(u8, authority, ':') orelse return;
            const dstHost = authority[0..colon];
            const dstPort = std.fmt.parseInt(u16, authority[colon + 1 ..], 10) catch return;

            var dstAddr = addressMod.Address.parseIp(dstHost) catch return;
            dstAddr.port = dstPort;
            var upstream = tcp.connectAddress(self.io, &dstAddr) catch return;
            defer upstream.close();

            incoming.writeAll("HTTP/1.1 200 Connection Established\r\n\r\n") catch return;
            _ = self.hopsHandled.fetchAdd(1, .acq_rel);

            const Pump = struct {
                src: *tcp.Socket,
                dst: *tcp.Socket,
                fn run(p: @This()) void {
                    var pbuf: [2048]u8 = undefined;
                    while (true) {
                        const n = p.src.read(&pbuf) catch break;
                        if (n == 0) break;
                        p.dst.writeAll(pbuf[0..n]) catch break;
                    }
                    p.dst.shutdownWriteOnly();
                }
            };
            const up = std.Thread.spawn(.{}, Pump.run, .{Pump{ .src = &incoming, .dst = &upstream }}) catch return;
            Pump.run(.{ .src = &upstream, .dst = &incoming });
            up.join();
        }
    };

    var p1 = ConnectProxy{ .listener = try tcp.Listener.bind(ctx.io, 0), .io = ctx.io };
    defer p1.listener.close(ctx.io);
    var p2 = ConnectProxy{ .listener = try tcp.Listener.bind(ctx.io, 0), .io = ctx.io };
    defer p2.listener.close(ctx.io);

    const t1 = try std.Thread.spawn(.{}, ConnectProxy.serveOne, .{&p1});
    const t2 = try std.Thread.spawn(.{}, ConnectProxy.serveOne, .{&p2});

    var p1UrlBuf: [64]u8 = undefined;
    var p2UrlBuf: [64]u8 = undefined;
    var origUrlBuf: [64]u8 = undefined;
    const p1Url = try std.fmt.bufPrint(&p1UrlBuf, "http://127.0.0.1:{d}", .{p1.listener.localPort()});
    const p2Url = try std.fmt.bufPrint(&p2UrlBuf, "http://127.0.0.1:{d}", .{p2.listener.localPort()});
    const origUrl = try std.fmt.bufPrint(&origUrlBuf, "http://127.0.0.1:{d}/chained", .{origin.localPort()});

    var client = Client.init(a, ctx.io, .{});
    defer client.deinit();

    var res = try client.get(origUrl, .{ .proxyChain = &.{ p1Url, p2Url }, .timeoutMs = 5_000 });
    defer res.deinit();
    t1.join();
    t2.join();

    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("through-2-hops", res.body);
    try std.testing.expectEqual(@as(usize, 1), p1.hopsHandled.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), p2.hopsHandled.load(.acquire));
}

/// Flat module entry point: `httpx.Client.init(allocator, io, .{})`.
pub fn init(allocator: Allocator, io: std.Io, config: Config) Client {
    return Client.init(allocator, io, config);
}
