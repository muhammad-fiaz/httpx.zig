//! Production metrics registry: atomics, latency histograms, and Prometheus text exposition.

const std = @import("std");
pub const snapshotMod = @import("snapshot.zig");
pub const MetricsSnapshot = snapshotMod.MetricsSnapshot;
pub const ServerSnapshot = snapshotMod.ServerSnapshot;
pub const ClientSnapshot = snapshotMod.ClientSnapshot;
pub const errorRate = snapshotMod.errorRate;
pub const averageLatencySeconds = snapshotMod.averageLatencySeconds;
pub const averageLatencyMs = snapshotMod.averageLatencyMs;
pub const serverErrorRate = snapshotMod.serverErrorRate;
pub const requestsPerSecond = snapshotMod.requestsPerSecond;
pub const LATENCY_BUCKET_COUNT = snapshotMod.LATENCY_BUCKET_COUNT;

/// Standard Prometheus latency bucket thresholds in seconds.
pub const LATENCY_BUCKETS = [LATENCY_BUCKET_COUNT]f64{
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
};

/// Integer nanosecond thresholds matching `LATENCY_BUCKETS` (avoids float
/// conversion on the per-request hot path).
pub const LATENCY_BUCKETS_NS = [LATENCY_BUCKET_COUNT]u64{
    5_000_000,
    10_000_000,
    25_000_000,
    50_000_000,
    100_000_000,
    250_000_000,
    500_000_000,
    1_000_000_000,
    2_500_000_000,
    5_000_000_000,
    10_000_000_000,
};

/// String representations for standard Prometheus `le` bucket labels.
pub const LATENCY_BUCKET_LABELS = [LATENCY_BUCKET_COUNT][]const u8{
    "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10",
};

/// Monotonically increasing atomic counter.
pub const Counter = struct {
    /// Current atomic value.
    val: std.atomic.Value(usize) = .init(0),

    /// Creates a new `Counter` from `initial`.
    pub fn init(initial: u64) Counter {
        return .{ .val = .init(@intCast(initial)) };
    }

    /// Increments the counter by one.
    pub fn inc(self: *Counter) void {
        _ = self.val.fetchAdd(1, .monotonic);
    }

    /// Adds `n` to the counter.
    pub fn add(self: *Counter, n: u64) void {
        _ = self.val.fetchAdd(@intCast(n), .monotonic);
    }

    /// Returns the current counter value.
    pub fn get(self: *const Counter) u64 {
        return @intCast(self.val.load(.monotonic));
    }

    /// Loads the value with the requested atomic ordering.
    pub fn load(self: *const Counter, comptime ordering: std.builtin.AtomicOrder) u64 {
        return @intCast(self.val.load(ordering));
    }

    /// Atomically adds a value and returns the previous value.
    pub fn fetchAdd(self: *Counter, val: u64, comptime ordering: std.builtin.AtomicOrder) u64 {
        return @intCast(self.val.fetchAdd(@intCast(val), ordering));
    }

    /// Sets the counter to zero.
    pub fn reset(self: *Counter) void {
        self.val.store(0, .monotonic);
    }
};

/// Underflow-safe atomic gauge.
pub const Gauge = struct {
    /// Current atomic value.
    val: std.atomic.Value(usize) = .init(0),

    /// Creates a new `Gauge` from `initial`.
    pub fn init(initial: u64) Gauge {
        return .{ .val = .init(@intCast(initial)) };
    }

    /// Increments the counter by one.
    pub fn inc(self: *Gauge) void {
        _ = self.val.fetchAdd(1, .monotonic);
    }

    /// Decrements the gauge by one without underflow.
    pub fn dec(self: *Gauge) void {
        while (true) {
            const current = self.val.load(.monotonic);
            if (current == 0) break;
            if (self.val.cmpxchgWeak(current, current - 1, .monotonic, .monotonic) == null) break;
        }
    }

    /// Decrements a gauge whose increments and decrements are strictly paired
    /// (e.g. `recordRequest`/`recordResponse`, `connectionOpened`/`connectionClosed`),
    /// avoiding a `cmpxchgWeak` retry loop under concurrent load.
    pub fn decPaired(self: *Gauge) void {
        _ = self.val.fetchSub(1, .monotonic);
    }

    /// Adds `n` to the gauge.
    pub fn add(self: *Gauge, n: u64) void {
        _ = self.val.fetchAdd(@intCast(n), .monotonic);
    }

    /// Subtracts a value without underflow.
    pub fn sub(self: *Gauge, n: u64) void {
        while (true) {
            const current = self.val.load(.monotonic);
            const decBy: usize = @intCast(n);
            const next = if (current >= decBy) current - decBy else 0;
            if (self.val.cmpxchgWeak(current, next, .monotonic, .monotonic) == null) break;
        }
    }

    /// Stores `n` as the gauge value.
    pub fn set(self: *Gauge, n: u64) void {
        self.val.store(@intCast(n), .monotonic);
    }

    /// Stores the value with the requested atomic ordering.
    pub fn store(self: *Gauge, val: u64, comptime ordering: std.builtin.AtomicOrder) void {
        self.val.store(@intCast(val), ordering);
    }

    /// Returns the current gauge value.
    pub fn get(self: *const Gauge) u64 {
        return @intCast(self.val.load(.monotonic));
    }

    /// Loads the value with the requested atomic ordering.
    pub fn load(self: *const Gauge, comptime ordering: std.builtin.AtomicOrder) u64 {
        return @intCast(self.val.load(ordering));
    }

    /// Atomically adds a value and returns the previous value.
    pub fn fetchAdd(self: *Gauge, val: u64, comptime ordering: std.builtin.AtomicOrder) u64 {
        return @intCast(self.val.fetchAdd(@intCast(val), ordering));
    }

    /// Atomically subtracts a value and returns the previous value.
    pub fn fetchSub(self: *Gauge, val: u64, comptime ordering: std.builtin.AtomicOrder) u64 {
        _ = ordering;
        while (true) {
            const current = self.val.load(.monotonic);
            const decBy: usize = @intCast(val);
            const next = if (current >= decBy) current - decBy else 0;
            if (self.val.cmpxchgWeak(current, next, .monotonic, .monotonic) == null) return @intCast(current);
        }
    }

    /// Sets the gauge to zero.
    pub fn reset(self: *Gauge) void {
        self.val.store(0, .monotonic);
    }
};

/// Thread-safe cumulative histogram for request latency distribution.
pub const Histogram = struct {
    /// Rate-limit buckets or histogram buckets.
    buckets: [LATENCY_BUCKET_COUNT]Counter = (@as([LATENCY_BUCKET_COUNT]Counter, @splat(.{}))),
    /// Number of recorded observations.
    count: Counter = .{},
    /// Total recorded duration in nanoseconds.
    sumNanos: Counter = .{},

    /// Record a duration in seconds.
    pub fn observeSeconds(self: *Histogram, sec: f64) void {
        const ns: u64 = if (sec <= 0.0)
            0
        else
            @intFromFloat(@min(sec * 1_000_000_000.0, @as(f64, @floatFromInt(std.math.maxInt(u64)))));
        self.observeNanos(ns);
    }

    /// Record a duration in milliseconds.
    pub fn observeMs(self: *Histogram, ms: f64) void {
        const ns: u64 = if (ms <= 0.0)
            0
        else
            @intFromFloat(@min(ms * 1_000_000.0, @as(f64, @floatFromInt(std.math.maxInt(u64)))));
        self.observeNanos(ns);
    }

    /// Record a duration in nanoseconds.
    ///
    /// Increments only the first matching non-cumulative bucket so each
    /// observation performs 1 bucket atomic instead of up to 11; cumulative
    /// Prometheus `le` counts are summed on read in `getBucketCount`.
    pub fn observeNanos(self: *Histogram, ns: u64) void {
        self.count.inc();
        self.sumNanos.add(ns);
        inline for (LATENCY_BUCKETS_NS, 0..) |boundNs, i| {
            if (ns <= boundNs) {
                self.buckets[i].inc();
                return;
            }
        }
    }

    /// Returns count.
    pub fn getCount(self: *const Histogram) u64 {
        return self.count.get();
    }

    /// Returns sum Seconds.
    pub fn getSumSeconds(self: *const Histogram) f64 {
        return @as(f64, @floatFromInt(self.sumNanos.get())) / 1_000_000_000.0;
    }

    /// Returns the cumulative count for bucket `idx` (Prometheus `le`).
    pub fn getBucketCount(self: *const Histogram, idx: usize) u64 {
        if (idx >= LATENCY_BUCKET_COUNT) return self.count.get();
        var total: u64 = 0;
        for (0..idx + 1) |i| {
            total += self.buckets[i].get();
        }
        return total;
    }

    /// Clears all histogram buckets, count, and sum.
    pub fn reset(self: *Histogram) void {
        for (&self.buckets) |*b| b.reset();
        self.count.reset();
        self.sumNanos.reset();
    }
};

/// High-performance thread-safe HTTP metrics registry.
pub const Registry = struct {
    /// Total requests processed.
    requestsTotal: Counter = .{},
    /// Total responses sent.
    responsesTotal: Counter = .{},
    /// Total request errors observed.
    errorsTotal: Counter = .{},
    /// Total request timeouts observed.
    timeoutsTotal: Counter = .{},
    /// Total bytes received.
    bytesIn: Counter = .{},
    /// Total bytes sent.
    bytesOut: Counter = .{},
    activeConnections: Gauge = .{},
    /// Current in-flight requests.
    activeRequests: Gauge = .{},

    // Status classes
    /// Responses with 2xx status.
    status2xx: Counter = .{},
    /// Responses with 3xx status.
    status3xx: Counter = .{},
    /// Responses with 4xx status.
    status4xx: Counter = .{},
    /// Responses with 5xx status.
    status5xx: Counter = .{},

    // Methods
    /// GET requests observed.
    methodGet: Counter = .{},
    /// POST requests observed.
    methodPost: Counter = .{},
    /// PUT requests observed.
    methodPut: Counter = .{},
    /// DELETE requests observed.
    methodDelete: Counter = .{},
    /// PATCH requests observed.
    methodPatch: Counter = .{},
    /// HEAD requests observed.
    methodHead: Counter = .{},
    /// OPTIONS requests observed.
    methodOptions: Counter = .{},
    /// Requests with other methods.
    methodOther: Counter = .{},

    // Latency
    /// Request latency histogram.
    requestDuration: Histogram = .{},

    /// Increments the active-request gauge and total request counter.
    pub fn recordRequest(self: *Registry) void {
        self.requestsTotal.inc();
        self.activeRequests.inc();
    }

    /// Increments the counter for `method`, or the other-method counter.
    pub fn recordRequestMethod(self: *Registry, method: []const u8) void {
        if (method.len == 3) {
            if (std.mem.eql(u8, method, "GET")) {
                self.methodGet.inc();
                return;
            }
            if (std.mem.eql(u8, method, "PUT")) {
                self.methodPut.inc();
                return;
            }
        } else if (method.len == 4) {
            if (std.mem.eql(u8, method, "POST")) {
                self.methodPost.inc();
                return;
            }
            if (std.mem.eql(u8, method, "HEAD")) {
                self.methodHead.inc();
                return;
            }
        }
        if (std.ascii.eqlIgnoreCase(method, "GET")) {
            self.methodGet.inc();
        } else if (std.ascii.eqlIgnoreCase(method, "POST")) {
            self.methodPost.inc();
        } else if (std.ascii.eqlIgnoreCase(method, "PUT")) {
            self.methodPut.inc();
        } else if (std.ascii.eqlIgnoreCase(method, "DELETE")) {
            self.methodDelete.inc();
        } else if (std.ascii.eqlIgnoreCase(method, "PATCH")) {
            self.methodPatch.inc();
        } else if (std.ascii.eqlIgnoreCase(method, "HEAD")) {
            self.methodHead.inc();
        } else if (std.ascii.eqlIgnoreCase(method, "OPTIONS")) {
            self.methodOptions.inc();
        } else {
            self.methodOther.inc();
        }
    }

    /// Finishes a request, decrements active requests, and records `bytesWritten`.
    pub fn recordResponse(self: *Registry, bytesWritten: u64) void {
        self.responsesTotal.inc();
        self.activeRequests.decPaired();
        self.bytesOut.add(bytesWritten);
    }

    /// Records status, duration, and bytes written for a completed response.
    pub fn recordResponseFull(self: *Registry, status: u16, durationNs: u64, bytesWritten: u64) void {
        self.recordResponse(bytesWritten);
        self.recordStatus(status);
        self.requestDuration.observeNanos(durationNs);
    }

    /// Increments the counter for the response status class.
    pub fn recordStatus(self: *Registry, statusCode: u16) void {
        if (statusCode >= 200 and statusCode < 300) {
            self.status2xx.inc();
        } else if (statusCode >= 300 and statusCode < 400) {
            self.status3xx.inc();
        } else if (statusCode >= 400 and statusCode < 500) {
            self.status4xx.inc();
        } else if (statusCode >= 500 and statusCode < 600) {
            self.status5xx.inc();
        }
    }

    /// Increments the error counter without touching the active-request gauge.
    /// Use for failures that occur before a request is accounted (for example
    /// a malformed request line or a connection-level read failure).
    pub fn recordErrorOnly(self: *Registry) void {
        self.errorsTotal.inc();
    }

    /// Completes an in-flight request that ended in an error. The caller must
    /// have called `recordRequest` for the same request, so the paired
    /// decrement cannot underflow and avoids the compare-and-exchange loop.
    pub fn recordRequestAbort(self: *Registry) void {
        self.errorsTotal.inc();
        self.activeRequests.decPaired();
    }

    /// Increments the error counter and safely decrements active requests.
    /// Use when the caller is not known to have a paired `recordRequest`.
    pub fn recordError(self: *Registry) void {
        self.errorsTotal.inc();
        self.activeRequests.dec();
    }

    /// Adds `n` to the inbound byte counter.
    pub fn recordBytesIn(self: *Registry, n: u64) void {
        self.bytesIn.add(n);
    }

    /// Adds `n` to the outbound byte counter.
    pub fn recordBytesOut(self: *Registry, n: u64) void {
        self.bytesOut.add(n);
    }

    /// Increments the timeout counter.
    pub fn recordTimeout(self: *Registry) void {
        self.timeoutsTotal.inc();
    }

    /// Increments the active-connection gauge.
    pub fn connectionOpened(self: *Registry) void {
        self.activeConnections.inc();
    }

    /// Decrements the active-connection gauge without underflow.
    pub fn connectionClosed(self: *Registry) void {
        self.activeConnections.dec();
    }

    /// Captures a point-in-time immutable snapshot of all metrics.
    pub fn snapshot(self: *const Registry) MetricsSnapshot {
        var snap: MetricsSnapshot = .{
            .requestsTotal = self.requestsTotal.get(),
            .responsesTotal = self.responsesTotal.get(),
            .errorsTotal = self.errorsTotal.get(),
            .timeoutsTotal = self.timeoutsTotal.get(),
            .bytesIn = self.bytesIn.get(),
            .bytesOut = self.bytesOut.get(),
            .activeConnections = self.activeConnections.get(),
            .activeRequests = self.activeRequests.get(),

            .status2xx = self.status2xx.get(),
            .status3xx = self.status3xx.get(),
            .status4xx = self.status4xx.get(),
            .status5xx = self.status5xx.get(),

            .methodGet = self.methodGet.get(),
            .methodPost = self.methodPost.get(),
            .methodPut = self.methodPut.get(),
            .methodDelete = self.methodDelete.get(),
            .methodPatch = self.methodPatch.get(),
            .methodHead = self.methodHead.get(),
            .methodOptions = self.methodOptions.get(),
            .methodOther = self.methodOther.get(),

            .durationCount = self.requestDuration.getCount(),
            .durationSumSeconds = self.requestDuration.getSumSeconds(),
        };
        for (0..LATENCY_BUCKET_COUNT) |i| {
            snap.durationBuckets[i] = self.requestDuration.getBucketCount(i);
        }
        return snap;
    }

    /// Render Prometheus text format (version 0.0.4).
    pub fn render(self: *const Registry, w: anytype) !void {
        try self.renderPrometheus(w);
    }

    /// Render full production Prometheus text format with help strings, types, labels, and histogram.
    pub fn renderPrometheus(self: *const Registry, w: anytype) !void {
        // Base Counters
        try emitCounter(w, "http_requests_total", "Total HTTP requests received", self.requestsTotal.get());
        try emitCounter(w, "http_responses_total", "Total HTTP responses sent", self.responsesTotal.get());
        try emitCounter(w, "http_errors_total", "Total HTTP errors encountered", self.errorsTotal.get());
        try emitCounter(w, "http_timeouts_total", "Total request timeouts", self.timeoutsTotal.get());
        try emitCounter(w, "http_bytesIn_total", "Total bytes received", self.bytesIn.get());
        try emitCounter(w, "http_bytesOut_total", "Total bytes sent", self.bytesOut.get());

        // Gauges
        try emitGauge(w, "http_active_connections", "Number of currently active connections", self.activeConnections.get());
        try emitGauge(w, "http_active_requests", "Number of currently in-flight requests", self.activeRequests.get());

        // Method Breakdown
        try w.print("# HELP http_requests_by_method_total Total HTTP requests by method\n# TYPE http_requests_by_method_total counter\n", .{});
        try w.print("http_requests_by_method_total{{method=\"GET\"}} {d}\n", .{self.methodGet.get()});
        try w.print("http_requests_by_method_total{{method=\"POST\"}} {d}\n", .{self.methodPost.get()});
        try w.print("http_requests_by_method_total{{method=\"PUT\"}} {d}\n", .{self.methodPut.get()});
        try w.print("http_requests_by_method_total{{method=\"DELETE\"}} {d}\n", .{self.methodDelete.get()});
        try w.print("http_requests_by_method_total{{method=\"PATCH\"}} {d}\n", .{self.methodPatch.get()});
        try w.print("http_requests_by_method_total{{method=\"HEAD\"}} {d}\n", .{self.methodHead.get()});
        try w.print("http_requests_by_method_total{{method=\"OPTIONS\"}} {d}\n", .{self.methodOptions.get()});
        try w.print("http_requests_by_method_total{{method=\"other\"}} {d}\n", .{self.methodOther.get()});

        // Status Class Breakdown
        try w.print("# HELP http_responses_by_status_total Total HTTP responses by status class\n# TYPE http_responses_by_status_total counter\n", .{});
        try w.print("http_responses_by_status_total{{status=\"2xx\"}} {d}\n", .{self.status2xx.get()});
        try w.print("http_responses_by_status_total{{status=\"3xx\"}} {d}\n", .{self.status3xx.get()});
        try w.print("http_responses_by_status_total{{status=\"4xx\"}} {d}\n", .{self.status4xx.get()});
        try w.print("http_responses_by_status_total{{status=\"5xx\"}} {d}\n", .{self.status5xx.get()});

        // Latency Histogram
        try w.print("# HELP http_request_duration_seconds HTTP request duration in seconds\n# TYPE http_request_duration_seconds histogram\n", .{});
        inline for (LATENCY_BUCKET_LABELS, 0..) |lbl, i| {
            try w.print("http_request_duration_seconds_bucket{{le=\"{s}\"}} {d}\n", .{ lbl, self.requestDuration.getBucketCount(i) });
        }
        try w.print("http_request_duration_seconds_bucket{{le=\"+Inf\"}} {d}\n", .{self.requestDuration.getCount()});
        try w.print("http_request_duration_seconds_sum {d:.6}\n", .{self.requestDuration.getSumSeconds()});
        try w.print("http_request_duration_seconds_count {d}\n", .{self.requestDuration.getCount()});
    }

    fn emitCounter(w: anytype, name: []const u8, help: []const u8, v: u64) !void {
        try w.print("# HELP {s} {s}\n# TYPE {s} counter\n{s} {d}\n", .{ name, help, name, name, v });
    }

    fn emitGauge(w: anytype, name: []const u8, help: []const u8, v: u64) !void {
        try w.print("# HELP {s} {s}\n# TYPE {s} gauge\n{s} {d}\n", .{ name, help, name, name, v });
    }

    /// Per-connection counter accumulator that flushes to `Registry` in batches,
    /// reducing atomic RMWs and cross-core cache-line contention on keep-alive loops.
    pub const Batch = struct {
        requests: u64 = 0,
        responses: u64 = 0,
        errors: u64 = 0,
        bytesIn: u64 = 0,
        bytesOut: u64 = 0,
        status2xx: u64 = 0,
        status3xx: u64 = 0,
        status4xx: u64 = 0,
        status5xx: u64 = 0,
        methodGet: u64 = 0,
        methodPost: u64 = 0,
        methodPut: u64 = 0,
        methodDelete: u64 = 0,
        methodPatch: u64 = 0,
        methodHead: u64 = 0,
        methodOptions: u64 = 0,
        methodOther: u64 = 0,
        durCount: u64 = 0,
        durSumNanos: u64 = 0,
        durBuckets: [LATENCY_BUCKET_COUNT]u64 = @splat(0),

        pub fn recordMethod(self: *Batch, method: []const u8) void {
            if (method.len == 3) {
                if (std.mem.eql(u8, method, "GET")) {
                    self.methodGet += 1;
                    return;
                }
                if (std.mem.eql(u8, method, "PUT")) {
                    self.methodPut += 1;
                    return;
                }
            } else if (method.len == 4) {
                if (std.mem.eql(u8, method, "POST")) {
                    self.methodPost += 1;
                    return;
                }
                if (std.mem.eql(u8, method, "HEAD")) {
                    self.methodHead += 1;
                    return;
                }
            }
            if (std.ascii.eqlIgnoreCase(method, "GET")) {
                self.methodGet += 1;
            } else if (std.ascii.eqlIgnoreCase(method, "POST")) {
                self.methodPost += 1;
            } else if (std.ascii.eqlIgnoreCase(method, "PUT")) {
                self.methodPut += 1;
            } else if (std.ascii.eqlIgnoreCase(method, "DELETE")) {
                self.methodDelete += 1;
            } else if (std.ascii.eqlIgnoreCase(method, "PATCH")) {
                self.methodPatch += 1;
            } else if (std.ascii.eqlIgnoreCase(method, "HEAD")) {
                self.methodHead += 1;
            } else if (std.ascii.eqlIgnoreCase(method, "OPTIONS")) {
                self.methodOptions += 1;
            } else {
                self.methodOther += 1;
            }
        }

        pub fn recordResponse(self: *Batch, status: u16, durationNs: u64, bytesWritten: u64) void {
            self.responses += 1;
            self.bytesOut += bytesWritten;
            if (status >= 200 and status < 300) {
                self.status2xx += 1;
            } else if (status >= 300 and status < 400) {
                self.status3xx += 1;
            } else if (status >= 400 and status < 500) {
                self.status4xx += 1;
            } else if (status >= 500 and status < 600) {
                self.status5xx += 1;
            }
            self.durCount += 1;
            self.durSumNanos += durationNs;
            inline for (LATENCY_BUCKETS_NS, 0..) |boundNs, i| {
                if (durationNs <= boundNs) {
                    self.durBuckets[i] += 1;
                    return;
                }
            }
        }

        pub fn flush(self: *Batch, reg: *Registry) void {
            if (self.requests > 0) {
                reg.requestsTotal.add(self.requests);
                self.requests = 0;
            }
            if (self.responses > 0) {
                reg.responsesTotal.add(self.responses);
                self.responses = 0;
            }
            if (self.errors > 0) {
                reg.errorsTotal.add(self.errors);
                self.errors = 0;
            }
            if (self.bytesIn > 0) {
                reg.bytesIn.add(self.bytesIn);
                self.bytesIn = 0;
            }
            if (self.bytesOut > 0) {
                reg.bytesOut.add(self.bytesOut);
                self.bytesOut = 0;
            }
            if (self.status2xx > 0) {
                reg.status2xx.add(self.status2xx);
                self.status2xx = 0;
            }
            if (self.status3xx > 0) {
                reg.status3xx.add(self.status3xx);
                self.status3xx = 0;
            }
            if (self.status4xx > 0) {
                reg.status4xx.add(self.status4xx);
                self.status4xx = 0;
            }
            if (self.status5xx > 0) {
                reg.status5xx.add(self.status5xx);
                self.status5xx = 0;
            }
            if (self.methodGet > 0) {
                reg.methodGet.add(self.methodGet);
                self.methodGet = 0;
            }
            if (self.methodPost > 0) {
                reg.methodPost.add(self.methodPost);
                self.methodPost = 0;
            }
            if (self.methodPut > 0) {
                reg.methodPut.add(self.methodPut);
                self.methodPut = 0;
            }
            if (self.methodDelete > 0) {
                reg.methodDelete.add(self.methodDelete);
                self.methodDelete = 0;
            }
            if (self.methodPatch > 0) {
                reg.methodPatch.add(self.methodPatch);
                self.methodPatch = 0;
            }
            if (self.methodHead > 0) {
                reg.methodHead.add(self.methodHead);
                self.methodHead = 0;
            }
            if (self.methodOptions > 0) {
                reg.methodOptions.add(self.methodOptions);
                self.methodOptions = 0;
            }
            if (self.methodOther > 0) {
                reg.methodOther.add(self.methodOther);
                self.methodOther = 0;
            }
            if (self.durCount > 0) {
                reg.requestDuration.count.add(self.durCount);
                reg.requestDuration.sumNanos.add(self.durSumNanos);
                for (self.durBuckets, 0..) |c, i| {
                    if (c > 0) {
                        reg.requestDuration.buckets[i].add(c);
                        self.durBuckets[i] = 0;
                    }
                }
                self.durCount = 0;
                self.durSumNanos = 0;
            }
        }
    };

    /// Resets every registry metric to zero.
    pub fn reset(self: *Registry) void {
        self.requestsTotal.reset();
        self.responsesTotal.reset();
        self.errorsTotal.reset();
        self.timeoutsTotal.reset();
        self.bytesIn.reset();
        self.bytesOut.reset();
        self.activeConnections.reset();
        self.activeRequests.reset();

        self.status2xx.reset();
        self.status3xx.reset();
        self.status4xx.reset();
        self.status5xx.reset();

        self.methodGet.reset();
        self.methodPost.reset();
        self.methodPut.reset();
        self.methodDelete.reset();
        self.methodPatch.reset();
        self.methodHead.reset();
        self.methodOptions.reset();
        self.methodOther.reset();

        self.requestDuration.reset();
    }
};

test "registry counters and backwards compatibility" {
    var r = Registry{};
    r.recordRequest();
    r.recordRequest();
    r.recordResponse(100);
    try std.testing.expectEqual(@as(u64, 2), r.requestsTotal.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), r.responsesTotal.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), r.activeRequests.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 100), r.bytesOut.load(.monotonic));
}

test "connection open and close with underflow protection" {
    var r = Registry{};
    r.connectionOpened();
    r.connectionOpened();
    try std.testing.expectEqual(@as(u64, 2), r.activeConnections.load(.monotonic));
    r.connectionClosed();
    try std.testing.expectEqual(@as(u64, 1), r.activeConnections.load(.monotonic));
    r.connectionClosed();
    r.connectionClosed(); // underflow safe
    try std.testing.expectEqual(@as(u64, 0), r.activeConnections.load(.monotonic));
}

test "status and method tracking" {
    var r = Registry{};
    r.recordRequestMethod("GET");
    r.recordRequestMethod("POST");
    r.recordStatus(200);
    r.recordStatus(201);
    r.recordStatus(404);
    r.recordStatus(500);

    try std.testing.expectEqual(@as(u64, 1), r.methodGet.get());
    try std.testing.expectEqual(@as(u64, 1), r.methodPost.get());
    try std.testing.expectEqual(@as(u64, 0), r.methodDelete.get());
    try std.testing.expectEqual(@as(u64, 2), r.status2xx.get());
    try std.testing.expectEqual(@as(u64, 1), r.status4xx.get());
    try std.testing.expectEqual(@as(u64, 1), r.status5xx.get());
}

test "histogram latency observation" {
    var h = Histogram{};
    h.observeSeconds(0.003); // fits in 0.005 and up
    h.observeSeconds(0.040); // fits in 0.05 and up
    h.observeSeconds(2.0); // fits in 2.5 and up

    try std.testing.expectEqual(@as(u64, 3), h.getCount());
    try std.testing.expectEqual(@as(u64, 1), h.getBucketCount(0)); // 0.005 bucket
    try std.testing.expectEqual(@as(u64, 2), h.getBucketCount(3)); // 0.05 bucket
    try std.testing.expectEqual(@as(u64, 3), h.getBucketCount(8)); // 2.5 bucket
    try std.testing.expect(h.getSumSeconds() > 2.0);
}

test "snapshot immutability" {
    var r = Registry{};
    r.recordRequest();
    r.recordRequestMethod("GET");
    r.recordResponseFull(200, 15_000_000, 512); // 15ms, 512 bytes

    const snap = r.snapshot();
    try std.testing.expectEqual(@as(u64, 1), snap.requestsTotal);
    try std.testing.expectEqual(@as(u64, 1), snap.responsesTotal);
    try std.testing.expectEqual(@as(u64, 1), snap.methodGet);
    try std.testing.expectEqual(@as(u64, 1), snap.status2xx);
    try std.testing.expectEqual(@as(u64, 512), snap.bytesOut);
    try std.testing.expectEqual(@as(u64, 1), snap.durationCount);
    try std.testing.expectApproxEqAbs(@as(f64, 0.015), snap.durationSumSeconds, 0.001);

    // Further changes do not alter snap
    r.recordRequest();
    try std.testing.expectEqual(@as(u64, 1), snap.requestsTotal);
}

test "prometheus text format rendering" {
    var r = Registry{};
    r.recordRequest();
    r.recordRequestMethod("GET");
    r.recordResponseFull(200, 5_000_000, 128); // 5ms

    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try r.render(&w);
    const out = w.buffered();

    try std.testing.expect(std.mem.indexOf(u8, out, "http_requests_total 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "# TYPE http_requests_total counter") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "http_requests_by_method_total{method=\"GET\"} 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "http_responses_by_status_total{status=\"2xx\"} 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "http_request_duration_seconds_bucket{le=\"0.005\"} 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "http_request_duration_seconds_count 1") != null);
}
