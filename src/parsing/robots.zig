//! robots.txt parsing and path matching (RFC 9309).
//!
//! Native line-oriented robots.txt parser.
//! `field: value` format with group scoping, not a nested syntax tree.
//! A grammar would add table overhead for zero structural benefit.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// Single robots.txt allow or disallow rule.
pub const Rule = struct {
    pathPrefix: []const u8,
    allow: bool,
};

/// Robots rules scoped to one user-agent token.
pub const UserAgentGroup = struct {
    userAgent: []const u8,
    rules: []Rule = &.{},
    crawlDelay: ?f32 = null,
};

/// Parsed robots.txt groups and sitemap directives.
pub const RobotsFile = struct {
    allocator: Allocator,
    /// User-agent groups.
    groups: []UserAgentGroup = &.{},
    /// Sitemap urls.
    sitemaps: [][]const u8 = &.{},

    /// Releases resources owned by this instance.
    pub fn deinit(self: *RobotsFile) void {
        for (self.groups) |g| {
            self.allocator.free(g.rules);
        }
        self.allocator.free(self.groups);
        self.allocator.free(self.sitemaps);
    }

    /// Returns true when `path` is allowed for `userAgent` (RFC 9309).
    pub fn isAllowed(self: *const RobotsFile, userAgent: []const u8, path: []const u8) bool {
        var bestGroup: ?*const UserAgentGroup = null;
        var bestAgentLen: usize = 0;
        var wildcardGroup: ?*const UserAgentGroup = null;

        for (self.groups) |*g| {
            if (g.userAgent.len == 0) continue;
            if (std.mem.eql(u8, g.userAgent, "*")) {
                wildcardGroup = g;
            } else if (std.ascii.findIgnoreCase(userAgent, g.userAgent) != null) {
                if (g.userAgent.len > bestAgentLen) {
                    bestAgentLen = g.userAgent.len;
                    bestGroup = g;
                }
            }
        }

        const group = bestGroup orelse wildcardGroup orelse return true;

        var longestMatchLen: usize = 0;
        var allowed = true;
        var matched = false;

        for (group.rules) |r| {
            if (matchPath(r.pathPrefix, path)) {
                // RFC 9309 §2.2.2: longest match wins; on equal length, Allow beats Disallow.
                if (!matched or r.pathPrefix.len > longestMatchLen or (r.pathPrefix.len == longestMatchLen and r.allow)) {
                    matched = true;
                    longestMatchLen = r.pathPrefix.len;
                    allowed = r.allow;
                }
            }
        }

        return allowed;
    }
};
pub const Robots = RobotsFile;

/// Linear-time RFC 9309 `*` / `$` matcher (zero allocations, ReDoS-immune).
fn matchPath(pattern: []const u8, path: []const u8) bool {
    if (pattern.len == 0) return true;
    const isEndAnchored = pattern[pattern.len - 1] == '$';
    const pat = if (isEndAnchored) pattern[0 .. pattern.len - 1] else pattern;

    var pi: usize = 0;
    var si: usize = 0;
    var starPi: ?usize = null;
    var starSi: usize = 0;

    while (si < path.len) {
        if (pi < pat.len and pat[pi] == '*') {
            while (pi < pat.len and pat[pi] == '*') pi += 1;
            if (pi == pat.len and !isEndAnchored) return true;
            starPi = pi;
            starSi = si;
        } else if (pi < pat.len and pat[pi] == path[si]) {
            pi += 1;
            si += 1;
        } else if (starPi) |sp| {
            starSi += 1;
            si = starSi;
            pi = sp;
        } else {
            return false;
        }
        if (pi == pat.len and !isEndAnchored) return true;
    }
    while (pi < pat.len and pat[pi] == '*') pi += 1;
    return pi == pat.len;
}

/// Parses a `robots.txt` document.
pub fn parse(allocator: Allocator, src: []const u8) !RobotsFile {
    var groups: std.ArrayList(UserAgentGroup) = .empty;
    errdefer {
        for (groups.items) |g| allocator.free(g.rules);
        groups.deinit(allocator);
    }
    var sitemaps: std.ArrayList([]const u8) = .empty;
    errdefer sitemaps.deinit(allocator);

    var currentAgents: std.ArrayList([]const u8) = .empty;
    defer currentAgents.deinit(allocator);
    var currentRules: std.ArrayList(Rule) = .empty;
    defer currentRules.deinit(allocator);
    var currentDelay: ?f32 = null;

    var lines = std.mem.splitScalar(u8, src, '\n');
    while (lines.next()) |rawLine| {
        var line = std.mem.trim(u8, rawLine, " \t\r");
        if (std.mem.indexOfScalar(u8, line, '#')) |hash| {
            line = std.mem.trim(u8, line[0..hash], " \t");
        }
        if (line.len == 0) continue;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const key = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(key, "user-agent")) {
            if (currentRules.items.len > 0 and currentAgents.items.len > 0) {
                for (currentAgents.items) |ua| {
                    const rulesCopy = try allocator.dupe(Rule, currentRules.items);
                    errdefer allocator.free(rulesCopy);
                    try groups.append(allocator, .{
                        .userAgent = ua,
                        .rules = rulesCopy,
                        .crawlDelay = currentDelay,
                    });
                }
                currentAgents.clearRetainingCapacity();
                currentRules.clearRetainingCapacity();
                currentDelay = null;
            }
            if (val.len > 0) try currentAgents.append(allocator, val);
        } else if (std.ascii.eqlIgnoreCase(key, "disallow")) {
            // RFC 9309 §2.2.2: empty Disallow has no effect (does not override Disallow: /).
            if (val.len > 0) {
                try currentRules.append(allocator, .{ .pathPrefix = val, .allow = false });
            }
        } else if (std.ascii.eqlIgnoreCase(key, "allow")) {
            if (val.len > 0) {
                try currentRules.append(allocator, .{ .pathPrefix = val, .allow = true });
            }
        } else if (std.ascii.eqlIgnoreCase(key, "crawl-delay")) {
            if (std.fmt.parseFloat(f32, val)) |d| currentDelay = d else |_| {}
        } else if (std.ascii.eqlIgnoreCase(key, "sitemap")) {
            try sitemaps.append(allocator, val);
        }
    }

    if (currentAgents.items.len > 0) {
        for (currentAgents.items) |ua| {
            const rulesCopy = try allocator.dupe(Rule, currentRules.items);
            errdefer allocator.free(rulesCopy);
            try groups.append(allocator, .{
                .userAgent = ua,
                .rules = rulesCopy,
                .crawlDelay = currentDelay,
            });
        }
    }

    return RobotsFile{
        .allocator = allocator,
        .groups = try groups.toOwnedSlice(allocator),
        .sitemaps = try sitemaps.toOwnedSlice(allocator),
    };
}

// Tests

test "robots.txt parsing with user agents, disallows, allows, and sitemaps" {
    const a = std.testing.allocator;
    const robotsTxt =
        \\User-agent: Googlebot
        \\Disallow: /private/
        \\Allow: /private/public.html
        \\Crawl-delay: 2.5
        \\
        \\User-agent: *
        \\Disallow: /admin/
        \\Disallow: /*.gif$
        \\Allow: /
        \\Sitemap: https://example.com/sitemap.xml
    ;

    var rf = try parse(a, robotsTxt);
    defer rf.deinit();

    try std.testing.expectEqual(@as(usize, 2), rf.groups.len);
    try std.testing.expectEqual(@as(usize, 1), rf.sitemaps.len);
    try std.testing.expectEqualStrings("https://example.com/sitemap.xml", rf.sitemaps[0]);

    // Googlebot group matches
    try std.testing.expect(!rf.isAllowed("Googlebot/2.1", "/private/secret.html"));
    try std.testing.expect(rf.isAllowed("Googlebot/2.1", "/private/public.html"));

    // Default wildcard agent group matches
    try std.testing.expect(!rf.isAllowed("OtherBot", "/admin/settings"));
    try std.testing.expect(!rf.isAllowed("OtherBot", "/images/pic.gif"));
    try std.testing.expect(rf.isAllowed("OtherBot", "/images/pic.gif.html"));
    try std.testing.expect(rf.isAllowed("OtherBot", "/blog/post-1"));
}

test "robots wildcard and anchor matching" {
    try std.testing.expect(matchPath("/fish*", "/fish"));
    try std.testing.expect(matchPath("/fish*", "/fish.html"));
    try std.testing.expect(matchPath("/fish*", "/fish/salmon.html"));
    try std.testing.expect(!matchPath("/fish*", "/other/fish.html"));

    try std.testing.expect(matchPath("/*.php$", "/index.php"));
    try std.testing.expect(!matchPath("/*.php$", "/index.php?query=1"));
    try std.testing.expect(!matchPath("/*.php$", "/index.phps"));
    // Empty Disallow must not override Disallow: / (RFC 9309 §2.2.2).
    var rf = try parse(std.testing.allocator, "User-agent: *\nDisallow: /\nDisallow:\n");
    defer rf.deinit();
    try std.testing.expect(!rf.isAllowed("Bot", "/private"));
}

test "robots applies shared rules to every consecutive User-agent line" {
    const a = std.testing.allocator;
    const src =
        \\User-agent: BotA
        \\User-agent: BotB
        \\Disallow: /secret/
        \\
        \\User-agent: *
        \\Allow: /
    ;
    var rf = try parse(a, src);
    defer rf.deinit();
    try std.testing.expect(!rf.isAllowed("BotA/1.0", "/secret/x"));
    try std.testing.expect(!rf.isAllowed("BotB/1.0", "/secret/x"));
    try std.testing.expect(rf.isAllowed("OtherBot", "/secret/x"));
}
