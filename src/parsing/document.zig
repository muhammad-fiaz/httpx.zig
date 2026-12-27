//! Document and Parser — the unified parsing API for httpx.zig.
//!
//! Provides native, ergonomic HTML, XML, RSS/Atom/JSON feeds,
//! robots.txt, and Sitemap XML parsing with unified allocator lifecycle management,
//! CSS selector querying, tree mutations, incremental parsing, and streaming reader input.

const std = @import("std");
const builtin = @import("builtin");
const jsonMedia = @import("../utils/root.zig").json;
const Allocator = std.mem.Allocator;
const dom = @import("dom.zig");
const Tree = dom.Tree;
const Node = dom.Node;
const NO_NODE = dom.NO_NODE;
const html = @import("html.zig");
const xml = @import("xml.zig");
const extract = @import("extract.zig");
const selector = @import("selector.zig");
const feed = @import("feed.zig");
const robots = @import("robots.zig");
const sitemap = @import("sitemap.zig");
const regexMod = @import("../utils/regex.zig");
const z = @import("zigantic");

/// Zero-based line and column position in a source document.
pub const Point = struct {
    row: u32 = 0,
    column: u32 = 0,
};

/// Span between two source points.
pub const SourceRange = struct {
    /// Start byte offset. Defaults to `0`.
    startByte: u32 = 0,
    /// End byte offset. Defaults to `0`.
    endByte: u32 = 0,
    /// Start line and column point.
    startPoint: Point = .{},
    /// End line and column point.
    endPoint: Point = .{},
};

/// Text replacement expressed as source points.
pub const TextEdit = struct {
    /// Start byte offset. Defaults to `0`.
    startByte: u32 = 0,
    /// End byte offset of the replaced range. Defaults to `0`.
    oldEndByte: u32 = 0,
    /// End byte offset of the replacement text. Defaults to `0`.
    newEndByte: u32 = 0,
    /// Start line and column point.
    startPoint: Point = .{},
    /// End point of the replaced range.
    oldEndPoint: Point = .{},
    /// End point of the replacement text.
    newEndPoint: Point = .{},
};

/// Computes the 1-based line and column point for a byte offset in `source`.
pub fn pointForOffset(source: []const u8, offset: usize) Point {
    const clamped = @min(offset, source.len);
    var row: u32 = 0;
    var col: u32 = 0;
    for (source[0..clamped]) |b| {
        if (b == '\n') {
            row += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    return .{ .row = row, .column = col };
}

/// Computes a text edit descriptor for a replacement in `oldSource`.
pub fn computeEditFor(oldSource: []const u8, startByte: usize, oldLen: usize, newLen: usize, newSource: []const u8) TextEdit {
    return .{
        .startByte = @intCast(startByte),
        .oldEndByte = @intCast(startByte + oldLen),
        .newEndByte = @intCast(startByte + newLen),
        .startPoint = pointForOffset(oldSource, startByte),
        .oldEndPoint = pointForOffset(oldSource, startByte + oldLen),
        .newEndPoint = pointForOffset(newSource, startByte + newLen),
    };
}

/// Kind of parsed document content.
pub const ContentKind = enum {
    /// HTML document.
    html,
    /// XML document.
    xml,
    /// RSS feed.
    rss,
    /// Atom feed.
    atom,
    /// JSON feed.
    jsonFeed,
    /// robots.txt file.
    robots,
    /// Sitemap document.
    sitemap,
    /// Unrecognized content kind.
    unknown,
};

const ParserConfigSchema = z.objectOf(.{
    // Bounds applied to both HTML and XML parsing. Defaults to `html.Limits{}`.
    .limits = z.withDefault(html.LimitsSchema, .{}),
    // Selects the parser from `contentType` and source prefix in `parse`.
    // When `false`, `parse` always dispatches to HTML. Defaults to `true`.
    .detectContentType = z.withDefault(z.boolean(.{}), true),
}, .{});
/// Document parser limits and content-type detection setting.
pub const ParserConfig = ParserConfigSchema.Value;

/// Owned list of node handles.
pub const NodeList = struct {
    allocator: Allocator,
    tree: *const Tree,
    nodes: []const u32,
    arena: ?*std.heap.ArenaAllocator = null,

    /// Releases resources owned by this instance.
    pub fn deinit(self: *NodeList) void {
        _ = self;
    }

    /// Returns the number of node handles in the list.
    pub fn len(self: *const NodeList) usize {
        return self.nodes.len;
    }

    /// Returns the node handle at `index`, or `null` when out of range.
    pub fn get(self: *const NodeList, index: usize) ?NodeHandle {
        if (index >= self.nodes.len) return null;
        return NodeHandle{
            .tree = self.tree,
            .nodeIdx = self.nodes[index],
            .arena = self.arena,
        };
    }
};
pub const Nodes = NodeList;

/// Borrowed handle to a node inside its document tree.
pub const NodeHandle = struct {
    tree: *const Tree,
    /// Node index in the tree.
    nodeIdx: u32,
    arena: ?*std.heap.ArenaAllocator = null,

    /// Returns the tag name for this node.
    pub fn tag(self: NodeHandle) []const u8 {
        return self.tree.get(self.nodeIdx).tag;
    }

    /// Returns the value of attribute `name` on this node, or `null`.
    pub fn attr(self: NodeHandle, name: []const u8) ?[]const u8 {
        return self.tree.get(self.nodeIdx).attr(name);
    }

    /// Returns the text content of this node. If the handle carries the Document arena,
    /// allocation is managed by the Document arena and freed on doc.deinit().
    pub fn text(self: NodeHandle) ![]u8 {
        if (self.arena) |a| {
            return extract.extractNodeText(self.tree, self.nodeIdx, a.allocator());
        }
        return error.NoAllocator;
    }

    /// Extracts and concatenates descendant text with entities decoded.
    pub fn textWith(self: NodeHandle, allocator: Allocator) ![]u8 {
        return extract.extractNodeText(self.tree, self.nodeIdx, allocator);
    }

    /// Serializes the children of this node into a new buffer.
    pub fn innerHtml(self: NodeHandle) ![]u8 {
        if (self.arena) |a| {
            var out = std.Io.Writer.Allocating.init(a.allocator());
            errdefer out.deinit();
            var child = self.tree.get(self.nodeIdx).firstChild;
            while (child != NO_NODE) {
                try self.tree.serializeToWriter(a.allocator(), child, &out.writer);
                child = self.tree.get(child).nextSibling;
            }
            return out.toOwnedSlice();
        }
        return error.NoAllocator;
    }

    /// Serializes this node and its descendants into a new buffer.
    pub fn outerHtml(self: NodeHandle) ![]u8 {
        if (self.arena) |a| {
            return self.tree.serialize(a.allocator(), self.nodeIdx);
        }
        return error.NoAllocator;
    }

    /// Returns the node's start byte offset.
    pub fn startByte(self: NodeHandle) u32 {
        return self.tree.get(self.nodeIdx).range.startByte;
    }

    /// Returns the source byte offset immediately after this node.
    pub fn endByte(self: NodeHandle) u32 {
        return self.tree.get(self.nodeIdx).range.endByte;
    }

    /// Reports whether this node represents a parse error.
    pub fn hasError(self: NodeHandle) bool {
        return self.tree.get(self.nodeIdx).hasError;
    }

    /// Returns the parent node, or `null` at the root.
    pub fn parent(self: NodeHandle) ?NodeHandle {
        const p = self.tree.get(self.nodeIdx).parent;
        if (p == NO_NODE) return null;
        return NodeHandle{ .tree = self.tree, .nodeIdx = p, .arena = self.arena };
    }

    /// Returns the next sibling node, or `null` when none follows.
    pub fn nextSibling(self: NodeHandle) ?NodeHandle {
        const s = self.tree.get(self.nodeIdx).nextSibling;
        if (s == NO_NODE) return null;
        return NodeHandle{ .tree = self.tree, .nodeIdx = s, .arena = self.arena };
    }

    /// Returns the previous sibling node, or `null` when none precedes.
    pub fn prevSibling(self: NodeHandle) ?NodeHandle {
        const s = self.tree.get(self.nodeIdx).prevSibling;
        if (s == NO_NODE) return null;
        return NodeHandle{ .tree = self.tree, .nodeIdx = s, .arena = self.arena };
    }

    /// Returns the first child node, or `null` for a leaf.
    pub fn firstChild(self: NodeHandle) ?NodeHandle {
        const c = self.tree.get(self.nodeIdx).firstChild;
        if (c == NO_NODE) return null;
        return NodeHandle{ .tree = self.tree, .nodeIdx = c, .arena = self.arena };
    }

    /// Sets or replaces an attribute value on this node.
    pub fn setAttr(self: NodeHandle, name: []const u8, value: []const u8) !void {
        if (self.arena) |a| {
            const treeMut = @constCast(self.tree);
            try treeMut.setAttribute(a.allocator(), self.nodeIdx, name, value);
        }
    }

    /// Removes attr.
    pub fn removeAttr(self: NodeHandle, name: []const u8) !void {
        if (self.arena) |a| {
            const treeMut = @constCast(self.tree);
            try treeMut.removeAttribute(a.allocator(), self.nodeIdx, name);
        }
    }

    /// Replaces the text content of this node.
    pub fn replaceText(self: NodeHandle, newText: []const u8) !void {
        if (self.arena) |a| {
            const al = a.allocator();
            const treeMut = @constCast(self.tree);
            const duped = try al.dupe(u8, newText);
            const node = treeMut.getMut(self.nodeIdx);
            if (node.kind == .text) {
                node.data = duped;
            } else {
                // Clear existing children and append a new text child
                node.firstChild = NO_NODE;
                node.lastChild = NO_NODE;
                const txtIdx = try treeMut.append(al, .{
                    .kind = .text,
                    .data = duped,
                });
                treeMut.appendChild(self.nodeIdx, txtIdx);
            }
        }
    }
};
pub const Handle = NodeHandle;
pub const Kind = ContentKind;

/// Parsed HTML or XML document with its source and arena.
pub const Document = struct {
    allocator: Allocator,
    arena: std.heap.ArenaAllocator,
    tree: Tree,
    /// Borrowed source text. `parse*` methods do not copy it, so the caller
    /// must keep the input alive for the document's lifetime. `parseStream`
    /// allocates the source inside `arena` and owns it.
    source: []const u8,
    kind: ContentKind,

    /// Releases the DOM arena and every value returned by document methods.
    /// Borrowed handles and extractor results become invalid.
    pub fn deinit(self: *Document) void {
        self.arena.deinit();
    }

    fn arenaAllocator(self: *const Document) Allocator {
        return @constCast(&self.arena).allocator();
    }

    /// Extracts the document title into the document arena.
    pub fn title(self: *const Document) ![]const u8 {
        const meta = try extract.extractMetadata(&self.tree, self.arenaAllocator());
        return meta.title;
    }

    /// Extracts document metadata.
    pub fn metadata(self: *const Document) !extract.Metadata {
        return extract.extractMetadata(&self.tree, self.arenaAllocator());
    }

    /// Extracts all links from the document.
    pub fn links(self: *const Document) ![]extract.Link {
        return extract.extractLinks(&self.tree, self.arenaAllocator());
    }

    /// Extracts all forms from the document.
    pub fn forms(self: *const Document) ![]extract.Form {
        return extract.extractForms(&self.tree, self.arenaAllocator());
    }

    /// Extracts all images from the document.
    pub fn images(self: *const Document) ![]extract.Image {
        return extract.extractImages(&self.tree, self.arenaAllocator());
    }

    /// Extracts script references from the document.
    pub fn scripts(self: *const Document) ![]extract.ScriptRef {
        return extract.extractScripts(&self.tree, self.arenaAllocator());
    }

    /// Extracts stylesheet references from the document.
    pub fn stylesheets(self: *const Document) ![]extract.StyleRef {
        return extract.extractStylesheets(&self.tree, self.arenaAllocator());
    }

    /// Extracts all visible text from the document into a new buffer.
    pub fn text(self: *const Document) ![]u8 {
        return extract.extractText(&self.tree, self.arenaAllocator());
    }

    /// Selects all nodes matching `cssSelector` in document order.
    pub fn select(self: *const Document, cssSelector: []const u8) !NodeList {
        const al = self.arenaAllocator();
        var parsed = try selector.parseSelector(al, cssSelector);
        defer parsed.deinit();
        const matches = try selector.selectAll(al, &self.tree, 0, &parsed);
        return NodeList{
            .allocator = al,
            .tree = &self.tree,
            .nodes = matches,
            .arena = @constCast(&self.arena),
        };
    }

    /// Returns the first node matching `cssSelector`, or `null`.
    pub fn selectFirst(self: *const Document, cssSelector: []const u8) !?NodeHandle {
        const al = self.arenaAllocator();
        var parsed = try selector.parseSelector(al, cssSelector);
        defer parsed.deinit();
        if (try selector.selectFirst(al, &self.tree, 0, &parsed)) |idx| {
            return NodeHandle{
                .tree = &self.tree,
                .nodeIdx = idx,
                .arena = @constCast(&self.arena),
            };
        }
        return null;
    }

    /// Returns element By identifier without invoking CSS selector parsing.
    pub fn getElementById(self: *const Document, id: []const u8) !?NodeHandle {
        const idx = (try self.tree.getElementById(self.arenaAllocator(), 0, id)) orelse return null;
        return NodeHandle{
            .tree = &self.tree,
            .nodeIdx = idx,
            .arena = @constCast(&self.arena),
        };
    }

    /// Serializes the document (or document fragment) back to canonical HTML.
    pub fn serialize(self: *const Document) ![]u8 {
        return self.tree.serialize(self.arenaAllocator(), 0);
    }

    /// Finds all non-overlapping matches of a regular expression pattern within the document's text.
    pub fn findTextRegex(self: *const Document, pattern: []const u8) ![][]const u8 {
        const al = self.arenaAllocator();
        const fullText = try self.text();
        var re = try regexMod.compile(al, pattern);
        defer re.deinit();

        const matches = try re.findAll(al, fullText, .{});
        const slices = try al.alloc([]const u8, matches.len);
        for (matches, 0..) |m, i| {
            slices[i] = m.slice;
        }
        return slices;
    }

    /// Extracts all document links whose href matches the given regular expression pattern.
    pub fn extractLinksMatching(self: *const Document, pattern: []const u8) ![]extract.Link {
        const al = self.arenaAllocator();
        const allLinks = try self.links();
        var re = try regexMod.compile(al, pattern);
        defer re.deinit();

        var matched: std.ArrayList(extract.Link) = .empty;
        errdefer matched.deinit(al);

        for (allLinks) |link| {
            if (re.isMatch(link.href, .{})) {
                try matched.append(al, link);
            }
        }
        return matched.toOwnedSlice(al);
    }

    /// Returns the root NodeHandle of the document.
    pub fn root(self: *const Document) NodeHandle {
        return NodeHandle{
            .tree = &self.tree,
            .nodeIdx = 0,
            .arena = @constCast(&self.arena),
        };
    }

    /// Computes an incremental edit descriptor between current source and new source.
    pub fn computeEdit(self: *const Document, startByte: usize, oldLen: usize, newLen: usize, newSource: []const u8) TextEdit {
        return computeEditFor(self.source, startByte, oldLen, newLen, newSource);
    }

    /// Incrementally updates the document with new source content.
    /// Computes changed token ranges between the previous and new HTML source,
    /// then rebuilds the DOM in a fresh arena. Re-query after updating:
    /// prior handles are invalidated. Returns the number of changed ranges.
    pub fn incrementalUpdate(self: *Document, newSource: []const u8) !usize {
        const changed = try html.changedRanges(self.allocator, self.source, newSource);
        // Build replacement arena & tree first so any parse/OOM error leaves
        // `self` intact instead of dangling a deinitialized arena.
        var newArena = std.heap.ArenaAllocator.init(self.allocator);
        errdefer newArena.deinit();
        const al = newArena.allocator();
        const newTree = switch (self.kind) {
            .xml => try xml.parse(al, newSource, .{}),
            else => try html.parse(al, newSource, .{}),
        };
        self.arena.deinit();
        self.arena = newArena;
        self.tree = newTree;
        self.source = newSource;
        return changed;
    }
};

/// Stateful HTML or XML document parser.
pub const Parser = struct {
    allocator: Allocator,
    config: ParserConfig,

    /// Creates a parser bound to `allocator` and `cfg`. The parser itself
    /// allocates nothing; returned documents own an arena backed by
    /// `allocator` and must be released with `deinit`.
    pub fn init(allocator: Allocator, cfg: ParserConfig) Parser {
        return .{
            .allocator = allocator,
            .config = cfg,
        };
    }

    /// Parses `source` into a `Document`, selecting HTML or XML according to
    /// `config.detectContentType`. When detection is disabled, HTML is used.
    /// The returned document owns an arena backed by the parser allocator;
    /// call `deinit` when finished.
    pub fn parse(self: *const Parser, source: []const u8, contentType: ?[]const u8) !Document {
        const k = if (self.config.detectContentType) detectKind(source, contentType) else ContentKind.html;
        return switch (k) {
            .html => self.parseHtml(source),
            .xml, .rss, .atom, .sitemap => self.parseXml(source),
            else => self.parseHtml(source),
        };
    }

    /// Parses HTML.
    pub fn parseHtml(self: *const Parser, source: []const u8) !Document {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        errdefer arena.deinit();
        const al = arena.allocator();
        const t = try html.parse(al, source, self.config.limits);
        return Document{
            .allocator = self.allocator,
            .arena = arena,
            .tree = t,
            .source = source,
            .kind = .html,
        };
    }

    /// Parses XML using the configured `limits`. The returned document owns an
    /// arena backed by the parser allocator; call `deinit` when finished.
    pub fn parseXml(self: *const Parser, source: []const u8) !Document {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        errdefer arena.deinit();
        const al = arena.allocator();
        const t = try xml.parse(al, source, .{
            .maxInputSize = self.config.limits.maxInputSize,
            .maxNodes = self.config.limits.maxNodes,
            .maxDepth = self.config.limits.maxDepth,
            .maxAttrs = self.config.limits.maxAttrs,
            .maxAttrValue = self.config.limits.maxAttrValue,
        });
        return Document{
            .allocator = self.allocator,
            .arena = arena,
            .tree = t,
            .source = source,
            .kind = .xml,
        };
    }

    /// Streaming parse directly from a std.Io.Reader up to maxSize bytes.
    pub fn parseStream(self: *const Parser, reader: *std.Io.Reader, maxSize: usize) !Document {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        errdefer arena.deinit();
        const al = arena.allocator();

        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(al);

        var chunkBuf: [4096]u8 = undefined;
        var totalRead: usize = 0;
        while (true) {
            const n = reader.readSliceShort(&chunkBuf) catch |err| return err;
            if (n == 0) break;
            totalRead = std.math.add(usize, totalRead, n) catch return error.InputTooLarge;
            if (totalRead > maxSize) return error.InputTooLarge;
            try buf.appendSlice(al, chunkBuf[0..n]);
        }

        const source = try buf.toOwnedSlice(al);
        const t = try html.parse(al, source, self.config.limits);
        return Document{
            .allocator = self.allocator,
            .arena = arena,
            .tree = t,
            .source = source,
            .kind = .html,
        };
    }

    /// Parses feed.
    pub fn parseFeed(self: *const Parser, source: []const u8, contentType: ?[]const u8) !feed.Feed {
        return feed.parse(self.allocator, source, contentType);
    }

    /// Parses robots.
    pub fn parseRobots(self: *const Parser, source: []const u8) !robots.RobotsFile {
        return robots.parse(self.allocator, source);
    }

    /// Parses sitemap.
    pub fn parseSitemap(self: *const Parser, source: []const u8) !sitemap.Sitemap {
        return sitemap.parse(self.allocator, source);
    }

    /// Parses selector.
    pub fn parseSelector(self: *const Parser, sel: []const u8) !selector.ParsedSelector {
        return selector.parseSelector(self.allocator, sel);
    }
};

test "parser config applies limits to XML and can disable detection" {
    if (builtin.cpu.arch == .wasm32) return;
    const a = std.testing.allocator;

    const limited = Parser.init(a, .{ .limits = .{ .maxInputSize = 6 } });
    try std.testing.expectError(error.InputTooLarge, limited.parseXml("<root/>"));

    const html_only = Parser.init(a, .{ .detectContentType = false });
    var doc = try html_only.parse("<?xml version=\"1.0\"?><root/>", "application/xml");
    defer doc.deinit();
    try std.testing.expectEqual(ContentKind.html, doc.kind);
}

test "edit vocabulary tracks points across replacement" {
    const oldS = "hello\nworld";
    const newS = "hello\nbeautiful world";
    const edit = computeEditFor(oldS, 6, 0, 10, newS);
    try std.testing.expectEqual(@as(u32, 6), edit.startByte);
    try std.testing.expectEqual(@as(u32, 6), edit.oldEndByte);
    try std.testing.expectEqual(@as(u32, 16), edit.newEndByte);
    try std.testing.expectEqual(@as(u32, 1), edit.startPoint.row);
    try std.testing.expectEqual(@as(u32, 0), edit.startPoint.column);
}

test "incremental update reparses and reports changed ranges" {
    const a = std.testing.allocator;
    var doc = try Parser.init(a, .{}).parseHtml("<p>one</p>");
    defer doc.deinit();
    const changed = try doc.incrementalUpdate("<p>one</p><p>two</p>");
    try std.testing.expect(changed > 0);
    var paras = try doc.select("p");
    defer paras.deinit();
    try std.testing.expectEqual(@as(usize, 2), paras.len());
}

test "document regex text search and link extraction" {
    const a = std.testing.allocator;
    const htmlSnippet =
        \\<html>
        \\<head><title>Test Page</title></head>
        \\<body>
        \\  <p>User order #12345 completed, tracking code TRK-9876.</p>
        \\  <a href="https://example.com/item/100">Item 100</a>
        \\  <a href="https://example.com/item/200">Item 200</a>
        \\  <a href="https://other.org/about">About</a>
        \\</body>
        \\</html>
    ;

    var doc = try Parser.init(a, .{}).parseHtml(htmlSnippet);
    defer doc.deinit();

    // Regex text matching
    const orderMatches = try doc.findTextRegex("#[0-9]+");
    try std.testing.expectEqual(@as(usize, 1), orderMatches.len);
    try std.testing.expectEqualStrings("#12345", orderMatches[0]);

    const trkMatches = try doc.findTextRegex("TRK-[0-9]+");
    try std.testing.expectEqual(@as(usize, 1), trkMatches.len);
    try std.testing.expectEqualStrings("TRK-9876", trkMatches[0]);

    // Regex link matching
    const itemLinks = try doc.extractLinksMatching("^https://example\\.com/item/[0-9]+$");
    try std.testing.expectEqual(@as(usize, 2), itemLinks.len);
    try std.testing.expectEqualStrings("https://example.com/item/100", itemLinks[0].href);
    try std.testing.expectEqualStrings("https://example.com/item/200", itemLinks[1].href);
}

test "native incremental update reports changed ranges and updates DOM" {
    if (builtin.cpu.arch == .wasm32) return;
    const a = std.testing.allocator;
    const parser = Parser.init(a, .{});
    var doc = try parser.parseHtml("<div><span>hi</span></div>");
    defer doc.deinit();

    const changed = try doc.incrementalUpdate("<div><span>hello</span></div>");
    try std.testing.expect(changed > 0);
    const spanText = try doc.text();
    try std.testing.expectEqualStrings("hello", spanText);
}

/// Classifies `source` and optional `contentType` as HTML, XML, or another document kind.
pub fn detectKind(source: []const u8, contentType: ?[]const u8) ContentKind {
    if (contentType) |ct| {
        if (std.ascii.findIgnoreCase(ct, "html") != null) return .html;
        if (std.ascii.findIgnoreCase(ct, "rss") != null) return .rss;
        if (std.ascii.findIgnoreCase(ct, "atom") != null) return .atom;
        if (jsonMedia.isJsonMediaType(ct)) return .jsonFeed;
        if (std.ascii.findIgnoreCase(ct, "xml") != null) return .xml;
    }
    const trimmed = std.mem.trim(u8, source, " \t\r\n");
    if (std.mem.startsWith(u8, trimmed, "<!DOCTYPE html") or std.mem.startsWith(u8, trimmed, "<html") or std.mem.startsWith(u8, trimmed, "<!doctype html")) return .html;
    if (std.mem.startsWith(u8, trimmed, "<?xml") or std.mem.startsWith(u8, trimmed, "<")) return .xml;
    if (std.mem.startsWith(u8, trimmed, "{")) return .jsonFeed;
    return .unknown;
}
