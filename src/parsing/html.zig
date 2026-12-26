//! Native HTML5 tokenizer and DOM builder.
//!
//! Tokenizes HTML source into tags, text, comments, processing instructions,
//! and declarations in a single pass with byte ranges and line/column points.
//! The DOM builder consumes those tokens directly, applying HTML5 semantics:
//! void elements, raw-text elements (script/style), attribute parsing
//! (quoted/unquoted/boolean), case-insensitive tag matching, source range
//! tracking, and graceful recovery for malformed input.

const std = @import("std");
const Allocator = std.mem.Allocator;
const dom = @import("dom.zig");
const z = @import("zigantic");
const Tree = dom.Tree;
const Node = dom.Node;
const Attribute = dom.Attribute;
const SourceRange = dom.SourceRange;
const SourcePoint = dom.SourcePoint;
const NO_NODE = dom.NO_NODE;

const HtmlTokenKind = enum {
    openTag,
    closeTag,
    selfcloseTag,
    comment,
    doctype,
    pi,
    text,
};

const HtmlToken = struct {
    kind: HtmlTokenKind,
    start: u32,
    end: u32,
    start_point: SourcePoint,
    end_point: SourcePoint,

    fn range(self: HtmlToken) SourceRange {
        return .{
            .startByte = self.start,
            .endByte = self.end,
            .startPoint = self.start_point,
            .endPoint = self.end_point,
        };
    }
};

const ScanResult = struct {
    tokens: []HtmlToken,
    /// Whether error is present.
    hasError: bool,
};

fn stepPoint(pt: *SourcePoint, byte: u8) void {
    if (byte == '\n') {
        pt.row += 1;
        pt.column = 0;
    } else {
        pt.column += 1;
    }
}

fn scanHtmlTokens(allocator: Allocator, source: []const u8) !ScanResult {
    var out: std.ArrayList(HtmlToken) = .empty;
    errdefer out.deinit(allocator);

    var hasError = false;
    var i: usize = 0;
    var pt: SourcePoint = .{};

    while (i < source.len) {
        if (source[i] == '<') {
            if (i + 4 <= source.len and std.mem.eql(u8, source[i .. i + 4], "<!--")) {
                const start: u32 = @intCast(i);
                const startPt = pt;
                var j = i + 4;
                pt.column += 4;
                var closed = false;
                while (j < source.len) {
                    if (j + 3 <= source.len and std.mem.eql(u8, source[j .. j + 3], "-->")) {
                        j += 3;
                        pt.column += 3;
                        closed = true;
                        break;
                    }
                    stepPoint(&pt, source[j]);
                    j += 1;
                }
                if (!closed) hasError = true;
                try out.append(allocator, .{
                    .kind = .comment,
                    .start = start,
                    .end = @intCast(j),
                    .start_point = startPt,
                    .end_point = pt,
                });
                i = j;
                continue;
            }

            if (i + 9 <= source.len and std.ascii.eqlIgnoreCase(source[i .. i + 9], "<!doctype")) {
                const start: u32 = @intCast(i);
                const startPt = pt;
                var j = i;
                var closed = false;
                while (j < source.len) {
                    const b = source[j];
                    stepPoint(&pt, b);
                    j += 1;
                    if (b == '>') {
                        closed = true;
                        break;
                    }
                }
                if (!closed) hasError = true;
                try out.append(allocator, .{
                    .kind = .doctype,
                    .start = start,
                    .end = @intCast(j),
                    .start_point = startPt,
                    .end_point = pt,
                });
                i = j;
                continue;
            }

            if (i + 2 <= source.len and source[i + 1] == '?') {
                const start: u32 = @intCast(i);
                const startPt = pt;
                var j = i + 2;
                pt.column += 2;
                var closed = false;
                while (j < source.len) {
                    if (j + 2 <= source.len and source[j] == '?' and source[j + 1] == '>') {
                        j += 2;
                        pt.column += 2;
                        closed = true;
                        break;
                    }
                    stepPoint(&pt, source[j]);
                    j += 1;
                }
                if (!closed) hasError = true;
                try out.append(allocator, .{
                    .kind = .pi,
                    .start = start,
                    .end = @intCast(j),
                    .start_point = startPt,
                    .end_point = pt,
                });
                i = j;
                continue;
            }

            if (i + 2 <= source.len and source[i + 1] == '/') {
                const start: u32 = @intCast(i);
                const startPt = pt;
                var j = i + 2;
                pt.column += 2;
                var closed = false;
                while (j < source.len) {
                    const b = source[j];
                    stepPoint(&pt, b);
                    j += 1;
                    if (b == '>') {
                        closed = true;
                        break;
                    }
                }
                if (!closed) hasError = true;
                try out.append(allocator, .{
                    .kind = .closeTag,
                    .start = start,
                    .end = @intCast(j),
                    .start_point = startPt,
                    .end_point = pt,
                });
                i = j;
                continue;
            }

            if (i + 1 < source.len and (std.ascii.isAlphabetic(source[i + 1]) or source[i + 1] == '!')) {
                const start: u32 = @intCast(i);
                const startPt = pt;
                var j = i + 1;
                pt.column += 1;
                var quote: u8 = 0;
                var closed = false;
                var selfClose = false;
                while (j < source.len) {
                    const b = source[j];
                    stepPoint(&pt, b);
                    j += 1;
                    if (quote != 0) {
                        if (b == quote) quote = 0;
                    } else if (b == '"' or b == '\'') {
                        quote = b;
                    } else if (b == '>') {
                        closed = true;
                        selfClose = j >= start + 2 and source[j - 2] == '/';
                        break;
                    }
                }
                if (!closed) hasError = true;
                try out.append(allocator, .{
                    .kind = if (selfClose) .selfcloseTag else .openTag,
                    .start = start,
                    .end = @intCast(j),
                    .start_point = startPt,
                    .end_point = pt,
                });
                i = j;
                continue;
            }
        }

        const start: u32 = @intCast(i);
        const startPt = pt;
        stepPoint(&pt, source[i]);
        i += 1;
        while (i < source.len and source[i] != '<') {
            stepPoint(&pt, source[i]);
            i += 1;
        }
        try out.append(allocator, .{
            .kind = .text,
            .start = start,
            .end = @intCast(i),
            .start_point = startPt,
            .end_point = pt,
        });
    }

    return .{
        .tokens = try out.toOwnedSlice(allocator),
        .hasError = hasError,
    };
}

/// Advances `point` over `source[start..]`.
fn advancePoint(source: []const u8, start: usize, point: SourcePoint) SourcePoint {
    var p = point;
    var i = start;
    while (i < source.len) : (i += 1) {
        stepPoint(&p, source[i]);
    }
    return p;
}

/// Point at the end of the document.
fn sourceEndPoint(source: []const u8, tokens: []const HtmlToken) SourcePoint {
    var end: usize = 0;
    var point: SourcePoint = .{};
    for (tokens) |tok| {
        if (tok.end >= end) {
            end = tok.end;
            point = tok.end_point;
        }
    }
    return advancePoint(source, end, point);
}

/// Computes the number of changed token regions between `oldSrc` and `newSrc`.
pub fn changedRanges(allocator: Allocator, oldSrc: []const u8, newSrc: []const u8) !usize {
    const oldScan = try scanHtmlTokens(allocator, oldSrc);
    defer allocator.free(oldScan.tokens);
    const newScan = try scanHtmlTokens(allocator, newSrc);
    defer allocator.free(newScan.tokens);

    const oldToks = oldScan.tokens;
    const newToks = newScan.tokens;

    var prefix: usize = 0;
    while (prefix < oldToks.len and prefix < newToks.len) : (prefix += 1) {
        const a = oldToks[prefix];
        const b = newToks[prefix];
        if (a.kind != b.kind) break;
        if (!std.mem.eql(u8, oldSrc[a.start..a.end], newSrc[b.start..b.end])) break;
    }

    if (prefix == oldToks.len and prefix == newToks.len) return 0;

    var suffix: usize = 0;
    while (suffix < oldToks.len - prefix and suffix < newToks.len - prefix) : (suffix += 1) {
        const a = oldToks[oldToks.len - 1 - suffix];
        const b = newToks[newToks.len - 1 - suffix];
        if (a.kind != b.kind) break;
        if (!std.mem.eql(u8, oldSrc[a.start..a.end], newSrc[b.start..b.end])) break;
    }

    const oldDiff = oldToks.len - prefix - suffix;
    const newDiff = newToks.len - prefix - suffix;
    return @max(oldDiff, newDiff);
}
/// Validation schema for `Limits`.
pub const LimitsSchema = z.objectOf(.{
    // Maximum source size in bytes. Defaults to 64 MiB.
    .maxInputSize = z.withDefault(z.positiveInt(usize, .{}), 64 * 1024 * 1024),
    // Maximum number of nodes. Defaults to `dom.MAX_NODES`.
    .maxNodes = z.withDefault(z.integer(u32, .{ .min = 1, .max = dom.MAX_NODES }), dom.MAX_NODES),
    // Maximum element nesting depth. Defaults to `dom.MAX_DEPTH`.
    .maxDepth = z.withDefault(z.integer(u32, .{ .min = 1, .max = dom.MAX_DEPTH }), dom.MAX_DEPTH),
    // Maximum attributes per element. Defaults to `256`.
    .maxAttrs = z.withDefault(z.positiveInt(u32, .{}), 256),
    // Maximum size of one attribute value in bytes. Defaults to `8192`.
    .maxAttrValue = z.withDefault(z.positiveInt(usize, .{}), 8192),
    // Maximum size of one raw-text block in bytes. Defaults to 4 MiB.
    .maxTextBlock = z.withDefault(z.positiveInt(usize, .{}), 4 * 1024 * 1024),
}, .{});
/// Limits for the HTML parser.
pub const Limits = LimitsSchema.Value;

/// HTML parsing errors.
pub const ParseError = error{
    OutOfMemory,
    TooManyNodes,
    TooDeep,
    TooManyAttributes,
    InputTooLarge,
    InvalidLimits,
};

/// HTML void elements — never have children per the HTML5 spec.
const VOID_ELEMENTS = std.StaticStringMap(void).initComptime(.{
    .{ "area", {} },  .{ "base", {} }, .{ "br", {} },    .{ "col", {} },
    .{ "embed", {} }, .{ "hr", {} },   .{ "img", {} },   .{ "input", {} },
    .{ "link", {} },  .{ "meta", {} }, .{ "param", {} }, .{ "source", {} },
    .{ "track", {} }, .{ "wbr", {} },
});

/// Elements whose content is raw text (no child tags parsed inside).
const RAW_TEXT_ELEMENTS = std.StaticStringMap(void).initComptime(.{
    .{ "script", {} }, .{ "style", {} }, .{ "textarea", {} }, .{ "title", {} },
});

/// Parses HTML into a document tree using `arena`.
pub fn parse(arena: Allocator, htmlSrc: []const u8, limits: Limits) ParseError!Tree {
    var scratch: [4096]u8 = undefined;
    const issue = z.checkFirst(LimitsSchema, limits, &scratch, .{}) catch
        return error.InvalidLimits;
    if (issue != null) return error.InvalidLimits;
    if (htmlSrc.len > limits.maxInputSize or htmlSrc.len > std.math.maxInt(u32)) return error.InputTooLarge;
    var tree = try Tree.initCapacity(arena, @min(htmlSrc.len / 16 + 4, limits.maxNodes));
    errdefer tree.deinit(arena);
    const scan = try scanHtmlTokens(arena, htmlSrc);
    const tokens = scan.tokens;
    const source_end = sourceEndPoint(htmlSrc, tokens);
    const root = try tree.append(arena, .{
        .kind = .document,
        .range = .{
            .startByte = 0,
            .endByte = @intCast(htmlSrc.len),
            .startPoint = .{ .row = 0, .column = 0 },
            .endPoint = source_end,
        },
    });
    var builder = Builder{
        .arena = arena,
        .tree = &tree,
        .openStack = .empty,
        .limits = limits,
    };
    try builder.openStack.append(arena, root);
    try builder.runTokens(htmlSrc, tokens, scan.hasError, source_end);
    return tree;
}

const Builder = struct {
    arena: Allocator,
    tree: *Tree,
    openStack: std.ArrayList(u32),
    limits: Limits,

    fn currentParent(self: *const Builder) u32 {
        return if (self.openStack.items.len > 0)
            self.openStack.items[self.openStack.items.len - 1]
        else
            0;
    }

    fn depth(self: *const Builder) u32 {
        return @intCast(self.openStack.items.len);
    }

    fn runTokens(self: *Builder, src: []const u8, tokens: []const HtmlToken, hadError: bool, source_end: SourcePoint) ParseError!void {
        self.tree.getMut(self.openStack.items[0]).hasError = hadError;
        var covered: usize = 0;
        var covered_point: SourcePoint = .{};
        var ti: usize = 0;
        while (ti < tokens.len) {
            const tok = tokens[ti];
            if (tok.start > covered) {
                try self.appendText(src[covered..tok.start], covered, tok.start, covered_point, tok.start_point, true);
                covered = tok.start;
                covered_point = tok.start_point;
            }
            switch (tok.kind) {
                .text => {
                    try self.appendText(src[tok.start..tok.end], tok.start, tok.end, tok.start_point, tok.end_point, false);
                    ti += 1;
                },
                .comment => {
                    const raw = src[tok.start..tok.end];
                    const data = if (raw.len >= 7 and std.mem.eql(u8, raw[0..4], "<!--") and std.mem.endsWith(u8, raw, "-->"))
                        raw[4 .. raw.len - 3]
                    else
                        raw;
                    const idx = try self.tree.append(self.arena, .{
                        .kind = .comment,
                        .data = data,
                        .range = tok.range(),
                    });
                    self.tree.appendChild(self.currentParent(), idx);
                    ti += 1;
                },
                .doctype => {
                    const idx = try self.tree.append(self.arena, .{
                        .kind = .doctype,
                        .data = "html",
                        .range = tok.range(),
                    });
                    self.tree.appendChild(self.currentParent(), idx);
                    ti += 1;
                },
                .pi => {
                    ti += 1;
                },
                .selfcloseTag => {
                    const info = try self.parseTagToken(src[tok.start..tok.end], tok.start, src);
                    const nodeIdx = try self.tree.append(self.arena, .{
                        .kind = .element,
                        .tag = info.tag,
                        .attrs = info.attrs,
                        .range = tok.range(),
                    });
                    self.tree.appendChild(self.currentParent(), nodeIdx);
                    ti += 1;
                },
                .openTag => {
                    const info = try self.parseTagToken(src[tok.start..tok.end], tok.start, src);
                    if (self.depth() >= self.limits.maxDepth) return error.TooDeep;
                    const nodeIdx = try self.tree.append(self.arena, .{
                        .kind = .element,
                        .tag = info.tag,
                        .attrs = info.attrs,
                        .range = tok.range(),
                    });
                    self.tree.appendChild(self.currentParent(), nodeIdx);
                    if (VOID_ELEMENTS.has(info.tag)) {
                        ti += 1;
                        continue;
                    }
                    try self.openStack.append(self.arena, nodeIdx);
                    if (RAW_TEXT_ELEMENTS.has(info.tag)) {
                        var j = ti + 1;
                        var closeIdx: ?usize = null;
                        while (j < tokens.len) : (j += 1) {
                            if (tokens[j].kind == .closeTag and closeTagNameEql(src[tokens[j].start..tokens[j].end], info.tag)) {
                                closeIdx = j;
                                break;
                            }
                        }
                        const contentEnd = if (closeIdx) |cj| tokens[cj].start else src.len;
                        const contentEndPoint = if (closeIdx) |cj| tokens[cj].start_point else source_end;
                        if (contentEnd > tok.end) {
                            const rawContent = src[tok.end..contentEnd];
                            if (rawContent.len > self.limits.maxTextBlock) return error.InputTooLarge;
                            const txtIdx = try self.tree.append(self.arena, .{
                                .kind = .text,
                                .data = rawContent,
                                .range = .{
                                    .startByte = @intCast(tok.end),
                                    .endByte = @intCast(contentEnd),
                                    .startPoint = tok.end_point,
                                    .endPoint = contentEndPoint,
                                },
                            });
                            self.tree.appendChild(nodeIdx, txtIdx);
                        }
                        if (closeIdx) |cj| {
                            self.tree.getMut(nodeIdx).range.endByte = @intCast(tokens[cj].end);
                            self.tree.getMut(nodeIdx).range.endPoint = tokens[cj].end_point;
                            covered = tokens[cj].end;
                            covered_point = tokens[cj].end_point;
                            ti = cj + 1;
                        } else {
                            self.tree.getMut(nodeIdx).range.endByte = @intCast(src.len);
                            self.tree.getMut(nodeIdx).range.endPoint = source_end;
                            covered = src.len;
                            covered_point = source_end;
                            ti = tokens.len;
                        }
                        _ = self.openStack.pop();
                        continue;
                    }
                    ti += 1;
                },
                .closeTag => {
                    const name = closeTagName(src[tok.start..tok.end]);
                    const tag = lowerBuf(self.arena, name) catch name;
                    self.popToTag(tag, tok.end, tok.end_point);
                    ti += 1;
                },
            }
            if (tok.end >= covered) {
                covered = tok.end;
                covered_point = tok.end_point;
            }
        }
        if (covered < src.len) {
            try self.appendText(src[covered..], covered, src.len, covered_point, source_end, true);
        }
        if (self.openStack.items.len > 1) {
            self.tree.getMut(self.openStack.items[0]).hasError = true;
        }
    }

    fn appendText(self: *Builder, raw: []const u8, start: usize, end: usize, start_point: SourcePoint, end_point: SourcePoint, isError: bool) ParseError!void {
        if (raw.len == 0) return;
        if (raw.len > self.limits.maxTextBlock) return error.InputTooLarge;
        const idx = try self.tree.append(self.arena, .{
            .kind = .text,
            .data = raw,
            .range = .{
                .startByte = @intCast(start),
                .endByte = @intCast(end),
                .startPoint = start_point,
                .endPoint = end_point,
            },
            .hasError = isError,
        });
        self.tree.appendChild(self.currentParent(), idx);
    }

    const TagInfo = struct {
        tag: []const u8,
        attrs: []const Attribute,
    };

    fn parseTagToken(self: *Builder, slice: []const u8, absStart: usize, src: []const u8) ParseError!TagInfo {
        _ = absStart;
        _ = src;
        var nameEnd: usize = 1;
        while (nameEnd < slice.len and !isTagNameEnd(slice[nameEnd])) : (nameEnd += 1) {}
        const tag = try lowerBuf(self.arena, slice[1..nameEnd]);
        var attrs: std.ArrayList(Attribute) = .empty;
        defer attrs.deinit(self.arena);
        var selfClosing = false;
        _ = try parseAttrs(self.arena, slice, nameEnd, &attrs, &selfClosing, self.limits);
        if (attrs.items.len > self.limits.maxAttrs) return error.TooManyAttributes;
        return .{ .tag = tag, .attrs = try attrs.toOwnedSlice(self.arena) };
    }

    fn closeTagName(slice: []const u8) []const u8 {
        var inner = slice;
        if (inner.len >= 2 and inner[0] == '<' and inner[1] == '/') inner = inner[2..];
        if (inner.len > 0 and inner[inner.len - 1] == '>') inner = inner[0 .. inner.len - 1];
        return std.mem.trim(u8, inner, " \t\r\n\x0C");
    }

    fn closeTagNameEql(slice: []const u8, tag: []const u8) bool {
        return std.ascii.eqlIgnoreCase(closeTagName(slice), tag);
    }

    fn popToTag(self: *Builder, tag: []const u8, endOffset: usize, end_point: SourcePoint) void {
        var k: usize = self.openStack.items.len;
        while (k > 0) : (k -= 1) {
            const idx = self.openStack.items[k - 1];
            const node = self.tree.getMut(idx);
            if (node.kind == .element and node.hasTag(tag)) {
                node.range.endByte = @intCast(endOffset);
                node.range.endPoint = end_point;
                self.openStack.shrinkRetainingCapacity(k - 1);
                return;
            }
        }
    }
};

fn parseAttrs(
    arena: Allocator,
    src: []const u8,
    start: usize,
    attrs: *std.ArrayList(Attribute),
    selfClosing: *bool,
    limits: Limits,
) ParseError!usize {
    var i = start;
    while (i < src.len) {
        while (i < src.len and std.ascii.isWhitespace(src[i])) : (i += 1) {}
        if (i >= src.len) break;

        if (src[i] == '>') {
            i += 1;
            break;
        }
        if (src[i] == '/' and i + 1 < src.len and src[i + 1] == '>') {
            selfClosing.* = true;
            i += 2;
            break;
        }

        const nameStart = i;
        while (i < src.len and !isAttrNameEnd(src[i])) : (i += 1) {}
        if (i == nameStart) {
            i += 1;
            continue;
        }
        const attrName = src[nameStart..i];

        while (i < src.len and std.ascii.isWhitespace(src[i])) : (i += 1) {}

        if (i >= src.len or src[i] != '=') {
            if (attrs.items.len >= limits.maxAttrs) return error.TooManyAttributes;
            try attrs.append(arena, .{ .name = attrName, .value = "" });
            continue;
        }
        i += 1;
        while (i < src.len and std.ascii.isWhitespace(src[i])) : (i += 1) {}

        var attrValue: []const u8 = "";
        if (i < src.len and (src[i] == '"' or src[i] == '\'')) {
            const quote = src[i];
            i += 1;
            const valStart = i;
            while (i < src.len and src[i] != quote) : (i += 1) {}
            attrValue = src[valStart..i];
            if (i < src.len) i += 1;
        } else {
            const valStart = i;
            while (i < src.len and !std.ascii.isWhitespace(src[i]) and src[i] != '>') : (i += 1) {}
            attrValue = src[valStart..i];
        }
        if (attrValue.len > limits.maxAttrValue) return error.InputTooLarge;
        if (attrs.items.len >= limits.maxAttrs) return error.TooManyAttributes;
        try attrs.append(arena, .{ .name = attrName, .value = attrValue });
    }
    return i;
}

fn isTagNameEnd(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\r' or c == '\n' or
        c == '\x0C' or c == '>' or c == '/' or c == 0;
}

fn isAttrNameEnd(c: u8) bool {
    return c == '=' or c == '>' or c == '/' or std.ascii.isWhitespace(c);
}

fn lowerBuf(arena: Allocator, s: []const u8) Allocator.Error![]u8 {
    return std.ascii.allocLowerString(arena, s);
}

test "html grammar tokenizes document structure" {
    const a = std.testing.allocator;
    const scan = try scanHtmlTokens(a, "<div class=\"x\">Hi<!--c--></div>");
    defer a.free(scan.tokens);
    try std.testing.expect(!scan.hasError);
    try std.testing.expectEqual(@as(usize, 4), scan.tokens.len);
}

test "html parses nested elements with attributes via syntax tree" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const al = arena.allocator();
    var tree = try parse(al, "<html><body><a href=\"/l\" class=\"x y\">Click</a><br><img src=\"i.png\"></body></html>", .{});
    const root = tree.get(0);
    try std.testing.expect(root.kind == .document);
    var foundA = false;
    var foundBr = false;
    for (tree.nodes.items) |n| {
        if (n.kind == .element and std.mem.eql(u8, n.tag, "a")) {
            foundA = true;
            try std.testing.expectEqualStrings("/l", n.attr("href").?);
            try std.testing.expect(n.hasClass("x"));
        }
        if (n.kind == .element and std.mem.eql(u8, n.tag, "br")) foundBr = true;
    }
    try std.testing.expect(foundA and foundBr);
}

test "html parser enforces configured input size before parsing" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    try std.testing.expectError(error.InputTooLarge, parse(arena.allocator(), "<p>x</p>", .{ .maxInputSize = 7 }));

    var arena2 = std.heap.ArenaAllocator.init(a);
    defer arena2.deinit();
    const tree = try parse(arena2.allocator(), "<p>x</p>", .{ .maxInputSize = 8 });
    try std.testing.expectEqual(@as(u32, 3), tree.len());
}

test "html flags malformed input with error recovery" {
    const a = std.testing.allocator;
    const scan = try scanHtmlTokens(a, "<div><span>oops");
    defer a.free(scan.tokens);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var tree = try parse(arena.allocator(), "<div><span>oops", .{});
    try std.testing.expect(tree.get(0).hasError or scan.hasError);
}

test "html lowercases element names with std.ascii" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const tree = try parse(arena.allocator(), "<DIV CLASS=\"X\">hi</DIV>", .{});
    var found = false;
    for (tree.nodes.items) |n| {
        if (n.kind == .element and std.mem.eql(u8, n.tag, "div")) found = true;
    }
    try std.testing.expect(found);
}

test "html tracks source ranges from syntax nodes" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const tree = try parse(arena.allocator(), "<p>hi</p>", .{});
    var foundP = false;
    for (tree.nodes.items) |n| {
        if (n.kind == .element and std.mem.eql(u8, n.tag, "p")) {
            foundP = true;
            try std.testing.expectEqual(@as(u32, 0), n.range.startByte);
            try std.testing.expect(n.range.endByte > n.range.startByte);
        }
    }
    try std.testing.expect(foundP);
}

test "html source points stay correct deep into a large document" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const al = arena.allocator();

    // Thousands of lines, so the last element's points come from a token far
    // from the start of the document.
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(al);
    var line: [64]u8 = undefined;
    for (0..4000) |i| {
        try src.appendSlice(al, try std.fmt.bufPrint(&line, "<p id=\"{d}\">line {d}</p>\n", .{ i, i }));
    }

    const tree = try parse(al, src.items, .{});

    var count: usize = 0;
    var last: SourceRange = undefined;
    for (tree.nodes.items) |n| {
        if (n.kind == .element and std.mem.eql(u8, n.tag, "p")) {
            count += 1;
            last = n.range;
        }
    }
    try std.testing.expectEqual(@as(usize, 4000), count);

    const start: usize = @intCast(last.startByte);
    const before = src.items[0..start];
    const start_line = (std.mem.lastIndexOfScalar(u8, before, '\n') orelse 0) + 1;
    try std.testing.expectEqual(@as(u32, @intCast(std.mem.count(u8, before, "\n"))), last.startPoint.row);
    try std.testing.expectEqual(@as(u32, @intCast(start - start_line)), last.startPoint.column);

    const end: usize = @intCast(last.endByte);
    const through = src.items[0..end];
    const end_line = (std.mem.lastIndexOfScalar(u8, through, '\n') orelse 0) + 1;
    try std.testing.expectEqual(@as(u32, @intCast(std.mem.count(u8, through, "\n"))), last.endPoint.row);
    try std.testing.expectEqual(@as(u32, @intCast(end - end_line)), last.endPoint.column);
}

test "html document end point includes trailing whitespace" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const tree = try parse(arena.allocator(), "<p>x</p>\n\n  ", .{});
    const root = tree.get(0);
    try std.testing.expectEqual(@as(u32, 2), root.range.endPoint.row);
    try std.testing.expectEqual(@as(u32, 2), root.range.endPoint.column);
}

test "html source points count bytes, not characters" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const tree = try parse(arena.allocator(), "<p>\u{e9}</p><p>x</p>", .{});
    var last: SourceRange = undefined;
    for (tree.nodes.items) |n| {
        if (n.kind == .element and std.mem.eql(u8, n.tag, "p")) last = n.range;
    }
    try std.testing.expectEqual(@as(u32, 0), last.startPoint.row);
    try std.testing.expectEqual(@as(u32, 9), last.startPoint.column);
}

test "html enforces maxAttrs during parsing and maxTextBlock on raw text" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.TooManyAttributes, parse(arena.allocator(), "<div a=1 b=2 c=3></div>", .{ .maxAttrs = 2 }));
    try std.testing.expectError(error.InputTooLarge, parse(arena.allocator(), "<script>0123456789</script>", .{ .maxTextBlock = 5 }));
}
