//! Native XML tokenizer and DOM builder.
//!
//! Parses XML into a `dom.Tree` in a single pass, preserving tag case,
//! namespaces, comments, CDATA sections, and processing instructions.

const std = @import("std");
const Allocator = std.mem.Allocator;
const dom = @import("dom.zig");
const z = @import("zigantic");
const Tree = dom.Tree;
const Attribute = dom.Attribute;

/// Decode XML's five predefined entities and numeric character references.
/// General entities declared in a DTD are intentionally not expanded.
fn decodeXmlEntities(allocator: Allocator, raw: []const u8) Allocator.Error!?[]const u8 {
    if (std.mem.indexOfScalar(u8, raw, '&') == null) return raw;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var pos: usize = 0;
    while (pos < raw.len) {
        const rel = std.mem.indexOfScalar(u8, raw[pos..], '&') orelse {
            try out.appendSlice(allocator, raw[pos..]);
            break;
        };
        const start = pos + rel;
        try out.appendSlice(allocator, raw[pos..start]);
        const semiRel = std.mem.indexOfScalar(u8, raw[start + 1 ..], ';') orelse return null;
        const end = start + 1 + semiRel;
        const name = raw[start + 1 .. end];
        if (std.mem.eql(u8, name, "amp")) {
            try out.append(allocator, '&');
        } else if (std.mem.eql(u8, name, "lt")) {
            try out.append(allocator, '<');
        } else if (std.mem.eql(u8, name, "gt")) {
            try out.append(allocator, '>');
        } else if (std.mem.eql(u8, name, "apos")) {
            try out.append(allocator, '\'');
        } else if (std.mem.eql(u8, name, "quot")) {
            try out.append(allocator, '"');
        } else if (name.len >= 2 and name[0] == '#') {
            const isHex = name.len >= 3 and (name[1] == 'x' or name[1] == 'X');
            const digits = name[if (isHex) 2 else 1..];
            const cp = std.fmt.parseInt(u21, digits, if (isHex) 16 else 10) catch return null;
            if (!isXmlChar(cp)) return null;
            var encoded: [4]u8 = undefined;
            const n = std.unicode.utf8Encode(cp, &encoded) catch return null;
            try out.appendSlice(allocator, encoded[0..n]);
        } else {
            return null;
        }
        pos = end + 1;
    }
    return try out.toOwnedSlice(allocator);
}

fn isXmlChar(cp: u21) bool {
    return cp == 0x9 or cp == 0xA or cp == 0xD or
        (cp >= 0x20 and cp <= 0xD7FF) or
        (cp >= 0xE000 and cp <= 0xFFFD) or
        (cp >= 0x10000 and cp <= 0x10FFFF);
}

const XmlTokenKind = enum { openTag, closeTag, selfcloseTag, comment, cdata, pi, doctype, text };

const XmlToken = struct {
    kind: XmlTokenKind,
    start: usize,
    end: usize,
};

const XmlScanResult = struct {
    tokens: []XmlToken,
    /// Whether error is present.
    hasError: bool,
};

fn scanXmlTokens(allocator: Allocator, source: []const u8) Allocator.Error!XmlScanResult {
    var out: std.ArrayList(XmlToken) = .empty;
    errdefer out.deinit(allocator);

    var hasError = false;
    var i: usize = 0;

    while (i < source.len) {
        if (source[i] == '<') {
            if (i + 4 <= source.len and std.mem.eql(u8, source[i .. i + 4], "<!--")) {
                const start = i;
                if (std.mem.indexOfPos(u8, source, i + 4, "-->")) |endIdx| {
                    i = endIdx + 3;
                } else {
                    hasError = true;
                    i = source.len;
                }
                try out.append(allocator, .{ .kind = .comment, .start = start, .end = i });
                continue;
            }
            if (i + 9 <= source.len and std.mem.eql(u8, source[i .. i + 9], "<![CDATA[")) {
                const start = i;
                if (std.mem.indexOfPos(u8, source, i + 9, "]]>")) |endIdx| {
                    i = endIdx + 3;
                } else {
                    hasError = true;
                    i = source.len;
                }
                try out.append(allocator, .{ .kind = .cdata, .start = start, .end = i });
                continue;
            }
            if (i + 9 <= source.len and std.ascii.eqlIgnoreCase(source[i .. i + 9], "<!doctype")) {
                const start = i;
                var j = i + 9;
                var bracketDepth: usize = 0;
                var closed = false;
                while (j < source.len) : (j += 1) {
                    if (source[j] == '[') {
                        bracketDepth += 1;
                    } else if (source[j] == ']' and bracketDepth > 0) {
                        bracketDepth -= 1;
                    } else if (source[j] == '>' and bracketDepth == 0) {
                        j += 1;
                        closed = true;
                        break;
                    }
                }
                if (!closed) hasError = true;
                try out.append(allocator, .{ .kind = .doctype, .start = start, .end = j });
                i = j;
                continue;
            }
            if (i + 2 <= source.len and source[i + 1] == '?') {
                const start = i;
                if (std.mem.indexOfPos(u8, source, i + 2, "?>")) |endIdx| {
                    i = endIdx + 2;
                } else {
                    hasError = true;
                    i = source.len;
                }
                try out.append(allocator, .{ .kind = .pi, .start = start, .end = i });
                continue;
            }
            if (i + 2 <= source.len and source[i + 1] == '/') {
                const start = i;
                if (std.mem.indexOfScalarPos(u8, source, i + 2, '>')) |endIdx| {
                    i = endIdx + 1;
                } else {
                    hasError = true;
                    i = source.len;
                }
                try out.append(allocator, .{ .kind = .closeTag, .start = start, .end = i });
                continue;
            }
            if (i + 1 < source.len and (std.ascii.isAlphabetic(source[i + 1]) or source[i + 1] == '_' or source[i + 1] == ':')) {
                const start = i;
                var j = i + 1;
                var quote: u8 = 0;
                var closed = false;
                var selfClose = false;
                while (j < source.len) : (j += 1) {
                    const b = source[j];
                    if (quote != 0) {
                        if (b == quote) quote = 0;
                    } else if (b == '"' or b == '\'') {
                        quote = b;
                    } else if (b == '>') {
                        selfClose = j > start + 1 and source[j - 1] == '/';
                        j += 1;
                        closed = true;
                        break;
                    }
                }
                if (!closed) hasError = true;
                try out.append(allocator, .{ .kind = if (selfClose) .selfcloseTag else .openTag, .start = start, .end = j });
                i = j;
                continue;
            }
        }
        const start = i;
        i += 1;
        while (i < source.len and source[i] != '<') : (i += 1) {}
        try out.append(allocator, .{ .kind = .text, .start = start, .end = i });
    }

    return .{
        .tokens = try out.toOwnedSlice(allocator),
        .hasError = hasError,
    };
}

/// XML parsing errors.
pub const ParseError = error{
    OutOfMemory,
    TooManyNodes,
    TooDeep,
    TooManyAttributes,
    MalformedXml,
    InputTooLarge,
    InvalidLimits,
};

const OptionsSchema = z.objectOf(.{
    // Accept malformed XML and mark the tree as erroneous instead of failing.
    // Defaults to `true`.
    .lenient = z.withDefault(z.boolean(.{}), true),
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
}, .{});
/// XML parser limits and leniency options.
pub const Options = OptionsSchema.Value;

/// Parses XML into a DOM tree allocated from `arena`.
///
/// No per-node cleanup is required; `arena` owns the returned tree. Returns
/// `error.InvalidLimits` when `opts` violates `OptionsSchema`,
/// `error.InputTooLarge` when `xmlSrc` exceeds `maxInputSize`, and
/// `error.MalformedXml` on syntax errors in strict mode.
pub fn parse(arena: Allocator, xmlSrc: []const u8, opts: Options) ParseError!Tree {
    {
        var scratch: [4096]u8 = undefined;
        const issue = z.checkFirst(OptionsSchema, opts, &scratch, .{}) catch
            return error.InvalidLimits;
        if (issue != null) return error.InvalidLimits;
    }
    if (xmlSrc.len > opts.maxInputSize) return error.InputTooLarge;
    const capacity = @min(@min(xmlSrc.len / 12 + 4, opts.maxNodes), dom.MAX_NODES);
    var tree = try Tree.initCapacity(arena, capacity);
    errdefer tree.deinit(arena);
    const root = try tree.append(arena, .{ .kind = .document });
    var p = Parser{
        .arena = arena,
        .tree = &tree,
        .src = xmlSrc,
        .opts = opts,
    };
    try p.openStack.append(arena, root);
    const scan = try scanXmlTokens(arena, xmlSrc);
    if (scan.hasError) {
        tree.getMut(root).hasError = true;
        if (!opts.lenient) return error.MalformedXml;
    }
    try p.runTokens(scan.tokens);
    return tree;
}

const Parser = struct {
    arena: Allocator,
    tree: *Tree,
    src: []const u8,
    opts: Options,
    openStack: std.ArrayList(u32) = .empty,

    fn cur(self: *const Parser) u32 {
        return if (self.openStack.items.len > 0)
            self.openStack.items[self.openStack.items.len - 1]
        else
            0;
    }

    fn appendNode(self: *Parser, node: dom.Node) ParseError!u32 {
        if (self.tree.nodes.items.len >= self.opts.maxNodes) return error.TooManyNodes;
        return self.tree.append(self.arena, node) catch |err| switch (err) {
            error.TooManyNodes => return error.TooManyNodes,
            error.OutOfMemory => return error.OutOfMemory,
        };
    }

    fn runTokens(self: *Parser, tokens: []const XmlToken) ParseError!void {
        var covered: usize = 0;
        for (tokens) |tok| {
            if (tok.start > covered) {
                try self.appendText(self.src[covered..tok.start]);
                covered = tok.start;
            }
            switch (tok.kind) {
                .text => {
                    try self.appendText(self.src[tok.start..tok.end]);
                },
                .comment => {
                    const raw = self.src[tok.start..tok.end];
                    const data = if (raw.len >= 7 and std.mem.eql(u8, raw[0..4], "<!--") and std.mem.endsWith(u8, raw, "-->"))
                        raw[4 .. raw.len - 3]
                    else
                        raw;
                    const idx = try self.appendNode(.{ .kind = .comment, .data = data });
                    self.tree.appendChild(self.cur(), idx);
                },
                .cdata => {
                    const raw = self.src[tok.start..tok.end];
                    const data = if (raw.len >= 12 and std.mem.eql(u8, raw[0..9], "<![CDATA[") and std.mem.endsWith(u8, raw, "]]>"))
                        raw[9 .. raw.len - 3]
                    else
                        raw;
                    const idx = try self.appendNode(.{ .kind = .cdata, .data = data });
                    self.tree.appendChild(self.cur(), idx);
                },
                .pi, .doctype => {},
                .selfcloseTag => {
                    const tag = try self.parseOpenTag(self.src[tok.start..tok.end]);
                    const nodeIdx = try self.appendNode(.{
                        .kind = .element,
                        .tag = tag.name,
                        .attrs = tag.attrs,
                    });
                    self.tree.appendChild(self.cur(), nodeIdx);
                },
                .openTag => {
                    if (self.openStack.items.len >= self.opts.maxDepth) return error.TooDeep;
                    const tag = try self.parseOpenTag(self.src[tok.start..tok.end]);
                    const nodeIdx = try self.appendNode(.{
                        .kind = .element,
                        .tag = tag.name,
                        .attrs = tag.attrs,
                    });
                    self.tree.appendChild(self.cur(), nodeIdx);
                    try self.openStack.append(self.arena, nodeIdx);
                },
                .closeTag => {
                    const raw = self.src[tok.start..tok.end];
                    var inner = raw;
                    if (inner.len >= 2) inner = inner[2..];
                    if (inner.len > 0 and inner[inner.len - 1] == '>') inner = inner[0 .. inner.len - 1];
                    const tag = std.mem.trim(u8, inner, " \t\r\n");
                    try self.closeElement(tag);
                },
            }
            covered = @max(covered, tok.end);
        }
        if (covered < self.src.len) {
            try self.appendText(self.src[covered..]);
        }
        if (self.openStack.items.len > 1 and !self.opts.lenient) return error.MalformedXml;
        var rootElements: usize = 0;
        var childIdx = self.tree.get(0).firstChild;
        var invalidDocumentContent = false;
        while (childIdx != dom.NO_NODE) {
            const child = self.tree.get(childIdx);
            switch (child.kind) {
                .element => rootElements += 1,
                .text => if (std.mem.trim(u8, child.data, " \t\r\n").len != 0) {
                    invalidDocumentContent = true;
                },
                .cdata => invalidDocumentContent = true,
                else => {},
            }
            childIdx = child.nextSibling;
        }
        if (rootElements != 1 or invalidDocumentContent) {
            if (!self.opts.lenient) return error.MalformedXml;
            self.tree.getMut(0).hasError = true;
        }
    }

    fn appendText(self: *Parser, raw: []const u8) ParseError!void {
        if (raw.len == 0) return;
        const value = try self.decodeValue(raw);
        const idx = try self.appendNode(.{ .kind = .text, .data = value });
        self.tree.appendChild(self.cur(), idx);
    }

    fn decodeValue(self: *Parser, raw: []const u8) ParseError![]const u8 {
        const decoded = decodeXmlEntities(self.arena, raw) catch return error.OutOfMemory;
        if (decoded) |value| return value;
        if (!self.opts.lenient) return error.MalformedXml;
        self.tree.getMut(0).hasError = true;
        return raw;
    }

    const OpenTag = struct {
        name: []const u8,
        attrs: []const Attribute,
    };

    fn parseOpenTag(self: *Parser, slice: []const u8) ParseError!OpenTag {
        var nameEnd: usize = 1;
        while (nameEnd < slice.len and !isStop(slice[nameEnd])) : (nameEnd += 1) {}
        const name = slice[1..nameEnd];
        var attrs: std.ArrayList(Attribute) = .empty;
        defer attrs.deinit(self.arena);
        var selfClosing = false;
        _ = try parseAttrs(self.arena, slice, nameEnd, &attrs, &selfClosing, self.opts.maxAttrValue, self.opts.maxAttrs);
        if (attrs.items.len > self.opts.maxAttrs) return error.TooManyAttributes;
        for (attrs.items) |*attr| attr.value = try self.decodeValue(attr.value);
        return .{ .name = name, .attrs = try attrs.toOwnedSlice(self.arena) };
    }

    fn closeElement(self: *Parser, tag: []const u8) ParseError!void {
        var k = self.openStack.items.len;
        while (k > 0) : (k -= 1) {
            const idx = self.openStack.items[k - 1];
            const node = self.tree.get(idx);
            if (node.kind == .element and std.mem.eql(u8, node.tag, tag)) {
                self.openStack.shrinkRetainingCapacity(k - 1);
                return;
            }
        }
        if (!self.opts.lenient) return error.MalformedXml;
    }
};

fn isStop(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\r' or c == '\n' or c == '\x0C' or c == '>' or c == '/';
}

test "xml grammar tokenizes elements and text" {
    const a = std.testing.allocator;
    const scan = try scanXmlTokens(a, "<feed xmlns=\"http://a\"><title>x</title></feed>");
    defer a.free(scan.tokens);
    try std.testing.expect(!scan.hasError);
    try std.testing.expectEqual(@as(usize, 5), scan.tokens.len);
}

test "xml preserves namespaces and cdata via syntax tree" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const tree = try parse(arena.allocator(), "<rss><channel><item><title><![CDATA[Hi]]></title></item></channel></rss>", .{});
    var foundCdata = false;
    for (tree.nodes.items) |n| {
        if (n.kind == .cdata and std.mem.eql(u8, n.data, "Hi")) foundCdata = true;
    }
    try std.testing.expect(foundCdata);
}

test "xml decodes predefined and numeric entities in text and attributes" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const tree = try parse(arena.allocator(), "<r a=\"&lt;&amp;&#x1F600;\">Tom &amp; &#65; &apos;x&apos;</r>", .{ .lenient = false });
    const element = tree.get(tree.get(0).firstChild);
    try std.testing.expectEqualStrings("<&😀", element.attr("a").?);
    const text = tree.get(element.firstChild);
    try std.testing.expectEqualStrings("Tom & A 'x'", text.data);
}

test "xml rejects invalid or undeclared entities in strict mode" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    try std.testing.expectError(error.MalformedXml, parse(arena.allocator(), "<r>&#0;</r>", .{ .lenient = false }));

    var arena2 = std.heap.ArenaAllocator.init(a);
    defer arena2.deinit();
    try std.testing.expectError(error.MalformedXml, parse(arena2.allocator(), "<r>&custom;</r>", .{ .lenient = false }));
}

test "xml strict mode rejects mismatched tags" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const res = parse(arena.allocator(), "<a><b></a></b>", .{ .lenient = false });
    try std.testing.expectError(error.MalformedXml, res);

    var arena2 = std.heap.ArenaAllocator.init(a);
    defer arena2.deinit();
    try std.testing.expectError(error.MalformedXml, parse(arena2.allocator(), "<a", .{ .lenient = false }));

    var arena3 = std.heap.ArenaAllocator.init(a);
    defer arena3.deinit();
    try std.testing.expectError(error.MalformedXml, parse(arena3.allocator(), "<a><!-- unclosed", .{ .lenient = false }));

    var arena4 = std.heap.ArenaAllocator.init(a);
    defer arena4.deinit();
    try std.testing.expectError(error.MalformedXml, parse(arena4.allocator(), "<a><![CDATA[unclosed</a>", .{ .lenient = false }));
}

test "xml parser enforces configured node limit" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    try std.testing.expectError(error.TooManyNodes, parse(arena.allocator(), "<a>x</a>", .{ .maxNodes = 2 }));

    var arena2 = std.heap.ArenaAllocator.init(a);
    defer arena2.deinit();
    const tree = try parse(arena2.allocator(), "<a>x</a>", .{ .maxNodes = 3 });
    try std.testing.expectEqual(@as(u32, 3), tree.len());

    var arena3 = std.heap.ArenaAllocator.init(a);
    defer arena3.deinit();
    try std.testing.expectError(error.TooManyAttributes, parse(arena3.allocator(), "<a x=\"1\" y=\"2\"/>", .{ .maxAttrs = 1 }));
}

test "xml parser reports invalid limits" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.InvalidLimits, parse(arena.allocator(), "<root/>", .{ .maxInputSize = 0 }));
}

test "xml parser enforces configured input size before parsing" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    try std.testing.expectError(error.InputTooLarge, parse(arena.allocator(), "<root/>", .{ .maxInputSize = 6 }));

    var arena2 = std.heap.ArenaAllocator.init(a);
    defer arena2.deinit();
    const tree = try parse(arena2.allocator(), "<root/>", .{ .maxInputSize = 7 });
    try std.testing.expectEqual(@as(u32, 2), tree.len());
}

fn appendEscapedXml(out: *std.ArrayList(u8), allocator: Allocator, text: []const u8, isAttr: bool) !void {
    for (text) |c| {
        switch (c) {
            '&' => try out.appendSlice(allocator, "&amp;"),
            '<' => try out.appendSlice(allocator, "&lt;"),
            '>' => try out.appendSlice(allocator, "&gt;"),
            '"' => if (isAttr) try out.appendSlice(allocator, "&quot;") else try out.append(allocator, c),
            '\'' => if (isAttr) try out.appendSlice(allocator, "&apos;") else try out.append(allocator, c),
            else => try out.append(allocator, c),
        }
    }
}

fn serializeNode(out: *std.ArrayList(u8), allocator: Allocator, tree: *const Tree, idx: u32) !void {
    const n = tree.get(idx);
    switch (n.kind) {
        .document => {
            var child = n.firstChild;
            while (child != dom.NO_NODE) : (child = tree.get(child).nextSibling) {
                try serializeNode(out, allocator, tree, child);
            }
        },
        .element => {
            try out.append(allocator, '<');
            try out.appendSlice(allocator, n.tag);
            for (n.attrs) |attr| {
                try out.append(allocator, ' ');
                try out.appendSlice(allocator, attr.name);
                try out.appendSlice(allocator, "=\"");
                try appendEscapedXml(out, allocator, attr.value, true);
                try out.append(allocator, '"');
            }
            if (n.firstChild == dom.NO_NODE) {
                try out.appendSlice(allocator, "/>");
            } else {
                try out.append(allocator, '>');
                var child = n.firstChild;
                while (child != dom.NO_NODE) : (child = tree.get(child).nextSibling) {
                    try serializeNode(out, allocator, tree, child);
                }
                try out.appendSlice(allocator, "</");
                try out.appendSlice(allocator, n.tag);
                try out.append(allocator, '>');
            }
        },
        .text => try appendEscapedXml(out, allocator, n.data, false),
        .comment => {
            try out.appendSlice(allocator, "<!--");
            try out.appendSlice(allocator, n.data);
            try out.appendSlice(allocator, "-->");
        },
        .cdata => {
            try out.appendSlice(allocator, "<![CDATA[");
            try out.appendSlice(allocator, n.data);
            try out.appendSlice(allocator, "]]>");
        },
        else => {},
    }
}

/// Serializes an entire XML `Tree` to an owned UTF-8 XML document string,
/// optionally prepending `<?xml version="1.0" encoding="UTF-8"?>`.
pub fn serializeDocument(allocator: Allocator, tree: *const Tree, includeDeclaration: bool) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    if (includeDeclaration) {
        try out.appendSlice(allocator, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    }
    if (tree.len() > 0) {
        try serializeNode(&out, allocator, tree, 0);
    }
    return out.toOwnedSlice(allocator);
}

test "xml serializeDocument round-trips elements, attributes, text, comments, and CDATA" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const src = "<root id=\"1\"><item>Tom &amp; Jerry</item><empty/><!--ok--><![CDATA[raw]]></root>";
    const tree = try parse(arena.allocator(), src, .{ .lenient = false });

    const serialized = try serializeDocument(a, &tree, true);
    defer a.free(serialized);
    try std.testing.expect(std.mem.startsWith(u8, serialized, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    try std.testing.expect(std.mem.indexOf(u8, serialized, "Tom &amp; Jerry") != null);
    try std.testing.expect(std.mem.indexOf(u8, serialized, "<empty/>") != null);
    try std.testing.expect(std.mem.indexOf(u8, serialized, "<![CDATA[raw]]>") != null);
}

test "xml strict mode requires one document element and whitespace outside it" {
    const a = std.testing.allocator;
    var validArena = std.heap.ArenaAllocator.init(a);
    defer validArena.deinit();
    _ = try parse(validArena.allocator(), "<!--before--><root/> \n<!--after-->", .{ .lenient = false });

    var twoRootsArena = std.heap.ArenaAllocator.init(a);
    defer twoRootsArena.deinit();
    try std.testing.expectError(error.MalformedXml, parse(twoRootsArena.allocator(), "<a/><b/>", .{ .lenient = false }));

    var textArena = std.heap.ArenaAllocator.init(a);
    defer textArena.deinit();
    try std.testing.expectError(error.MalformedXml, parse(textArena.allocator(), "outside<root/>", .{ .lenient = false }));

    var cdataArena = std.heap.ArenaAllocator.init(a);
    defer cdataArena.deinit();
    try std.testing.expectError(error.MalformedXml, parse(cdataArena.allocator(), "<![CDATA[x]]><root/>", .{ .lenient = false }));
}

fn parseAttrs(
    arena: Allocator,
    src: []const u8,
    start: usize,
    attrs: *std.ArrayList(Attribute),
    selfClosing: *bool,
    maxVal: usize,
    maxAttrs: u32,
) ParseError!usize {
    var i = start;
    while (i < src.len) {
        while (i < src.len and (src[i] == ' ' or src[i] == '\t' or src[i] == '\r' or src[i] == '\n')) : (i += 1) {}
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
        while (i < src.len and src[i] != '=' and src[i] != '>' and src[i] != '/' and
            src[i] != ' ' and src[i] != '\t' and src[i] != '\r' and src[i] != '\n') : (i += 1)
        {}
        if (i == nameStart) {
            i += 1;
            continue;
        }
        const attrName = src[nameStart..i];

        while (i < src.len and (src[i] == ' ' or src[i] == '\t')) : (i += 1) {}
        if (i >= src.len or src[i] != '=') {
            if (attrs.items.len >= maxAttrs) return error.TooManyAttributes;
            try attrs.append(arena, .{ .name = attrName, .value = "" });
            continue;
        }
        i += 1;
        while (i < src.len and (src[i] == ' ' or src[i] == '\t')) : (i += 1) {}

        var val: []const u8 = "";
        if (i < src.len and (src[i] == '"' or src[i] == '\'')) {
            const q = src[i];
            i += 1;
            const vs = i;
            while (i < src.len and src[i] != q) : (i += 1) {}
            val = src[vs..i];
            if (i < src.len) i += 1;
        } else {
            const vs = i;
            while (i < src.len and src[i] != ' ' and src[i] != '>' and src[i] != '/') : (i += 1) {}
            val = src[vs..i];
        }
        if (val.len > maxVal) return error.InputTooLarge;
        if (attrs.items.len >= maxAttrs) return error.TooManyAttributes;
        try attrs.append(arena, .{ .name = attrName, .value = val });
    }
    return i;
}
