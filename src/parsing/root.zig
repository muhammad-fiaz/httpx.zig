//! Parsing and inspection subsystems: HTML, XML, DOM, selectors, extraction,
//! feeds, robots.txt, and sitemaps.
//!
//! Each document format is a focused module file (`document.zig`, `dom.zig`,
//! `html.zig`, `xml.zig`, ...). Shared DOM/document types are owned by
//! `document.zig`/`dom.zig`; higher-level extractors reuse them.

pub const document = @import("document.zig");
pub const dom = @import("dom.zig");
pub const extract = @import("extract.zig");
pub const feed = @import("feed.zig");
pub const html = @import("html.zig");
pub const robots = @import("robots.zig");
pub const sax = @import("sax.zig");
pub const selector = @import("selector.zig");
pub const sitemap = @import("sitemap.zig");
pub const xml = @import("xml.zig");

pub const StreamParser = sax.StreamParser;
pub const StreamEvent = sax.StreamEvent;

test {
    _ = document;
    _ = dom;
    _ = extract;
    _ = feed;
    _ = html;
    _ = robots;
    _ = sax;
    _ = selector;
    _ = sitemap;
    _ = xml;
}
