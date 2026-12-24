//! Protocol primitives shared between HTTP/2, HTTP/3, and QUIC.
//!
//! Integer prefix coding and Huffman tables are format primitives specified by
//! RFC 7541 (HPACK) and RFC 9204 (QPACK). HPACK and QPACK themselves stay
//! separate codecs in their protocol modules.

pub const integer = @import("integer.zig");
pub const huffman = @import("huffman.zig");
pub const huffmanTable = @import("huffmantable.zig");

test {
    _ = integer;
    _ = huffman;
    _ = huffmanTable;
}
