//! Server-Sent Events parser and event writer.

pub const parser = @import("parser.zig");
pub const writer = @import("writer.zig");

pub const Event = parser.Event;
pub const ParseError = parser.ParseError;
pub const EventParser = parser.EventParser;
pub const parseAll = parser.parseAll;
pub const freeEvents = parser.freeEvents;
pub const EventWriter = writer.EventWriter;

test {
    _ = parser;
    _ = writer;
}
