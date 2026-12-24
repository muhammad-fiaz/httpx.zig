//! Server-Sent Events parser and event writer.

pub const parser = @import("parser.zig");
pub const writer = @import("writer.zig");
pub const client = @import("client.zig");

pub const Event = parser.Event;
pub const ParseError = parser.ParseError;
pub const EventParser = parser.EventParser;
pub const parseAll = parser.parseAll;
pub const freeEvents = parser.freeEvents;
pub const EventWriter = writer.EventWriter;
pub const ReconnectingEventSource = client.ReconnectingEventSource;
pub const EventSourceConfig = client.EventSourceConfig;
pub const LongPoller = client.LongPoller;
pub const LongPollConfig = client.LongPollConfig;

test {
    _ = parser;
    _ = writer;
    _ = client;
}
