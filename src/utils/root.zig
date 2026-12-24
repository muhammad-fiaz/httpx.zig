//! Reusable utility capabilities and external-library integrations.
//!
//! Utilities are separate from `common/`: they add optional, reusable
//! capabilities such as JSON helpers, media-type mapping, environment access,
//! and the regex integration. Foundational I/O, synchronization, filesystem,
//! error, clock, stream, and parsing primitives live in `src/common/`.

/// Process environment variable access and `.env` parsing (backed by the `env` dependency).
pub const env = @import("env.zig");
/// JSON parsing, serialization, and a path-oriented value reader (backed by `std.json`).
pub const json = @import("json.zig");
/// Media type parsing, formatting, and extension mapping.
pub const mime = @import("mime.zig");
/// Regular-expression integration backed by the `regex` dependency.
pub const regex = @import("regex.zig");

test {
    _ = env;
    _ = json;
    _ = mime;
    _ = regex;
}
