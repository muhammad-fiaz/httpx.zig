//! Typed route metadata — the single source of truth for OpenAPI.
//!
//! Handlers are registered ONCE with optional Metadata; documentation is
//! derived from it. All strings are borrowed (typically comptime literals),
//! so metadata carries no allocation or ownership burden.
//!
//! Thread-safety: immutable after registration; safe to read concurrently.

const std = @import("std");
const mimeMod = @import("../../../utils/root.zig").mime;
const mediaTypeMod = @import("../../../utils/root.zig").mime;
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

/// Parameter location.
pub const Location = enum {
    /// Route path parameter.
    path,
    /// Query parameter.
    query,
    /// Request header.
    header,
    /// Cookie value.
    cookie,
    /// Field name.
    pub fn name(self: Location) []const u8 {
        return switch (self) {
            .path => "path",
            .query => "query",
            .header => "header",
            .cookie => "cookie",
        };
    }
};

/// Minimal OpenAPI schema model (borrowed tree).
pub const Schema = union(enum) {
    /// String schema.
    string,
    /// Integer schema.
    integer,
    /// Floating-point number schema.
    number,
    /// Boolean schema.
    boolean,
    /// Unconstrained schema.
    any,
    /// String schema with a named format.
    stringFmt: []const u8,
    /// Array whose elements match `array`.
    array: *const Schema,
    /// Object with named fields.
    object: []const ObjectField,
    /// Reference to a named schema.
    ref: []const u8,
    /// Field descriptor for object schemas.
    pub const ObjectField = struct {
        name: []const u8,
        schema: *const Schema,
        required: bool = true,
        /// Whether the field accepts null.
        nullable: bool = false,
    };
};

/// Validation schema for `Param`.
pub const ParamSchema = z.objectOf(.{
    .name = z.string(.{ .min = 1 }),
    .in = z.enumType(Location, .{}),
    .required = z.withDefault(z.boolean(.{}), false),
    .description = z.withDefault(z.string(.{}), ""),
    .schema = z.withDefault(typedSchema(*const Schema), &defaultSchema),
}, .{});
/// OpenAPI parameter metadata.
pub const Param = ParamSchema.Value;

pub const defaultSchema: Schema = .string;

/// Response content type classification.
pub const ContentType = enum {
    /// JSON payload.
    json,
    /// Form URL-encoded payload.
    form,
    /// Multipart payload.
    multipart,
    /// Plain text payload.
    textPlain,
    /// HTML payload.
    html,
    /// Binary payload.
    octetStream,
    /// Returns the MIME type string for this content type.
    pub fn mime(self: ContentType) []const u8 {
        return switch (self) {
            .json => mediaTypeMod.applicationJson,
            .form => mediaTypeMod.formUrlEncoded,
            .multipart => mediaTypeMod.multipartFormData,
            .textPlain => mediaTypeMod.textPlain,
            .html => mediaTypeMod.textHtml,
            .octetStream => mimeMod.octetStream,
        };
    }
};

/// Validation schema for `RequestBody`.
pub const RequestBodySchema = z.objectOf(.{
    .content = z.enumType(ContentType, .{}),
    .schema = z.optional(typedSchema(*const Schema)),
    .required = z.withDefault(z.boolean(.{}), true),
    .description = z.withDefault(z.string(.{}), ""),
}, .{});
/// OpenAPI request-body metadata.
pub const RequestBody = RequestBodySchema.Value;

/// Validation schema for `ResponseDesc`.
pub const ResponseDescSchema = z.objectOf(.{
    .status = z.integer(u16, .{}),
    .description = z.string(.{}),
    .schema = z.optional(typedSchema(*const Schema)),
}, .{});
/// OpenAPI response metadata.
pub const ResponseDesc = ResponseDescSchema.Value;

/// Validation schema for `SecurityReq`.
pub const SecurityReqSchema = z.objectOf(.{
    .scheme = z.string(.{ .min = 1 }),
    .scopes = z.withDefault(z.array(z.string(.{ .min = 1 }), .{}), &.{}),
}, .{});
/// A named reference to an auth scheme registered on the application
/// (e.g. "bearerAuth"). Schemes themselves live in the docs/security layer.
pub const SecurityReq = SecurityReqSchema.Value;

/// Ready-to-reference comptime schema instances (`&schemas.integer`).
pub const schemas = struct {
    pub const string: Schema = .string;
    pub const integer: Schema = .integer;
    pub const number: Schema = .number;
    pub const boolean: Schema = .boolean;
};

/// Validation schema for `Metadata`.
pub const MetadataSchema = z.objectOf(.{
    .operationId = z.optional(z.string(.{ .min = 1 })),
    .summary = z.withDefault(z.string(.{}), ""),
    .description = z.withDefault(z.string(.{}), ""),
    .tags = z.withDefault(z.array(z.string(.{ .min = 1 }), .{}), &.{}),
    .deprecated = z.withDefault(z.boolean(.{}), false),
    .params = z.withDefault(z.array(ParamSchema, .{}), &.{}),
    .request = z.optional(RequestBodySchema),
    .responses = z.withDefault(z.array(ResponseDescSchema, .{}), &.{}),
    .security = z.withDefault(z.array(SecurityReqSchema, .{}), &.{}),
    .internal = z.withDefault(z.boolean(.{}), false),
}, .{});
/// OpenAPI operation metadata for a route.
pub const Metadata = MetadataSchema.Value;
