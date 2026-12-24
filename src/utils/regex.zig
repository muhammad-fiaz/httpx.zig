//! Regular-expression integration backed by the installed `regex` dependency.
//!
//! This module is the single boundary between httpx and the `regex` package.
//! It offers a small convenience API for one-shot matching and compilation
//! while exposing the dependency's core types for advanced callers.

const std = @import("std");
const Allocator = std.mem.Allocator;
const dep = @import("regex");

/// Compiled regular expression.
pub const Regex = dep.Regex;
/// A regular-expression match.
pub const Match = dep.Match;
/// Options controlling match evaluation.
pub const MatchOptions = dep.MatchOptions;
/// Error set returned by regular-expression compilation.
pub const Error = dep.Error;
/// Compile options for the regex dependency.
pub const CompileOptions = dep.CompileOptions;

/// Compiles a regular expression with default options.
///
/// The caller owns the returned `Regex` and must call `deinit()`. Advanced
/// callers that need explicit dependency options call `dep.compile` using this
/// module's exported `CompileOptions`/`Regex` types.
pub fn compile(allocator: Allocator, pattern: []const u8) Error!Regex {
    return dep.compile(allocator, pattern, .{});
}

/// Compiles `pattern` and reports whether it matches `input`.
///
/// Returns `false` when the pattern is invalid or allocation fails.
pub fn matches(allocator: Allocator, pattern: []const u8, input: []const u8) bool {
    var re = compile(allocator, pattern) catch return false;
    defer re.deinit();
    return re.isMatch(input, .{});
}

test "regex integration matches and reports invalid patterns" {
    const a = std.testing.allocator;
    try std.testing.expect(matches(a, "^foo[0-9]+$", "foo42"));
    try std.testing.expect(!matches(a, "^foo[0-9]+$", "bar42"));
    try std.testing.expect(!matches(a, "[", "anything"));
}

test "regex integration compiles and exposes match options" {
    const a = std.testing.allocator;
    var re = try compile(a, "hello");
    defer re.deinit();
    try std.testing.expect(re.isMatch("say hello", .{}));
}
