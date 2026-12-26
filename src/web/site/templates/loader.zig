//! Template loader with path traversal protection and secure file reading.

const std = @import("std");
const Allocator = std.mem.Allocator;
const errMod = @import("error.zig");
const z = @import("zigantic");
pub const TemplateError = errMod.TemplateError;

const LoaderConfigSchema = z.objectOf(.{
    // Root directory for template files. Defaults to `"templates"`.
    .directory = z.withDefault(z.string(.{ .min = 1 }), "templates"),
    // Maximum template file size in bytes. Defaults to 10 MiB.
    .maxFileSize = z.withDefault(z.positiveInt(usize, .{}), 10 * 1024 * 1024),
}, .{});
/// Template loader directory and file-size limit.
pub const LoaderConfig = LoaderConfigSchema.Value;

/// Template loader with path traversal checks.
pub const Loader = struct {
    directory: []const u8,
    /// Maximum file size.
    maxFileSize: usize,

    /// Creates a new `Loader` from `config`.
    pub fn init(config: LoaderConfig) Loader {
        return .{
            .directory = config.directory,
            .maxFileSize = config.maxFileSize,
        };
    }

    /// Safely checks whether a relative path contains directory traversal.
    pub fn isSafeRelativePath(relPath: []const u8) bool {
        if (relPath.len == 0) return false;

        // Reject null bytes
        if (std.mem.indexOfScalar(u8, relPath, 0) != null) return false;

        // Reject leading slashes or backslashes (absolute paths)
        if (relPath[0] == '/' or relPath[0] == '\\') return false;

        // Reject Windows drive letters (e.g. C:, D:)
        if (relPath.len >= 2 and relPath[1] == ':' and std.ascii.isAlphabetic(relPath[0])) {
            return false;
        }

        // Reject UNC paths (starting with \\ or //)
        if (relPath.len >= 2 and ((relPath[0] == '\\' and relPath[1] == '\\') or (relPath[0] == '/' and relPath[1] == '/'))) {
            return false;
        }

        // Reject any component that is ".."
        var it = std.mem.tokenizeAny(u8, relPath, "/\\");
        while (it.next()) |part| {
            if (std.mem.eql(u8, part, "..")) return false;
        }

        return true;
    }

    /// Resolves and safely joins base directory with relative template name.
    pub fn resolvePath(self: Loader, allocator: Allocator, name: []const u8) ![]u8 {
        if (!isSafeRelativePath(name)) {
            return TemplateError.PathTraversal;
        }

        return try std.Io.Dir.path.join(allocator, &.{ self.directory, name });
    }

    /// Reads template source into an allocated buffer: embedded registry
    /// first (single-file deployment), then the filesystem.
    pub fn load(self: Loader, allocator: Allocator, name: []const u8) ![]u8 {
        // 1. Check embedded assets registry first for single-file deployment
        const assetsMod = @import("../assets.zig");
        if (assetsMod.getEmbedded(name)) |embedded| {
            if (embedded.content.len > self.maxFileSize) return TemplateError.SizeLimitExceeded;
            return allocator.dupe(u8, embedded.content);
        }

        var prefBuf: [512]u8 = undefined;
        if (std.fmt.bufPrint(&prefBuf, "{s}/{s}", .{ self.directory, name })) |prefPath| {
            if (assetsMod.getEmbedded(prefPath)) |embedded| {
                if (embedded.content.len > self.maxFileSize) return TemplateError.SizeLimitExceeded;
                return allocator.dupe(u8, embedded.content);
            }
        } else |_| {}

        // 2. Fall back to filesystem read via the canonical fs helper.
        const fullPath = try self.resolvePath(allocator, name);
        defer allocator.free(fullPath);

        const fsMod = @import("../../../common/root.zig").fs;
        return fsMod.readFileLimited(allocator, fullPath, self.maxFileSize) catch |err| switch (err) {
            error.FileNotFound => TemplateError.TemplateNotFound,
            error.IsDir => TemplateError.TemplateNotFound,
            error.FileTooBig => TemplateError.SizeLimitExceeded,
            error.ReadFailed, error.UnexpectedEof => TemplateError.IoError,
            error.OutOfMemory => TemplateError.OutOfMemory,
        };
    }
};
test "Loader rejects unsafe paths and traversal" {
    const testing = std.testing;

    try testing.expect(Loader.isSafeRelativePath("index.html"));
    try testing.expect(Loader.isSafeRelativePath("partials/header.html"));
    try testing.expect(Loader.isSafeRelativePath("users/profile/view.html"));

    // Traversal attempts
    try testing.expect(!Loader.isSafeRelativePath("../secret.html"));
    try testing.expect(!Loader.isSafeRelativePath("..\\secret.html"));
    try testing.expect(!Loader.isSafeRelativePath("partials/../../secret.html"));
    try testing.expect(!Loader.isSafeRelativePath("/etc/passwd"));
    try testing.expect(!Loader.isSafeRelativePath("\\windows\\system32"));
    try testing.expect(!Loader.isSafeRelativePath("C:\\autoexec.bat"));
    try testing.expect(!Loader.isSafeRelativePath("\\\\server\\share\\file.html"));
}
