//! Production-grade streaming download, update, verification, and progress subsystem.
//!
//! Provides:
//! - Direct streaming to disk with memory-bounded buffers (no full file buffering)
//! - Resume support with HTTP Range requests (RFC 9110 Section 14.1) and 206/200/416 handling
//! - Incremental cryptographic hashing (SHA-256, SHA-384, SHA-512, MD5, SHA-1) while streaming
//! - Out-of-the-box built-in terminal progress bars via `loaders.zig` + TTY detection
//! - Completely UI-independent custom progress callback interface
//! - Existing-file policies: fail, overwrite, skip, resumePartial, verifyExisting, replaceIfChanged
//! - Atomic destination replacement via temporary part files
//! - Untrusted filename sanitization and safe directory creation
//! - Transparent authentication (Basic, Bearer, API-key, custom headers, cookies)
//! - Safe redirect credential stripping across cross-origin hops
//! - Robust exponential backoff retries on transient network/HTTP failures
//! - Cooperative cancellation support
//! - Reusable file updater with rollback safety
//! - Concurrent batch downloads powered by worker pools

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const loaders = if (builtin.os.tag != .wasi) @import("loaders") else struct {
    pub const ProgressBar = struct {
        pub fn init(_: anytype, _: anytype, _: anytype) error{Unsupported}!@This() {
            return error.Unsupported;
        }
        pub fn deinit(_: *@This()) void {}
        pub fn start(_: *@This()) !void {}
        pub fn forceRedraw(_: *@This()) void {}
        pub fn setProgress(_: *@This(), _: u64) void {}
        pub fn finish(_: *@This(), _: anytype) void {}
    };
    pub fn formatNs(_: []u8, _: u64) []const u8 {
        return "";
    }
    pub fn formatRate(_: []u8, _: f64) []const u8 {
        return "";
    }
    pub const terminal = struct {
        pub const TerminalSize = struct { cols: u16 = 0, rows: u16 = 0 };
        pub fn getSize(_: anytype) TerminalSize {
            return .{};
        }
    };
};
const tint = @import("tint");
const env = @import("../utils/env.zig");
const clock = @import("../common/root.zig").clock;
const Method = @import("../common/http/root.zig").method.Method;
const Status = @import("../common/http/root.zig").status.Status;
const Header = @import("http/request.zig").Header;
const Response = @import("http/request.zig").Response;
const req = @import("http/request.zig");
const clientNs = @import("http/core.zig");
const Client = clientNs.Client;
const fsMod = @import("../common/root.zig").fs;
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

/// Download errors.
pub const DownloadError = error{
    DestinationExists,
    DestinationIsDirectory,
    DirectoryCreationFailed,
    FileCreateFailed,
    FileWriteFailed,
    FileReadFailed,
    FileSeekFailed,
    FileRenameFailed,
    FileDeleteFailed,
    FileNotFound,
    InvalidConfig,
    InvalidUrl,
    BadRequest,
    HttpError,
    AuthenticationFailed,
    RedirectFailed,
    TooManyRedirects,
    RangeNotSupported,
    RangeUnsatisfiable,
    ResponseTooLarge,
    ResponseTooSmall,
    ServerError,
    ChecksumMismatch,
    ChecksumFileParseError,
    Timeout,
    Cancelled,
    ConnectionFailed,
    ReadFailed,
    WriteFailed,
    ProtocolViolation,
    OutOfMemory,
    UnexpectedEof,
    Unsupported,
};

fn validateOptions(comptime Schema: type, options: anytype) DownloadError!void {
    var scratch: [4096]u8 = undefined;
    const issue = z.checkFirst(Schema, options, &scratch, .{}) catch return DownloadError.InvalidConfig;
    if (issue != null) return DownloadError.InvalidConfig;
}

fn validateVerifyOptions(options: VerifyOptions) DownloadError!void {
    try validateOptions(VerifyOptionsSchema, options);
    if (options.minSize) |min| {
        if (options.maxSize) |max| if (min > max) return DownloadError.InvalidConfig;
    }
    if (options.expectedSize) |expected| {
        if (options.minSize) |min| if (expected < min) return DownloadError.InvalidConfig;
        if (options.maxSize) |max| if (expected > max) return DownloadError.InvalidConfig;
    }
}

/// One remote file and its destination for explicit client-managed batches.
pub const DownloadTask = struct { url: []const u8, dest: []const u8 };

/// Lifecycle state reported by download progress callbacks.
pub const ProgressState = enum {
    /// Download has started but no bytes have been written yet.
    starting,
    /// Bytes are being streamed to disk.
    downloading,
    /// Downloaded data is being verified.
    verifying,
    /// Download finished successfully.
    completed,
    /// Download failed.
    failed,
    /// Download was cancelled cooperatively.
    cancelled,
};

/// Snapshot of download progress.
pub const ProgressInfo = struct {
    url: []const u8,
    destination: []const u8,
    /// Bytes downloaded so far.
    downloadedBytes: u64,
    /// Optional total size in bytes.
    totalBytes: ?u64,
    percentage: ?f32,
    /// Transfer speed in bytes per second.
    speedBps: f64,
    etaSeconds: ?u64,
    elapsedMs: u64,
    /// HTTP status of the response being transferred, or zero before a response.
    statusCode: u16,
    state: ProgressState,
};

/// Controls how download progress is displayed.
pub const ProgressMode = enum {
    /// Shows progress automatically when attached to a TTY.
    auto,
    /// Always shows progress output.
    enabled,
    /// Never shows progress output.
    disabled,
    /// Shows only the final progress summary.
    quiet,
    /// Calls the configured progress callback.
    custom,
};

/// Action taken when the destination file already exists.
pub const ExistingFilePolicy = enum {
    /// Fails when the destination already exists.
    fail,
    /// Overwrites an existing destination file.
    overwrite,
    /// Skips the download when the destination exists.
    skip,
    /// Resumes an existing partial download.
    resumePartial,
    /// Verifies an existing destination file.
    verifyExisting,
    /// Replaces the destination only when the remote resource changed.
    replaceIfChanged,
    /// Reports whether this policy resumes a partial file.
    pub fn isResume(self: ExistingFilePolicy) bool {
        return self == .resumePartial;
    }
};

/// Metadata for a remote file.
pub const RemoteFileInfo = struct {
    status: u16 = 200,
    /// Optional file size in bytes. Defaults to `null`.
    fileSize: ?u64 = null,
    /// Whether the server accepts byte ranges. Defaults to `false`.
    acceptsRanges: bool = false,

    /// Inline buffer storing the source URL.
    urlBuf: [256]u8 = (@as([256]u8, @splat(0))),
    /// Number of bytes used in `urlBuf`.
    urlLen: usize = 0,

    /// Inline buffer storing the server-provided filename.
    fileNameBuf: [128]u8 = (@as([128]u8, @splat(0))),
    /// Number of bytes used in `fileNameBuf`.
    fileNameLen: usize = 0,

    /// Inline buffer storing the response content type.
    contentTypeBuf: [64]u8 = (@as([64]u8, @splat(0))),
    /// Number of bytes used in `contentTypeBuf`.
    contentTypeLen: usize = 0,

    /// Inline buffer storing the `ETag` header value.
    etagBuf: [64]u8 = (@as([64]u8, @splat(0))),
    /// Number of bytes used in `etagBuf`.
    etagLen: usize = 0,

    /// Inline buffer storing the `Last-Modified` header value.
    lastModifiedBuf: [64]u8 = (@as([64]u8, @splat(0))),
    /// Number of bytes used in `lastModifiedBuf`.
    lastModifiedLen: usize = 0,

    /// Inline buffer storing the `Content-Encoding` header value.
    contentEncodingBuf: [32]u8 = (@as([32]u8, @splat(0))),
    /// Number of bytes used in `contentEncodingBuf`.
    contentEncodingLen: usize = 0,

    /// Returns the source URL, or an empty slice when none was recorded.
    pub fn url(self: *const RemoteFileInfo) []const u8 {
        return self.urlBuf[0..self.urlLen];
    }

    /// Returns the server-provided filename, or an empty slice when absent.
    pub fn fileName(self: *const RemoteFileInfo) []const u8 {
        return self.fileNameBuf[0..self.fileNameLen];
    }

    /// Returns the `Content-Type` value, or `null` when the server omitted it.
    pub fn contentType(self: *const RemoteFileInfo) ?[]const u8 {
        if (self.contentTypeLen == 0) return null;
        return self.contentTypeBuf[0..self.contentTypeLen];
    }

    /// Returns the `ETag` value, or `null` when the server omitted it.
    pub fn etag(self: *const RemoteFileInfo) ?[]const u8 {
        if (self.etagLen == 0) return null;
        return self.etagBuf[0..self.etagLen];
    }

    /// Returns the `Last-Modified` value, or `null` when the server omitted it.
    pub fn lastModified(self: *const RemoteFileInfo) ?[]const u8 {
        if (self.lastModifiedLen == 0) return null;
        return self.lastModifiedBuf[0..self.lastModifiedLen];
    }

    /// Returns the `Content-Encoding` value, or `null` when the server omitted it.
    pub fn contentEncoding(self: *const RemoteFileInfo) ?[]const u8 {
        if (self.contentEncodingLen == 0) return null;
        return self.contentEncodingBuf[0..self.contentEncodingLen];
    }

    /// Formats the file size as human-readable string (e.g., "12.42 MB", "500 KB", "1.20 GB").
    pub fn formatSize(self: RemoteFileInfo, buf: []u8) []const u8 {
        const sz = self.fileSize orelse return "unknown";
        if (sz < 1024) {
            return std.fmt.bufPrint(buf, "{d} B", .{sz}) catch "unknown";
        } else if (sz < 1024 * 1024) {
            const kb = @as(f64, @floatFromInt(sz)) / 1024.0;
            return std.fmt.bufPrint(buf, "{d:.2} KB", .{kb}) catch "unknown";
        } else if (sz < 1024 * 1024 * 1024) {
            const mb = @as(f64, @floatFromInt(sz)) / (1024.0 * 1024.0);
            return std.fmt.bufPrint(buf, "{d:.2} MB", .{mb}) catch "unknown";
        } else {
            const gb = @as(f64, @floatFromInt(sz)) / (1024.0 * 1024.0 * 1024.0);
            return std.fmt.bufPrint(buf, "{d:.2} GB", .{gb}) catch "unknown";
        }
    }
};

/// Digest algorithms supported for download verification.
pub const ChecksumAlgorithm = enum {
    /// SHA-256 digest.
    sha256,
    /// SHA-384 digest.
    sha384,
    /// SHA-512 digest.
    sha512,
    /// MD5 digest.
    md5,
    /// SHA-1 digest.
    sha1,
};

const VerifyOptionsSchema = z.objectOf(.{
    // Expected SHA-256 checksum, 64 hexadecimal characters.
    .sha256 = z.optional(z.string(.{ .format = .hex, .len = 64 })),
    // Expected SHA-384 checksum, 96 hexadecimal characters.
    .sha384 = z.optional(z.string(.{ .format = .hex, .len = 96 })),
    // Expected SHA-512 checksum, 128 hexadecimal characters.
    .sha512 = z.optional(z.string(.{ .format = .hex, .len = 128 })),
    // Expected MD5 checksum, 32 hexadecimal characters.
    .md5 = z.optional(z.string(.{ .format = .hex, .len = 32 })),
    // Expected SHA-1 checksum, 40 hexadecimal characters.
    .sha1 = z.optional(z.string(.{ .format = .hex, .len = 40 })),
    // Expected exact file size in bytes.
    .expectedSize = z.optional(z.integer(u64, .{})),
    // Minimum accepted file size in bytes.
    .minSize = z.optional(z.integer(u64, .{})),
    // Maximum accepted file size in bytes.
    .maxSize = z.optional(z.integer(u64, .{})),
    // Expected `ETag` value.
    .etag = z.optional(z.string(.{ .min = 1 })),
    // Expected `Last-Modified` value.
    .lastModified = z.optional(z.string(.{ .min = 1 })),
    // Optional URL of a checksum manifest.
    .checksumFileUrl = z.optional(z.string(.{ .min = 1 })),
}, .{});
/// Download verification options.
pub const VerifyOptions = VerifyOptionsSchema.Value;

const DownloadOptionsSchema = z.objectOf(.{
    // Destination file path. Defaults to an empty string.
    .path = z.withDefault(z.string(.{}), ""),
    // Extra request headers.
    .headers = z.withDefault(z.array(req.HeaderSchema, .{}), &.{}),
    // Optional request timeout in milliseconds.
    .timeoutMs = z.optional(z.integer(u64, .{})),
    // Maximum download retry attempts. Defaults to `3`.
    .maxRetries = z.withDefault(z.integer(u32, .{}), 3),
    // Base retry delay in milliseconds. Defaults to `500`.
    .retryMs = z.withDefault(z.integer(u64, .{}), 500),
    // Follows redirects during the download. Defaults to `true`.
    .followRedirects = z.withDefault(z.boolean(.{}), true),
    // Maximum redirects followed. Defaults to `10`.
    .maxRedirects = z.withDefault(z.integer(u8, .{}), 10),
    // Policy for an existing destination file. Defaults to `.overwrite`.
    .existing = z.withDefault(z.enumType(ExistingFilePolicy, .{}), .overwrite),
    // Verification options applied to the download.
    .verify = z.withDefault(VerifyOptionsSchema, .{}),
    // Progress reporting mode. Defaults to `.auto`.
    .progress = z.withDefault(z.enumType(ProgressMode, .{}), .auto),
    // Optional progress callback. Defaults to `null`.
    .onProgress = z.withDefault(typedSchema(?*const fn (info: ProgressInfo, userData: ?*const anyopaque) void), null),
    // Optional user data passed to the progress callback. Defaults to `null`.
    .userData = z.withDefault(typedSchema(?*const anyopaque), null),
    // Writes through a temporary file and renames on completion. Defaults to `true`.
    .atomic = z.withDefault(z.boolean(.{}), true),
    // Suffix used for temporary download files. Defaults to `".httpx-part"`.
    .tempSuffix = z.withDefault(z.string(.{ .min = 1 }), ".httpx-part"),
    // Creates missing parent directories. Defaults to `true`.
    .createDirs = z.withDefault(z.boolean(.{}), true),
    // Optional cooperative cancellation flag.
    .cancel = z.optional(typedSchema(*const std.atomic.Value(bool))),
    // Optional bearer token for the download request.
    .bearerAuth = z.optional(z.string(.{})),
    // Optional basic credentials in `user:pass` form.
    .basicAuth = z.optional(z.string(.{})),
    // Optional API key header name.
    .apiKeyHeader = z.optional(z.string(.{ .min = 1 })),
    // Optional API key header value.
    .apiKeyValue = z.optional(z.string(.{})),
    // Optional `Cookie` header value.
    .cookie = z.optional(z.string(.{})),
}, .{});
/// Download task configuration.
pub const DownloadOptions = DownloadOptionsSchema.Value;

const DownloadResultSchema = z.objectOf(.{
    // Inline buffer storing the destination path.
    .destinationBuf = z.withDefault(z.fixedArray(z.integer(u8, .{}), 1024, .{}), @splat(0)),
    // Length of the destination path in `destinationBuf`.
    .destinationLen = z.withDefault(z.integer(usize, .{}), 0),
    // Destination path view.
    .destination = z.withDefault(z.string(.{}), ""),
    // Number of bytes downloaded.
    .downloadedBytes = z.withDefault(z.integer(u64, .{}), 0),
    // Optional total file size in bytes.
    .totalBytes = z.optional(z.integer(u64, .{})),
    // Elapsed download time in milliseconds.
    .elapsedMs = z.withDefault(z.integer(u64, .{}), 0),
    // HTTP status code of the response.
    .statusCode = z.withDefault(z.integer(u16, .{}), 0),
    // True when the download resumed a partial file.
    .resumed = z.withDefault(z.boolean(.{}), false),
    // True when the download was skipped.
    .skipped = z.withDefault(z.boolean(.{}), false),
    // True when an existing file was overwritten.
    .overwritten = z.withDefault(z.boolean(.{}), false),
    // True when verification succeeded.
    .verified = z.withDefault(z.boolean(.{}), false),
    // Optional SHA-256 digest as a hex byte array.
    .sha256Hex = z.optional(z.fixedArray(z.integer(u8, .{}), 64, .{})),
}, .{});
/// Result record of a completed download.
pub const DownloadResult = DownloadResultSchema.Value;

/// Builds a download result for `destPath`.
pub fn makeDownloadResult(
    destPath: []const u8,
    downloaded: u64,
    total: ?u64,
    elapsed: u64,
    status: u16,
) DownloadResult {
    var res = DownloadResult{
        .downloadedBytes = downloaded,
        .totalBytes = total,
        .elapsedMs = elapsed,
        .statusCode = status,
    };
    const len = @min(destPath.len, res.destinationBuf.len);
    @memcpy(res.destinationBuf[0..len], destPath[0..len]);
    res.destinationLen = len;
    res.destination = res.destinationBuf[0..len];
    return res;
}

/// The destination path of a completed download.
pub fn destinationPath(result: *const DownloadResult) []const u8 {
    if (result.destinationLen > 0) return result.destinationBuf[0..result.destinationLen];
    return result.destination;
}

// Checksum Helpers

/// Parses `Content-Range: bytes */<complete-length>` from a 416 response.
/// Returns the complete length, or null when absent/malformed.
fn parseUnsatisfiedRange(headerValue: []const u8) ?u64 {
    const v = std.mem.trim(u8, headerValue, " \t");
    const prefix = "bytes */";
    if (!std.ascii.startsWithIgnoreCase(v, prefix)) return null;
    return std.fmt.parseInt(u64, std.mem.trim(u8, v[prefix.len..], " \t"), 10) catch null;
}

/// Parsed `Content-Range: bytes <start>-<end>/<complete | *>`.
const ContentRange = struct { start: u64, end: u64, total: ?u64 };

fn parseContentRange(headerValue: []const u8) ?ContentRange {
    const v = std.mem.trim(u8, headerValue, " \t");
    const prefix = "bytes ";
    if (!std.ascii.startsWithIgnoreCase(v, prefix)) return null;
    const body = v[prefix.len..];
    const dash = std.mem.indexOfScalar(u8, body, '-') orelse return null;
    const slash = std.mem.indexOfScalar(u8, body, '/') orelse return null;
    if (slash < dash) return null;
    const start = std.fmt.parseInt(u64, std.mem.trim(u8, body[0..dash], " \t"), 10) catch return null;
    const end = std.fmt.parseInt(u64, std.mem.trim(u8, body[dash + 1 .. slash], " \t"), 10) catch return null;
    if (end < start) return null;
    const totalText = std.mem.trim(u8, body[slash + 1 ..], " \t");
    const total: ?u64 = if (std.mem.eql(u8, totalText, "*"))
        null
    else
        std.fmt.parseInt(u64, totalText, 10) catch return null;
    return .{ .start = start, .end = end, .total = total };
}

/// RFC 9110 Section 15.3.7: a client MUST check that a 206 response covers
/// the range it asked for. A reply starting anywhere else would be appended
/// at the wrong offset and silently corrupt the partial file.
fn resumeRangeMatches(header: ?[]const u8, resumeOffset: u64) bool {
    const cr = if (header) |v| parseContentRange(v) else null;
    return cr != null and cr.?.start == resumeOffset;
}

/// Returns an HTTP validator suitable for the `If-Range` field. Weak entity
/// tags cannot be used with byte ranges, so a last-modified date is preferred
/// when the configured ETag is weak.
fn resumeValidator(options: VerifyOptions) ?[]const u8 {
    if (options.etag) |etag| {
        if (!std.mem.startsWith(u8, etag, "W/")) return etag;
    }
    return options.lastModified;
}

/// Incremental multi-algorithm checksum state used by streaming downloads.
pub const Hasher = struct {
    /// Incremental SHA-256 digest state.
    sha256: std.crypto.hash.sha2.Sha256 = std.crypto.hash.sha2.Sha256.init(.{}),
    /// Incremental SHA-384 digest state.
    sha384: std.crypto.hash.sha2.Sha384 = std.crypto.hash.sha2.Sha384.init(.{}),
    /// Incremental SHA-512 digest state.
    sha512: std.crypto.hash.sha2.Sha512 = std.crypto.hash.sha2.Sha512.init(.{}),
    /// Incremental MD5 digest state.
    md5: std.crypto.hash.Md5 = std.crypto.hash.Md5.init(.{}),
    /// Incremental SHA-1 digest state.
    sha1: std.crypto.hash.Sha1 = std.crypto.hash.Sha1.init(.{}),
    /// Enables SHA-256. Defaults to `false`.
    enableSha256: bool = false,
    /// Enables SHA-384. Defaults to `false`.
    enableSha384: bool = false,
    /// Enables SHA-512. Defaults to `false`.
    enableSha512: bool = false,
    /// Enables MD5. Defaults to `false`.
    enableMd5: bool = false,
    /// Enables SHA-1. Defaults to `false`.
    enableSha1: bool = false,

    /// Creates a new `Hasher` from `verifyOpts`.
    pub fn init(verifyOpts: VerifyOptions) Hasher {
        return .{
            .enableSha256 = true,
            .enableSha384 = verifyOpts.sha384 != null,
            .enableSha512 = verifyOpts.sha512 != null,
            .enableMd5 = verifyOpts.md5 != null,
            .enableSha1 = verifyOpts.sha1 != null,
        };
    }

    /// Feeds `bytes` into every enabled digest.
    pub fn update(self: *Hasher, bytes: []const u8) void {
        if (self.enableSha256) self.sha256.update(bytes);
        if (self.enableSha384) self.sha384.update(bytes);
        if (self.enableSha512) self.sha512.update(bytes);
        if (self.enableMd5) self.md5.update(bytes);
        if (self.enableSha1) self.sha1.update(bytes);
    }

    /// Finalizes a copy of the SHA-256 state and returns its 64-character
    /// lowercase hexadecimal digest. The hasher can still be updated.
    pub fn finalSha256Hex(self: *Hasher) [64]u8 {
        var digest: [32]u8 = undefined;
        var copy = self.sha256;
        copy.final(&digest);
        return std.fmt.bytesToHex(digest, .lower);
    }

    /// Compares the accumulated digests against the expected checksums in
    /// `opts`. Returns `error.InvalidConfig` for malformed options and
    /// `error.ChecksumMismatch` when any digest differs.
    pub fn verify(self: *Hasher, opts: VerifyOptions) DownloadError!void {
        try validateVerifyOptions(opts);
        if (opts.sha256) |expected| {
            var digest: [32]u8 = undefined;
            self.sha256.final(&digest);
            const hex = std.fmt.bytesToHex(digest, .lower);
            if (!std.ascii.eqlIgnoreCase(&hex, expected)) return DownloadError.ChecksumMismatch;
        }
        if (opts.sha384) |expected| {
            var digest: [48]u8 = undefined;
            self.sha384.final(&digest);
            const hex = std.fmt.bytesToHex(digest, .lower);
            if (!std.ascii.eqlIgnoreCase(&hex, expected)) return DownloadError.ChecksumMismatch;
        }
        if (opts.sha512) |expected| {
            var digest: [64]u8 = undefined;
            self.sha512.final(&digest);
            const hex = std.fmt.bytesToHex(digest, .lower);
            if (!std.ascii.eqlIgnoreCase(&hex, expected)) return DownloadError.ChecksumMismatch;
        }
        if (opts.md5) |expected| {
            var digest: [16]u8 = undefined;
            self.md5.final(&digest);
            const hex = std.fmt.bytesToHex(digest, .lower);
            if (!std.ascii.eqlIgnoreCase(&hex, expected)) return DownloadError.ChecksumMismatch;
        }
        if (opts.sha1) |expected| {
            var digest: [20]u8 = undefined;
            self.sha1.final(&digest);
            const hex = std.fmt.bytesToHex(digest, .lower);
            if (!std.ascii.eqlIgnoreCase(&hex, expected)) return DownloadError.ChecksumMismatch;
        }
    }
};

/// Shared file-transfer helpers used by the HTTP and FTP downloaders.
/// Thin adapter over `std.Io.Dir`/`std.Io.File` that keeps the boolean/optional
/// return conventions of the download and FTP call sites.
pub const FileOps = struct {
    /// Open file handle.
    pub const Handle = std.Io.File;

    fn cwd() std.Io.Dir {
        return std.Io.Dir.cwd();
    }

    /// Creates or truncates `path` for writing.
    pub fn createTruncate(io: std.Io, path: []const u8) ?Handle {
        return cwd().createFile(io, path, .{}) catch null;
    }

    /// Opens an existing read/write file, creating it when absent.
    pub fn openReadWrite(io: std.Io, path: []const u8) ?Handle {
        const dir = cwd();
        return dir.openFile(io, path, .{ .mode = .read_write }) catch |err| switch (err) {
            error.FileNotFound => dir.createFile(io, path, .{ .read = true, .truncate = false }) catch null,
            else => null,
        };
    }

    /// Opens `path` for reading.
    pub fn openRead(io: std.Io, path: []const u8) ?Handle {
        return cwd().openFile(io, path, .{}) catch null;
    }

    /// Writes all bytes at the current position.
    pub fn writeAll(io: std.Io, h: Handle, data: []const u8) bool {
        h.writeStreamingAll(io, data) catch return false;
        return true;
    }

    /// Writes all bytes at an explicit offset, used for download resume.
    pub fn writeAllAt(io: std.Io, h: Handle, data: []const u8, offset: u64) bool {
        h.writePositionalAll(io, data, offset) catch return false;
        return true;
    }

    /// Reads bytes into `buf`; returns 0 at end of file.
    pub fn read(io: std.Io, h: Handle, buf: []u8) !usize {
        return h.readStreaming(io, &.{buf}) catch |err| switch (err) {
            error.EndOfStream => 0,
            else => error.FileReadFailed,
        };
    }

    /// Closes the handle.
    pub fn close(io: std.Io, h: Handle) void {
        h.close(io);
    }

    /// Deletes a file, returning false on failure.
    pub fn deleteFile(io: std.Io, path: []const u8) bool {
        cwd().deleteFile(io, path) catch return false;
        return true;
    }

    /// Renames or replaces `oldPath` with `newPath`.
    pub fn renameFile(io: std.Io, oldPath: []const u8, newPath: []const u8) bool {
        const dir = cwd();
        dir.rename(oldPath, dir, newPath, io) catch return false;
        return true;
    }

    /// Creates a single directory level.
    pub fn makeDir(io: std.Io, path: []const u8) bool {
        cwd().createDir(io, path, .default_dir) catch return false;
        return true;
    }

    /// Creates `path` and any missing parent directories.
    pub fn makePath(io: std.Io, path: []const u8) bool {
        if (path.len == 0 or std.mem.eql(u8, path, ".")) return true;
        cwd().createDirPath(io, path) catch return false;
        return true;
    }

    /// Reports whether `path` is a directory.
    pub fn isDir(io: std.Io, path: []const u8) bool {
        const st = cwd().statFile(io, path, .{}) catch return false;
        return st.kind == .directory;
    }

    /// Copies `srcPath` to `dstPath`, replacing an existing destination.
    pub fn copyFile(io: std.Io, srcPath: []const u8, dstPath: []const u8) bool {
        const dir = cwd();
        dir.copyFile(srcPath, dir, dstPath, io, .{ .replace = true }) catch return false;
        return true;
    }
};

/// Verifies a file on local disk against expected checksums and size parameters.
/// Returns `error.InvalidConfig` when `opts` is malformed or its size bounds
/// conflict.
pub fn verifyFile(path: []const u8, opts: VerifyOptions) DownloadError!void {
    try validateVerifyOptions(opts);
    const meta = fsMod.statPath(path) orelse return DownloadError.FileReadFailed;

    if (opts.expectedSize) |sz| {
        if (meta.size != sz) return DownloadError.ChecksumMismatch;
    }
    if (opts.minSize) |min| {
        if (meta.size < min) return DownloadError.ResponseTooSmall;
    }
    if (opts.maxSize) |max| {
        if (meta.size > max) return DownloadError.ResponseTooLarge;
    }

    if (opts.sha256 == null and opts.sha384 == null and opts.sha512 == null and opts.md5 == null and opts.sha1 == null) {
        return;
    }

    // Never report success without verifying requested checksums.
    if (comptime builtin.cpu.arch == .wasm32) return DownloadError.Unsupported;
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    const file = FileOps.openRead(io, path) orelse return DownloadError.FileReadFailed;
    defer FileOps.close(io, file);

    var hasher = Hasher.init(opts);
    var buf: [64 * 1024]u8 = undefined;
    while (true) {
        const n = FileOps.read(io, file, &buf) catch return DownloadError.FileReadFailed;
        if (n == 0) break;
        hasher.update(buf[0..n]);
    }

    try hasher.verify(opts);
}

/// Parses a checksum file line (e.g. "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  target.zip").
pub fn parseChecksumFile(content: []const u8, filename: ?[]const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, content, '\n');
    while (it.next()) |rawLine| {
        const line = std.mem.trim(u8, rawLine, " \r\t");
        if (line.len == 0 or line[0] == '#') continue;

        var tokens = std.mem.tokenizeAny(u8, line, " \t");
        const hash = tokens.next() orelse continue;
        const fileToken = tokens.next();

        if (filename) |target| {
            if (fileToken) |ft| {
                const cleanTarget = std.fs.path.basename(target);
                var cleanFt = ft;
                if (cleanFt.len > 0 and cleanFt[0] == '*') cleanFt = cleanFt[1..];
                cleanFt = std.fs.path.basename(cleanFt);
                if (std.mem.eql(u8, cleanTarget, cleanFt)) {
                    return hash;
                }
            }
        } else {
            return hash;
        }
    }
    return null;
}

// Filename and Destination Sanitization

/// Sanitizes a filename to protect against directory traversal (`../`, `..\`) and reserved device names.
pub fn sanitizeFilename(name: []const u8) []const u8 {
    var s = name;
    // Strip query parameters or fragments if extracted from a URL
    if (std.mem.indexOfScalar(u8, s, '?')) |idx| s = s[0..idx];
    if (std.mem.indexOfScalar(u8, s, '#')) |idx| s = s[0..idx];

    // Get the base filename. Both separators are handled on every platform
    // rather than deferring to `std.fs.path.basename`, which only splits on
    // `\` on Windows: a `Content-Disposition` name arrives from a remote
    // server, so `..\..\evil` must not survive intact just because the
    // downloader happens to be running on POSIX, and the result may be
    // joined onto a destination path built with either separator.
    s = baseName(s);

    // If completely empty or dot, default to downloadedFile
    if (s.len == 0 or std.mem.eql(u8, s, ".") or std.mem.eql(u8, s, "..")) {
        return "downloaded_file";
    }
    // Windows treats these names as devices at any path and with any
    // extension ("CON", "nul.txt", "COM1"). Creating one fails or writes to
    // hardware, so an untrusted Content-Disposition must not select them.
    if (isWindowsReservedName(s)) return "downloaded_file";
    // Reject control characters and ':' (Windows drive letters / ADS streams).
    for (s) |ch| {
        if (ch < 0x20 or ch == 0x7F or ch == ':') return "downloaded_file";
    }

    return s;
}

fn isWindowsReservedName(name: []const u8) bool {
    const stem = if (std.mem.indexOfScalar(u8, name, '.')) |dot| name[0..dot] else name;
    if (std.ascii.eqlIgnoreCase(stem, "con") or
        std.ascii.eqlIgnoreCase(stem, "prn") or
        std.ascii.eqlIgnoreCase(stem, "aux") or
        std.ascii.eqlIgnoreCase(stem, "nul"))
    {
        return true;
    }
    if (stem.len == 4) {
        const prefix = stem[0..3];
        const digit = stem[3];
        if (std.ascii.isDigit(digit) and digit != '0' and
            (std.ascii.eqlIgnoreCase(prefix, "com") or std.ascii.eqlIgnoreCase(prefix, "lpt")))
        {
            return true;
        }
    }
    return false;
}

/// Substring after the last `/` or `\`, or the whole input when it holds
/// neither. A trailing separator leaves an empty name, which the caller
/// turns into the default.
fn baseName(s: []const u8) []const u8 {
    var i = s.len;
    while (i > 0) {
        i -= 1;
        if (s[i] == '/' or s[i] == '\\') return s[i + 1 ..];
    }
    return s;
}

/// Resolves destination path: if destination is a directory or empty, append sanitized filename from URL or header.
pub fn resolveDestination(
    allocator: Allocator,
    io: std.Io,
    dest: ?[]const u8,
    url: []const u8,
    contentDisposition: ?[]const u8,
) ![]const u8 {
    const rawDest = if (dest) |d| d else "";
    var isDir = false;
    if (rawDest.len == 0 or std.mem.eql(u8, rawDest, ".")) {
        isDir = true;
    } else if (rawDest[rawDest.len - 1] == '/' or rawDest[rawDest.len - 1] == '\\') {
        isDir = true;
    } else {
        isDir = FileOps.isDir(io, rawDest);
    }

    if (!isDir) return allocator.dupe(u8, rawDest);

    var chosenName: []const u8 = "downloaded_file";
    if (contentDisposition) |cd| {
        if (extractFilenameFromContentDisposition(cd)) |fname| {
            chosenName = fname;
        }
    } else {
        const urlBase = std.fs.path.basename(url);
        if (urlBase.len > 0 and !std.mem.eql(u8, urlBase, "/") and !std.mem.eql(u8, urlBase, "\\")) {
            chosenName = urlBase;
        }
    }

    const safeName = sanitizeFilename(chosenName);
    if (rawDest.len == 0 or std.mem.eql(u8, rawDest, ".")) {
        return allocator.dupe(u8, safeName);
    }
    return std.fs.path.join(allocator, &.{ rawDest, safeName });
}

fn extractFilenameFromContentDisposition(cd: []const u8) ?[]const u8 {
    const needle = "filename=";
    const idx = std.ascii.findIgnoreCase(cd, needle) orelse return null;
    var rem = std.mem.trim(u8, cd[idx + needle.len ..], " \t");
    if (rem.len == 0) return null;
    if (rem[0] == '"') {
        rem = rem[1..];
        const end = std.mem.indexOfScalar(u8, rem, '"') orelse rem.len;
        return rem[0..end];
    } else {
        const end = std.mem.indexOfAny(u8, rem, " ;\r\n") orelse rem.len;
        return rem[0..end];
    }
}

// Download Engine

/// Streaming downloader bound to a `Client` and allocator.
pub const Downloader = struct {
    allocator: Allocator,
    client: *Client,

    /// Creates a new `Downloader` from `client`.
    pub fn init(allocator: Allocator, client: *Client) Downloader {
        return .{
            .allocator = allocator,
            .client = client,
        };
    }

    /// Downloads a remote HTTP/HTTPS resource to a local destination file.
    pub fn download(
        self: *Downloader,
        url: []const u8,
        options: DownloadOptions,
    ) DownloadError!DownloadResult {
        try validateOptions(DownloadOptionsSchema, options);
        try validateVerifyOptions(options.verify);
        const startTime = clock.monotonicMillis(self.client.io);

        // 1. Resolve destination
        const dest = resolveDestination(self.allocator, self.client.io, options.path, url, null) catch return DownloadError.OutOfMemory;
        defer self.allocator.free(dest);

        // 2. Create parent directories if requested
        if (options.createDirs) {
            if (std.fs.path.dirname(dest)) |parent| {
                if (parent.len > 0 and !std.mem.eql(u8, parent, ".")) {
                    _ = FileOps.makePath(self.client.io, parent);
                }
            }
        }

        // 3. Handle existing destination policy
        const existingMeta = fsMod.statPath(dest);
        if (existingMeta) |meta| {
            switch (options.existing) {
                .fail => return DownloadError.DestinationExists,
                .skip => {
                    var res = makeDownloadResult(dest, 0, meta.size, @intCast(clock.monotonicMillis(self.client.io) - startTime), 200);
                    res.skipped = true;
                    return res;
                },
                .verifyExisting => {
                    if (verifyFile(dest, options.verify)) |_| {
                        var res = makeDownloadResult(dest, 0, meta.size, @intCast(clock.monotonicMillis(self.client.io) - startTime), 200);
                        res.skipped = true;
                        res.verified = true;
                        return res;
                    } else |_| {
                        // Verification failed, proceed with re-download
                    }
                },

                .overwrite, .resumePartial, .replaceIfChanged => {},
            }
        }

        // 4. Temporary part file strategy
        var tempPath: []const u8 = undefined;
        var isTemp = false;
        if (options.atomic) {
            tempPath = std.fmt.allocPrint(self.allocator, "{s}{s}", .{ dest, options.tempSuffix }) catch return DownloadError.OutOfMemory;
            isTemp = true;
        } else {
            tempPath = self.allocator.dupe(u8, dest) catch return DownloadError.OutOfMemory;
        }
        defer self.allocator.free(tempPath);

        // 5. Check for partial resume
        var resumeOffset: u64 = 0;
        if (options.existing.isResume()) {
            if (fsMod.statPath(tempPath)) |tmeta| {
                resumeOffset = tmeta.size;
            } else if (existingMeta) |emeta| {
                resumeOffset = emeta.size;
            }
        }

        // 6. Setup progress presentation
        var progressTracker = ProgressTracker.init(self.allocator, self.client.io, url, dest, options);
        defer progressTracker.deinit();

        // 7. Perform download loop with retries
        var attempt: u32 = 0;
        var result: DownloadResult = .{
            .destination = dest,
            .downloadedBytes = 0,
            .totalBytes = null,
            .elapsedMs = 0,
            .statusCode = 0,
        };

        while (attempt <= options.maxRetries) : (attempt += 1) {
            if (options.cancel) |cf| {
                if (cf.load(.acquire)) return DownloadError.Cancelled;
            }

            const downloadRes = self.performTransfer(
                url,
                tempPath,
                dest,
                resumeOffset,
                options,
                &progressTracker,
            );

            if (downloadRes) |res| {
                result = res;
                break;
            } else |err| {
                // Deterministic outcomes are never retried.
                if (err == DownloadError.Cancelled or
                    err == DownloadError.DestinationExists or
                    err == DownloadError.ChecksumMismatch or
                    err == DownloadError.RangeUnsatisfiable or
                    err == DownloadError.BadRequest or
                    err == DownloadError.AuthenticationFailed or
                    err == DownloadError.FileNotFound or
                    err == DownloadError.ResponseTooLarge or
                    err == DownloadError.ResponseTooSmall or
                    err == DownloadError.InvalidConfig)
                {
                    if (isTemp and !options.existing.isResume()) {
                        _ = FileOps.deleteFile(self.client.io, tempPath);
                    }
                    return err;
                }
                if (attempt >= options.maxRetries) {
                    if (isTemp and !options.existing.isResume()) {
                        _ = FileOps.deleteFile(self.client.io, tempPath);
                    }
                    return err;
                }
                clock.sleepMillis(self.client.io, options.retryMs *| (@as(u64, 1) << @intCast(@min(attempt, 4))));
            }
        }

        // 8. Atomic Rename / Replace
        if (isTemp and !result.skipped) {
            if (!FileOps.renameFile(self.client.io, tempPath, dest)) {
                return DownloadError.FileRenameFailed;
            }
        }

        result.elapsedMs = @intCast(clock.monotonicMillis(self.client.io) - startTime);
        return result;
    }

    fn performTransfer(
        self: *Downloader,
        url: []const u8,
        tempPath: []const u8,
        destPath: []const u8,
        resumeOffset: u64,
        options: DownloadOptions,
        tracker: *ProgressTracker,
    ) DownloadError!DownloadResult {
        // Headers setup
        var customHeaders: std.ArrayList(Header) = .empty;
        defer customHeaders.deinit(self.allocator);

        for (options.headers) |h| {
            customHeaders.append(self.allocator, h) catch return DownloadError.OutOfMemory;
        }

        // Authentication
        var authBuf: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &authBuf);
        if (options.bearerAuth) |token| {
            const val = std.fmt.bufPrint(&authBuf, "Bearer {s}", .{token}) catch return DownloadError.AuthenticationFailed;
            customHeaders.append(self.allocator, .{ .name = "Authorization", .value = val }) catch return DownloadError.OutOfMemory;
        } else if (options.basicAuth) |basic| {
            const val = std.fmt.bufPrint(&authBuf, "Basic {s}", .{basic}) catch return DownloadError.AuthenticationFailed;
            customHeaders.append(self.allocator, .{ .name = "Authorization", .value = val }) catch return DownloadError.OutOfMemory;
        }

        if (options.apiKeyHeader) |hdr| {
            if (options.apiKeyValue) |val| {
                customHeaders.append(self.allocator, .{ .name = hdr, .value = val }) catch return DownloadError.OutOfMemory;
            }
        }

        if (options.cookie) |c| {
            customHeaders.append(self.allocator, .{ .name = "Cookie", .value = c }) catch return DownloadError.OutOfMemory;
        }

        // Resume Range header
        var rangeBuf: [64]u8 = undefined;
        var resuming = false;
        if (resumeOffset > 0) {
            const rangeStr = std.fmt.bufPrint(&rangeBuf, "bytes={d}-", .{resumeOffset}) catch return DownloadError.RangeNotSupported;
            customHeaders.append(self.allocator, .{ .name = "Range", .value = rangeStr }) catch return DownloadError.OutOfMemory;
            resuming = true;
        }

        // Conditional headers
        if (resuming) {
            var hasIfRange = false;
            for (customHeaders.items) |h| {
                if (std.ascii.eqlIgnoreCase(h.name, "if-range")) {
                    hasIfRange = true;
                    break;
                }
            }
            if (!hasIfRange) {
                if (resumeValidator(options.verify)) |validator| {
                    customHeaders.append(self.allocator, .{ .name = "If-Range", .value = validator }) catch return DownloadError.OutOfMemory;
                }
            }
        } else if (options.existing == .replaceIfChanged) {
            if (options.verify.etag) |etag| {
                customHeaders.append(self.allocator, .{ .name = "If-None-Match", .value = etag }) catch return DownloadError.OutOfMemory;
            }
            if (options.verify.lastModified) |lm| {
                customHeaders.append(self.allocator, .{ .name = "If-Modified-Since", .value = lm }) catch return DownloadError.OutOfMemory;
            }
        }

        var hasConnection = false;
        for (customHeaders.items) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "connection")) hasConnection = true;
        }
        if (!hasConnection) {
            customHeaders.append(self.allocator, .{ .name = "Connection", .value = "close" }) catch return DownloadError.OutOfMemory;
        }

        // Execute streaming request so response bodies are never buffered in RAM.
        var resp = self.client.requestStream(url, .{
            .method = .GET,
            .headers = customHeaders.items,
            .followRedirects = options.followRedirects,
            .maxRedirects = options.maxRedirects,
            .timeoutMs = options.timeoutMs orelse self.client.config.timeoutMs orelse 15000,
        }) catch |e| switch (e) {
            error.ConnectFailed => return DownloadError.ConnectionFailed,
            error.TooManyRedirects => return DownloadError.TooManyRedirects,
            else => return DownloadError.HttpError,
        };
        defer resp.deinit();

        // Check 304 Not Modified
        if (resp.status == 304) {
            var r = makeDownloadResult(destPath, 0, null, 0, 304);
            r.skipped = true;
            return r;
        }

        // Validate Status Code
        if (resp.status == 400) return DownloadError.BadRequest;
        if (resp.status == 401 or resp.status == 403) return DownloadError.AuthenticationFailed;
        if (resp.status == 404) return DownloadError.FileNotFound;
        if (resp.status == 416) {
            // RFC 9110 Section 14.2: a 416 carries Content-Range: bytes */N.
            // When resuming and the local file already holds all N bytes,
            // the download is complete — succeed without retransferring.
            if (resuming) {
                if (resp.header("content-range")) |cr| {
                    if (parseUnsatisfiedRange(cr)) |complete| {
                        if (complete == resumeOffset) {
                            var r = makeDownloadResult(destPath, 0, complete, 0, 200);
                            r.resumed = true;
                            r.skipped = true;
                            return r;
                        }
                    }
                }
            }
            return DownloadError.RangeUnsatisfiable;
        }
        if (resp.status >= 500 and resp.status <= 599) return DownloadError.ServerError;
        if (resp.status < 200 or resp.status >= 300) return DownloadError.HttpError;

        var actualOffset: u64 = 0;
        var rangeTotal: ?u64 = null;
        if (resuming and resp.status == 206) {
            // A 206 must start exactly where our partial file ends; a
            // missing or mismatched Content-Range is refused instead of
            // appending the wrong bytes at the wrong offset.
            if (!resumeRangeMatches(resp.header("content-range"), resumeOffset)) {
                return DownloadError.RangeNotSupported;
            }
            if (resp.header("content-range")) |cr| {
                if (parseContentRange(cr)) |parsed| rangeTotal = parsed.total;
            }
            actualOffset = resumeOffset;
        } else {
            resuming = false;
            actualOffset = 0;
        }

        // Determine total size
        var totalSize: ?u64 = null;
        if (resp.header("content-length")) |cl| {
            if (std.fmt.parseInt(u64, std.mem.trim(u8, cl, " "), 10)) |val| {
                totalSize = std.math.add(u64, val, actualOffset) catch return DownloadError.ResponseTooLarge;
            } else |_| {}
        }
        // Content-Range carries the complete length even when the 206
        // response omits Content-Length.
        if (rangeTotal) |rt| totalSize = rt;

        // Size limits enforcement
        if (totalSize) |tot| {
            if (options.verify.maxSize) |max| {
                if (tot > max) return DownloadError.ResponseTooLarge;
            }
            if (options.verify.minSize) |min| {
                if (tot < min) return DownloadError.ResponseTooSmall;
            }
            if (options.verify.expectedSize) |exp| {
                if (tot != exp) return DownloadError.ChecksumMismatch;
            }
        }
        if (options.verify.maxSize) |max| {
            if (actualOffset > max) return DownloadError.ResponseTooLarge;
        }

        tracker.startWithStatus(totalSize, resp.status);

        // Open destination / temp file
        const fileHandle = blk: {
            if (actualOffset > 0) {
                break :blk FileOps.openReadWrite(self.client.io, tempPath) orelse return DownloadError.FileCreateFailed;
            } else {
                break :blk FileOps.createTruncate(self.client.io, tempPath) orelse return DownloadError.FileCreateFailed;
            }
        };
        defer FileOps.close(self.client.io, fileHandle);

        // Streaming to file with incremental hashing
        var hasher = Hasher.init(options.verify);

        // If resuming, hash existing bytes so every enabled digest and
        // returned sha256Hex cover the full file.
        if (actualOffset > 0) {
            const rf = FileOps.openRead(self.client.io, tempPath) orelse return DownloadError.FileReadFailed;
            defer FileOps.close(self.client.io, rf);
            var rBuf: [32 * 1024]u8 = undefined;
            var readSoFar: u64 = 0;
            while (readSoFar < actualOffset) {
                const toRead: usize = @intCast(@min(@as(u64, rBuf.len), actualOffset - readSoFar));
                const n = FileOps.read(self.client.io, rf, rBuf[0..toRead]) catch return DownloadError.FileReadFailed;
                if (n == 0) break;
                hasher.update(rBuf[0..n]);
                readSoFar += n;
            }
            if (readSoFar != actualOffset) return DownloadError.FileReadFailed;
        }

        // Stream body incrementally straight to disk.
        var writtenBytes: u64 = actualOffset;
        var chunkBuf: [32 * 1024]u8 = undefined;

        while (true) {
            if (options.cancel) |cf| {
                if (cf.load(.acquire)) {
                    tracker.cancel();
                    return DownloadError.Cancelled;
                }
            }

            const n = resp.body.read(&chunkBuf) catch |e| {
                tracker.fail();
                if (e == error.Cancelled) return DownloadError.Cancelled;
                return DownloadError.HttpError;
            };
            if (n == 0) break;
            const chunk = chunkBuf[0..n];

            if (options.verify.maxSize) |max| {
                if (chunk.len > max -| writtenBytes) {
                    tracker.fail();
                    return DownloadError.ResponseTooLarge;
                }
            }

            if (!FileOps.writeAllAt(self.client.io, fileHandle, chunk, writtenBytes)) return DownloadError.FileWriteFailed;
            hasher.update(chunk);

            writtenBytes +|= chunk.len;
            tracker.update(writtenBytes);
        }

        if (options.verify.minSize) |min| {
            if (writtenBytes < min) {
                tracker.fail();
                return DownloadError.ResponseTooSmall;
            }
        }
        if (options.verify.expectedSize) |exp| {
            if (writtenBytes != exp) {
                tracker.fail();
                return DownloadError.ChecksumMismatch;
            }
        }

        // Verify checksums
        hasher.verify(options.verify) catch |err| {
            tracker.fail();
            return err;
        };

        tracker.finish();

        var res = makeDownloadResult(destPath, writtenBytes, totalSize, 0, resp.status);
        res.resumed = resuming;
        res.overwritten = true;
        res.verified = true;
        res.sha256Hex = hasher.finalSha256Hex();
        return res;
    }
};

// Progress Presentation Tracker

fn formatElapsed(ns: u64, buf: []u8) []const u8 {
    return loaders.formatNs(buf, ns);
}

fn formatEta(ns: u64, buf: []u8) []const u8 {
    return loaders.formatNs(buf, ns);
}

fn formatSpeed(perSec: f64, buf: []u8) []const u8 {
    return loaders.formatRate(buf, perSec);
}

/// Tracks progress callbacks and optional terminal progress bars for one download.
pub const ProgressTracker = struct {
    allocator: Allocator,
    io: std.Io,
    url: []const u8,
    destination: []const u8,
    options: DownloadOptions,
    /// Operation start timestamp.
    startTime: i64,
    /// Timestamp of the last progress update.
    lastUpdateTime: i64,
    /// Byte count at the last progress update.
    lastBytes: u64,
    /// Optional total size in bytes.
    totalBytes: ?u64,
    statusCode: u16 = 0,
    bar: ?loaders.ProgressBar,
    isTty: bool,

    /// Creates a new `ProgressTracker` from `url`, `destination`, and `options`.
    pub fn init(allocator: Allocator, io: std.Io, url: []const u8, destination: []const u8, options: DownloadOptions) ProgressTracker {
        const isTty = loaders.terminal.getSize(io).cols > 0;
        return .{
            .allocator = allocator,
            .io = io,
            .url = url,
            .destination = destination,
            .options = options,
            .startTime = clock.monotonicMillis(io),
            .lastUpdateTime = clock.monotonicMillis(io),
            .lastBytes = 0,
            .totalBytes = null,
            .bar = null,
            .isTty = isTty,
        };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *ProgressTracker) void {
        if (self.bar) |*b| b.deinit();
    }

    /// Starts progress tracking for a download with optional total size.
    pub fn start(self: *ProgressTracker, totalSize: ?u64) void {
        self.startWithStatus(totalSize, 200);
    }

    /// Starts progress tracking with the response status that produced the body.
    pub fn startWithStatus(self: *ProgressTracker, totalSize: ?u64, statusCode: u16) void {
        self.totalBytes = totalSize;
        self.statusCode = statusCode;
        self.startTime = clock.monotonicMillis(self.io);
        self.lastUpdateTime = self.startTime;

        const shouldRenderBar = (self.options.progress == .auto and self.isTty) or (self.options.progress == .enabled);
        if (shouldRenderBar) {
            const noColor = if (env.get("NO_COLOR")) |v| v.len > 0 else false;
            const useColor = self.isTty and !noColor;
            const tot = totalSize orelse 100;
            const pb = loaders.ProgressBar.init(self.allocator, self.io, .{
                .total = tot,
                .prefix = std.fs.path.basename(self.destination),
                .style = .{
                    .filled = "=",
                    .empty = "-",
                    .head = ">",
                    .leftBracket = "[",
                    .rightBracket = "]",
                },
                .color = if (useColor) tint.color.ansi4.cyan.fg() else null,
                .template = if (totalSize != null)
                    "{prefix} {bar} {percent}% | {elapsed} | {speed} | ETA: {eta}"
                else
                    "{prefix} {bar} | {elapsed} | {speed}",
                .formatters = .{
                    .elapsed = formatElapsed,
                    .eta = formatEta,
                    .speed = formatSpeed,
                },
            }) catch null;
            if (pb) |b| {
                self.bar = b;
                self.bar.?.start() catch {};
                self.bar.?.forceRedraw();
            }
        }

        if (self.options.onProgress) |cb| {
            cb(.{
                .url = self.url,
                .destination = self.destination,
                .downloadedBytes = 0,
                .totalBytes = totalSize,
                .percentage = if (totalSize != null) 0.0 else null,
                .speedBps = 0.0,
                .etaSeconds = null,
                .elapsedMs = 0,
                .statusCode = self.statusCode,
                .state = .starting,
            }, self.options.userData);
        }
    }

    /// Records progress after `downloadedBytes` have been written and emits
    /// a progress event to the bar or callback when configured.
    pub fn update(self: *ProgressTracker, downloadedBytes: u64) void {
        const now = clock.monotonicMillis(self.io);
        const elapsedTotalS = @max(0.001, @as(f64, @floatFromInt(@max(0, now - self.startTime))) / 1000.0);
        const speedBps = @as(f64, @floatFromInt(downloadedBytes)) / elapsedTotalS;

        var etaS: ?u64 = null;
        var percent: ?f32 = null;
        if (self.totalBytes) |tot| {
            if (tot > 0) {
                percent = @as(f32, @floatFromInt(downloadedBytes)) / @as(f32, @floatFromInt(tot)) * 100.0;
                if (speedBps > 0 and downloadedBytes < tot) {
                    etaS = @intFromFloat(@as(f64, @floatFromInt(tot - downloadedBytes)) / speedBps);
                }
            }
        }

        self.lastBytes = downloadedBytes;

        if (self.bar) |*b| {
            b.setProgress(downloadedBytes);
        }

        if (self.options.onProgress) |cb| {
            cb(.{
                .url = self.url,
                .destination = self.destination,
                .downloadedBytes = downloadedBytes,
                .totalBytes = self.totalBytes,
                .percentage = percent,
                .speedBps = speedBps,
                .etaSeconds = etaS,
                .elapsedMs = @intCast(@max(0, now - self.startTime)),
                .statusCode = self.statusCode,
                .state = .downloading,
            }, self.options.userData);
        }
    }

    /// Completes the bar and emits a final `.completed` progress event.
    pub fn finish(self: *ProgressTracker) void {
        const finalBytes = if (self.totalBytes) |tot| tot else self.lastBytes;
        if (self.bar) |*b| {
            b.setProgress(finalBytes);
            b.finish(.{ .clear = false, .newline = true });
        }
        if (self.options.onProgress) |cb| {
            cb(.{
                .url = self.url,
                .destination = self.destination,
                .downloadedBytes = finalBytes,
                .totalBytes = self.totalBytes orelse finalBytes,
                .percentage = 100.0,
                .speedBps = 0.0,
                .etaSeconds = 0,
                .elapsedMs = @intCast(@max(0, clock.monotonicMillis(self.io) - self.startTime)),
                .statusCode = self.statusCode,
                .state = .completed,
            }, self.options.userData);
        }
    }

    /// Marks the bar as failed and emits a `.failed` progress event.
    pub fn fail(self: *ProgressTracker) void {
        if (self.bar) |*b| b.fail("Download failed");
        if (self.options.onProgress) |cb| {
            cb(.{
                .url = self.url,
                .destination = self.destination,
                .downloadedBytes = 0,
                .totalBytes = self.totalBytes,
                .percentage = null,
                .speedBps = 0.0,
                .etaSeconds = null,
                .elapsedMs = @intCast(@max(0, clock.monotonicMillis(self.io) - self.startTime)),
                .statusCode = self.statusCode,
                .state = .failed,
            }, self.options.userData);
        }
    }

    /// Marks the bar as cancelled and emits a `.cancelled` progress event.
    pub fn cancel(self: *ProgressTracker) void {
        if (self.bar) |*b| b.fail("Download cancelled");
        if (self.options.onProgress) |cb| {
            cb(.{
                .url = self.url,
                .destination = self.destination,
                .downloadedBytes = 0,
                .totalBytes = self.totalBytes,
                .percentage = null,
                .speedBps = 0.0,
                .etaSeconds = null,
                .elapsedMs = @intCast(@max(0, clock.monotonicMillis(self.io) - self.startTime)),
                .statusCode = if (self.statusCode == 0) 499 else self.statusCode,
                .state = .cancelled,
            }, self.options.userData);
        }
    }
};

// Updater

const UpdateOptionsSchema = z.objectOf(.{
    .path = z.withDefault(z.string(.{}), ""),
    .verify = z.withDefault(VerifyOptionsSchema, .{}),
    .progress = z.withDefault(z.enumType(ProgressMode, .{}), .auto),
    .backupExisting = z.withDefault(z.boolean(.{}), true),
    .backupSuffix = z.withDefault(z.string(.{ .min = 1 }), ".bak"),
    .cancel = z.optional(typedSchema(*const std.atomic.Value(bool))),
}, .{});
/// Options for updating an existing downloaded file.
pub const UpdateOptions = UpdateOptionsSchema.Value;

/// Safely updates an existing executable or asset on disk with rollback preservation.
pub fn updateFile(
    allocator: Allocator,
    client: *Client,
    url: []const u8,
    options: UpdateOptions,
) DownloadError!DownloadResult {
    try validateOptions(UpdateOptionsSchema, options);
    try validateVerifyOptions(options.verify);
    if (options.path.len == 0) return DownloadError.InvalidConfig;
    var dl = Downloader.init(allocator, client);

    const targetPath = options.path;
    const tempTarget = std.fmt.allocPrint(allocator, "{s}.update-tmp", .{targetPath}) catch return DownloadError.OutOfMemory;
    defer allocator.free(tempTarget);

    // 1. Download to temporary file
    const res = try dl.download(url, .{
        .path = tempTarget,
        .verify = options.verify,
        .progress = options.progress,
        .atomic = true,
        .existing = .overwrite,
        .cancel = options.cancel,
    });

    // 2. Backup existing file if requested
    var backupPath: ?[]const u8 = null;
    if (options.backupExisting) {
        backupPath = std.fmt.allocPrint(allocator, "{s}{s}", .{ targetPath, options.backupSuffix }) catch null;
        if (backupPath) |bp| {
            _ = FileOps.copyFile(client.io, targetPath, bp);
        }
    }
    defer if (backupPath) |bp| allocator.free(bp);

    // 3. Atomically replace target with verified new file
    if (!FileOps.renameFile(client.io, tempTarget, targetPath)) {
        return DownloadError.FileRenameFailed;
    }

    var finalRes = res;
    const len = @min(targetPath.len, finalRes.destinationBuf.len);
    @memcpy(finalRes.destinationBuf[0..len], targetPath[0..len]);
    finalRes.destinationLen = len;
    finalRes.destination = finalRes.destinationBuf[0..len];
    return finalRes;
}

/// Standalone helper to query remote server metadata, size, filename, and headers.
pub fn lookupFileInfo(
    client: *Client,
    url: []const u8,
    options: DownloadOptions,
) DownloadError!RemoteFileInfo {
    try validateOptions(DownloadOptionsSchema, options);
    try validateVerifyOptions(options.verify);
    // 1. Try HEAD request first with Connection: close and sensible timeout
    const defaultTimeout: u64 = options.timeoutMs orelse client.config.timeoutMs orelse 15000;
    var headHeaders: std.ArrayList(Header) = .empty;
    defer headHeaders.deinit(client.allocator);
    for (options.headers) |h| {
        headHeaders.append(client.allocator, h) catch return DownloadError.OutOfMemory;
    }
    headHeaders.append(client.allocator, .{ .name = "Connection", .value = "close" }) catch return DownloadError.OutOfMemory;

    var headResp = client.head(url, .{
        .headers = headHeaders.items,
        .followRedirects = options.followRedirects,
        .maxRedirects = options.maxRedirects,
        .timeoutMs = defaultTimeout,
    }) catch |err| switch (err) {
        error.ConnectFailed => return DownloadError.ConnectionFailed,
        error.TooManyRedirects => return DownloadError.TooManyRedirects,
        else => return DownloadError.HttpError,
    };
    defer headResp.deinit();

    if (headResp.status != 405 and headResp.status != 501) {
        return parseRemoteFileInfo(url, headResp.status, headResp.headers);
    }

    // 2. Fallback to GET with Range: bytes=0-0 if HEAD method is not allowed
    var getHeaders: std.ArrayList(Header) = .empty;
    defer getHeaders.deinit(client.allocator);
    for (options.headers) |h| {
        getHeaders.append(client.allocator, h) catch return DownloadError.OutOfMemory;
    }
    getHeaders.append(client.allocator, .{ .name = "Range", .value = "bytes=0-0" }) catch return DownloadError.OutOfMemory;
    getHeaders.append(client.allocator, .{ .name = "Connection", .value = "close" }) catch return DownloadError.OutOfMemory;

    var getResp = client.get(url, .{
        .headers = getHeaders.items,
        .followRedirects = options.followRedirects,
        .maxRedirects = options.maxRedirects,
        .timeoutMs = defaultTimeout,
    }) catch |err| switch (err) {
        error.ConnectFailed => return DownloadError.ConnectionFailed,
        error.TooManyRedirects => return DownloadError.TooManyRedirects,
        else => return DownloadError.HttpError,
    };
    defer getResp.deinit();

    return parseRemoteFileInfo(url, getResp.status, getResp.headers);
}

fn parseRemoteFileInfo(sourceUrl: []const u8, status: u16, headers: []const Header) RemoteFileInfo {
    var info = RemoteFileInfo{
        .status = status,
    };

    const ulen = @min(sourceUrl.len, info.urlBuf.len);
    @memcpy(info.urlBuf[0..ulen], sourceUrl[0..ulen]);
    info.urlLen = ulen;

    var contentDisposition: ?[]const u8 = null;

    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "Content-Length")) {
            info.fileSize = std.fmt.parseInt(u64, std.mem.trim(u8, h.value, " \t"), 10) catch null;
        } else if (std.ascii.eqlIgnoreCase(h.name, "Content-Range")) {
            if (std.mem.lastIndexOfScalar(u8, h.value, '/')) |slashIdx| {
                const totalPart = std.mem.trim(u8, h.value[slashIdx + 1 ..], " \t");
                if (!std.mem.eql(u8, totalPart, "*")) {
                    if (std.fmt.parseInt(u64, totalPart, 10)) |tot| {
                        info.fileSize = tot;
                    } else |_| {}
                }
            }
        } else if (std.ascii.eqlIgnoreCase(h.name, "Content-Disposition")) {
            contentDisposition = h.value;
        } else if (std.ascii.eqlIgnoreCase(h.name, "Content-Type")) {
            const val = std.mem.trim(u8, h.value, " \t");
            const len = @min(val.len, info.contentTypeBuf.len);
            @memcpy(info.contentTypeBuf[0..len], val[0..len]);
            info.contentTypeLen = len;
        } else if (std.ascii.eqlIgnoreCase(h.name, "ETag")) {
            const val = std.mem.trim(u8, h.value, " \t");
            const len = @min(val.len, info.etagBuf.len);
            @memcpy(info.etagBuf[0..len], val[0..len]);
            info.etagLen = len;
        } else if (std.ascii.eqlIgnoreCase(h.name, "Last-Modified")) {
            const val = std.mem.trim(u8, h.value, " \t");
            const len = @min(val.len, info.lastModifiedBuf.len);
            @memcpy(info.lastModifiedBuf[0..len], val[0..len]);
            info.lastModifiedLen = len;
        } else if (std.ascii.eqlIgnoreCase(h.name, "Accept-Ranges")) {
            if (std.ascii.findIgnoreCase(h.value, "bytes") != null) {
                info.acceptsRanges = true;
            }
        } else if (std.ascii.eqlIgnoreCase(h.name, "Content-Encoding")) {
            const val = std.mem.trim(u8, h.value, " \t");
            const len = @min(val.len, info.contentEncodingBuf.len);
            @memcpy(info.contentEncodingBuf[0..len], val[0..len]);
            info.contentEncodingLen = len;
        }
    }

    var fname: []const u8 = "downloaded_file";
    if (contentDisposition) |cd| {
        if (extractFilenameFromContentDisposition(cd)) |cdName| {
            fname = sanitizeFilename(cdName);
        } else {
            fname = sanitizeFilename(sourceUrl);
        }
    } else {
        fname = sanitizeFilename(sourceUrl);
    }

    const flen = @min(fname.len, info.fileNameBuf.len);
    @memcpy(info.fileNameBuf[0..flen], fname[0..flen]);
    info.fileNameLen = flen;

    return info;
}

// Unit Tests

test "filename sanitization protects against path traversal" {
    try std.testing.expectEqualStrings("test.zip", sanitizeFilename("../../../test.zip"));
    try std.testing.expectEqualStrings("file.tar.gz", sanitizeFilename("..\\..\\file.tar.gz"));
    try std.testing.expectEqualStrings("archive.bin", sanitizeFilename("http://example.com/downloads/archive.bin?token=123#hash"));
    try std.testing.expectEqualStrings("downloaded_file", sanitizeFilename(""));
    try std.testing.expectEqualStrings("downloaded_file", sanitizeFilename("."));
    try std.testing.expectEqualStrings("downloaded_file", sanitizeFilename(".."));
}

test "filename sanitization is identical on every platform" {
    // Regression: this used to route through `std.fs.path.basename`, which
    // only treats `\` as a separator on Windows, so the same server-supplied
    // name was sanitized on Windows and passed through untouched on Linux
    // and macOS. Traversal must not depend on the host.
    const cases = [_]struct { in: []const u8, want: []const u8 }{
        .{ .in = "..\\..\\..\\etc\\passwd", .want = "passwd" },
        .{ .in = "../../../etc/passwd", .want = "passwd" },
        .{ .in = "..\\../mixed/separators.bin", .want = "separators.bin" },
        .{ .in = "../mixed\\separators.bin", .want = "separators.bin" },
        .{ .in = "C:\\Windows\\System32\\evil.dll", .want = "evil.dll" },
        .{ .in = "C:\\temp\\report.pdf?v=2", .want = "report.pdf" },
        .{ .in = "dir/sub/name with spaces.txt", .want = "name with spaces.txt" },
        // A trailing separator leaves nothing behind, so the default wins.
        .{ .in = "dir/", .want = "downloaded_file" },
        .{ .in = "dir\\", .want = "downloaded_file" },
        .{ .in = "..\\", .want = "downloaded_file" },
        // A bare traversal component is never a usable filename.
        .{ .in = "..", .want = "downloaded_file" },
        .{ .in = "../..", .want = "downloaded_file" },
        .{ .in = "..\\..", .want = "downloaded_file" },
    };
    for (cases) |c| {
        try std.testing.expectEqualStrings(c.want, sanitizeFilename(c.in));
    }
}

test "filename sanitization rejects Windows reserved device names" {
    // A remote server controls Content-Disposition, so it must not be able
    // to select a Windows device path. Reserved names are special regardless
    // of extension and case.
    const reserved = [_][]const u8{
        "CON",  "con",      "NUL",  "nul.txt",  "PRN", "AUX",
        "COM1", "com9.log", "LPT1", "lpt9.dat",
    };
    for (reserved) |name| {
        try std.testing.expectEqualStrings("downloaded_file", sanitizeFilename(name));
    }
    // Out-of-range and non-device stems are ordinary files.
    try std.testing.expectEqualStrings("COM10", sanitizeFilename("COM10"));
    try std.testing.expectEqualStrings("LPT0.txt", sanitizeFilename("LPT0.txt"));
    try std.testing.expectEqualStrings("console.log", sanitizeFilename("console.log"));
    try std.testing.expectEqualStrings("com1x.txt", sanitizeFilename("com1x.txt"));
}

test "parse checksum file formats" {
    const sample =
        \\# GNU coreutils checksums
        \\e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.txt
        \\ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad *test.bin
        \\
    ;
    const h1 = parseChecksumFile(sample, "empty.txt");
    try std.testing.expect(h1 != null);
    try std.testing.expectEqualStrings("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", h1.?);

    const h2 = parseChecksumFile(sample, "test.bin");
    try std.testing.expect(h2 != null);
    try std.testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", h2.?);

    const h3 = parseChecksumFile(sample, "notfound.txt");
    try std.testing.expect(h3 == null);
}

test "streaming hasher calculates sha256 and verifies successfully" {
    const data = "hello world streaming download verification";
    var hasher = Hasher.init(.{
        .sha256 = "456fa02ee650c20d3cd882a644401888caccad7106e742558fecc36946ca3987",
    });
    hasher.update(data[0..10]);
    hasher.update(data[10..25]);
    hasher.update(data[25..]);

    try hasher.verify(.{
        .sha256 = "456fa02ee650c20d3cd882a644401888caccad7106e742558fecc36946ca3987",
    });

    try std.testing.expectError(DownloadError.ChecksumMismatch, hasher.verify(.{
        .sha256 = "0000000000000000000000000000000000000000000000000000000000000000",
    }));
}

test "resolveDestination handles direct file and directories" {
    const a = std.testing.allocator;
    var ioContext = try @import("../sockets/root.zig").tcp.IoContext.init(a);
    defer ioContext.deinit();
    const r1 = try resolveDestination(a, ioContext.io, "build/out.bin", "http://example.com/file.zip", null);
    defer a.free(r1);
    try std.testing.expectEqualStrings("build/out.bin", r1);

    const r2 = try resolveDestination(a, ioContext.io, "build/", "http://example.com/data.tar.gz", null);
    defer a.free(r2);
    try std.testing.expect(std.mem.endsWith(u8, r2, "data.tar.gz"));

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const existingDir = try tmp.dir.realPathFileAlloc(ioContext.io, ".", a);
    defer a.free(existingDir);
    const r3 = try resolveDestination(a, ioContext.io, existingDir, "http://example.com/existing-dir.bin", null);
    defer a.free(r3);
    try std.testing.expect(std.mem.endsWith(u8, r3, "existing-dir.bin"));
}

test "custom progress callback receives events" {
    if (builtin.cpu.arch == .wasm32) return;
    const CustomState = struct {
        called: std.atomic.Value(bool) = .init(false),
        total: std.atomic.Value(usize) = .init(0),
        downloaded: std.atomic.Value(usize) = .init(0),
        status: std.atomic.Value(u16) = .init(0),
        completed: std.atomic.Value(bool) = .init(false),

        fn onProgress(info: ProgressInfo, userData: ?*const anyopaque) void {
            const self = @constCast(@as(*const @This(), @ptrCast(@alignCast(userData.?))));
            self.called.store(true, .release);
            self.total.store(@intCast(info.totalBytes orelse 0), .release);
            self.downloaded.store(@intCast(info.downloadedBytes), .release);
            self.status.store(info.statusCode, .release);
            if (info.state == .completed) {
                self.completed.store(true, .release);
            }
        }
    };

    var threaded: std.Io.Threaded = .init_single_threaded;
    var state: CustomState = .{};
    var tracker = ProgressTracker.init(std.testing.allocator, threaded.io(), "http://example.com/test.bin", "test.bin", .{
        .progress = .custom,
        .onProgress = CustomState.onProgress,
        .userData = &state,
    });
    defer tracker.deinit();

    tracker.startWithStatus(1024, 206);
    try std.testing.expect(state.called.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1024), state.total.load(.acquire));
    try std.testing.expectEqual(@as(u16, 206), state.status.load(.acquire));

    tracker.update(512);
    try std.testing.expectEqual(@as(usize, 512), state.downloaded.load(.acquire));

    tracker.finish();
    try std.testing.expect(state.completed.load(.acquire));
    try std.testing.expectEqual(@as(u16, 206), state.status.load(.acquire));
}

test "existing file policy resume check" {
    try std.testing.expect(ExistingFilePolicy.resumePartial.isResume());
    try std.testing.expect(!ExistingFilePolicy.overwrite.isResume());
    try std.testing.expect(!ExistingFilePolicy.fail.isResume());
    try std.testing.expect(!ExistingFilePolicy.skip.isResume());
}

test "unsatisfied range header parses complete length" {
    try std.testing.expectEqual(@as(?u64, 49672), parseUnsatisfiedRange("bytes */49672"));
    try std.testing.expectEqual(@as(?u64, 0), parseUnsatisfiedRange("bytes */0"));
    try std.testing.expectEqual(@as(?u64, null), parseUnsatisfiedRange("bytes 0-99/49672"));
    try std.testing.expectEqual(@as(?u64, null), parseUnsatisfiedRange("none"));
    try std.testing.expectEqual(@as(?u64, null), parseUnsatisfiedRange("bytes */abc"));
}

test "resume validates the 206 Content-Range against the partial file" {
    // Exact match: the reply starts where the partial file ends.
    try std.testing.expect(resumeRangeMatches("bytes 100-199/500", 100));
    // Unknown complete length is still a valid Content-Range.
    try std.testing.expect(resumeRangeMatches("bytes 100-199/*", 100));
    // A different start, a malformed value, or a missing header must never
    // be appended to the partial file.
    try std.testing.expect(!resumeRangeMatches("bytes 0-99/500", 100));
    try std.testing.expect(!resumeRangeMatches("bytes 200-299/500", 100));
    try std.testing.expect(!resumeRangeMatches("bytes 100-99/500", 100));
    try std.testing.expect(!resumeRangeMatches("items 100-199/500", 100));
    try std.testing.expect(!resumeRangeMatches(null, 100));

    const parsed = parseContentRange("bytes 100-199/500").?;
    try std.testing.expectEqual(@as(u64, 100), parsed.start);
    try std.testing.expectEqual(@as(u64, 199), parsed.end);
    try std.testing.expectEqual(@as(?u64, 500), parsed.total);
    try std.testing.expectEqual(@as(?u64, null), parseContentRange("bytes 100-199/*").?.total);
}

test "resume validator prefers strong ETag and falls back from weak ETag" {
    try std.testing.expectEqualStrings("\"version-1\"", resumeValidator(.{ .etag = "\"version-1\"" }).?);
    try std.testing.expectEqualStrings("Wed, 21 Oct 2015 07:28:00 GMT", resumeValidator(.{
        .etag = "W/\"version-1\"",
        .lastModified = "Wed, 21 Oct 2015 07:28:00 GMT",
    }).?);
    try std.testing.expect(resumeValidator(.{ .etag = "W/\"version-1\"" }) == null);
}

test "resumed download sends If-Range and appends the matching partial response" {
    if (builtin.single_threaded) return;
    const serverMod = @import("../server/http/core.zig");
    const routerMod = @import("../web/http/router/root.zig").router;
    const tcp = @import("../sockets/root.zig").tcp;
    const a = std.testing.allocator;
    var ioContext = try tcp.IoContext.init(a);
    defer ioContext.deinit();

    const Capture = struct {
        sawRange: std.atomic.Value(bool) = .init(false),
        sawValidator: std.atomic.Value(bool) = .init(false),

        fn handle(ctx: *routerMod.Context) anyerror!routerMod.Response {
            const capture: *@This() = @ptrCast(@alignCast(ctx.userData.?));
            if (ctx.header("range")) |value| {
                capture.sawRange.store(std.mem.eql(u8, value, "bytes=4-"), .release);
            }
            if (ctx.header("if-range")) |value| {
                capture.sawValidator.store(std.mem.eql(u8, value, "\"v1\""), .release);
            }
            return .{
                .status = 206,
                .body = "efgh",
                .headers = &.{.{ .name = "Content-Range", .value = "bytes 4-7/8" }},
            };
        }
    };

    var capture: Capture = .{};
    var server = try serverMod.Server.init(a, ioContext.io, .{ .host = "127.0.0.1", .port = 0 });
    defer server.deinit();
    try server.router.get("/file", Capture.handle, .{ .userData = &capture });
    const serverThread = try server.start();
    defer {
        server.requestShutdown();
        serverThread.join();
    }

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(ioContext.io, ".", a);
    defer a.free(root);
    const destination = try std.fs.path.join(a, &.{ root, "download.bin" });
    defer a.free(destination);
    const partial = try std.fmt.allocPrint(a, "{s}.part", .{destination});
    defer a.free(partial);
    const partialFile = FileOps.createTruncate(ioContext.io, partial) orelse return error.TestUnexpectedResult;
    defer FileOps.close(ioContext.io, partialFile);
    try std.testing.expect(FileOps.writeAllAt(ioContext.io, partialFile, "abcd", 0));

    var client = Client.init(a, ioContext.io, .{});
    defer client.deinit();
    var downloader = Downloader.init(a, &client);
    var urlBuf: [80]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/file", .{server.localPort()});
    const result = try downloader.download(url, .{
        .path = destination,
        .existing = .resumePartial,
        .atomic = true,
        .tempSuffix = ".part",
        .maxRetries = 0,
        .progress = .disabled,
        .verify = .{ .etag = "\"v1\"" },
    });

    try std.testing.expect(result.resumed);
    try std.testing.expectEqual(@as(u16, 206), result.statusCode);
    try std.testing.expect(capture.sawRange.load(.acquire));
    try std.testing.expect(capture.sawValidator.load(.acquire));
    const contents = try fsMod.readFileAlloc(a, destination);
    defer a.free(contents);
    try std.testing.expectEqualStrings("abcdefgh", contents);
}

test "remote file info size formatting" {
    var info = RemoteFileInfo{
        .status = 200,
        .fileSize = 15 * 1024 * 1024 + 500 * 1024,
    };
    const sampleName = "file.zip";
    @memcpy(info.fileNameBuf[0..sampleName.len], sampleName);
    info.fileNameLen = sampleName.len;

    var buf: [32]u8 = undefined;
    const formatted = info.formatSize(&buf);
    try std.testing.expectEqualStrings("15.49 MB", formatted);
    try std.testing.expectEqualStrings("file.zip", info.fileName());
}

test "verification options reject malformed checksums and conflicting bounds" {
    try std.testing.expectError(DownloadError.InvalidConfig, verifyFile("missing.bin", .{ .sha256 = "abc" }));
    try std.testing.expectError(DownloadError.InvalidConfig, verifyFile("missing.bin", .{ .minSize = 10, .maxSize = 5 }));
    try std.testing.expectError(DownloadError.InvalidConfig, verifyFile("missing.bin", .{ .expectedSize = 5, .minSize = 10 }));
    var hasher = Hasher.init(.{});
    try std.testing.expectError(DownloadError.InvalidConfig, hasher.verify(.{ .md5 = "zz" }));
}

test "filename sanitization rejects control chars and colons" {
    try std.testing.expectEqualStrings("downloaded_file", sanitizeFilename("file.txt:ads"));
    try std.testing.expectEqualStrings("downloaded_file", sanitizeFilename("bad\r\nname.txt"));
    try std.testing.expectEqualStrings("downloaded_file", sanitizeFilename("bad\x00name.txt"));
}
