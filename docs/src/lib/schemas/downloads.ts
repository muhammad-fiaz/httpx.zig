/**
 * Verified download manager options, verification rules, result fields,
 * progress updates, update options, and FTP transfer settings derived from
 * src/client/downloads.zig and src/concurrency/worker.zig.
 */

export interface DownloadOptions {
  /**
   * Destination file path or directory path (trailing `/` resolves remote/default filename safely).
   * @defaultValue ""
   * @remarks `[]const u8`
   */
  path?: string;
  /**
   * Extra request headers passed as `[]const Header`.
   * @defaultValue &.{}
   * @remarks `[]const Header`
   */
  headers?: Array<{ name: string; value: string }>;
  /**
   * Request and transfer timeout in milliseconds (`null` uses client/transport defaults).
   * @defaultValue null
   * @remarks `?u64`
   */
  timeoutMs?: number | null;
  /**
   * Maximum retry attempts on transient network or status errors.
   * @defaultValue 3
   * @remarks `u32`
   */
  maxRetries?: number;
  /**
   * Base retry delay in milliseconds.
   * @defaultValue 500
   * @remarks `u64`
   */
  retryMs?: number;
  /**
   * Automatically follow HTTP 3xx redirects; strips cross-origin credentials safely.
   * @defaultValue true
   * @remarks `bool`
   */
  followRedirects?: boolean;
  /**
   * Maximum redirect hops before returning `error.TooManyRedirects`.
   * @defaultValue 10
   * @remarks `u8`
   */
  maxRedirects?: number;
  /**
   * Collision and resume behavior: `.fail`, `.overwrite`, `.skip`, `.resumePartial`, `.verifyExisting`, or `.replaceIfChanged`.
   * @defaultValue .overwrite
   * @remarks `ExistingFilePolicy`
   * @fumadocsType `.fail | .overwrite | .skip | .resumePartial | .verifyExisting | .replaceIfChanged`
   */
  existing?: 'fail' | 'overwrite' | 'skip' | 'resumePartial' | 'verifyExisting' | 'replaceIfChanged';
  /**
   * Cryptographic digest, byte-size bounds, and validator checks enforced before committing atomic writes.
   * @defaultValue .{}
   * @remarks `VerifyOptions`
   * @fumadocsHref #type-table-downloads.ts-VerifyOptions
   */
  verify?: VerifyOptions;
  /**
   * Progress UI mode: `.auto`, `.enabled`, `.disabled`, `.quiet`, or `.custom`.
   * @defaultValue .auto
   * @remarks `ProgressMode`
   * @fumadocsType `.auto | .enabled | .disabled | .quiet | .custom`
   */
  progress?: 'auto' | 'enabled' | 'disabled' | 'quiet' | 'custom';
  /**
   * Custom callback invoked with `ProgressInfo` updates (typically with `.progress = .custom`).
   * @defaultValue null
   * @remarks `?*const fn (info: ProgressInfo, userData: ?*const anyopaque) void`
   * @fumadocsHref #type-table-downloads.ts-ProgressInfoFields
   */
  onProgress?: unknown | null;
  /**
   * Opaque context pointer forwarded unchanged into `onProgress`. Must outlive the `download` call.
   * @defaultValue null
   * @remarks `?*const anyopaque`
   */
  userData?: unknown | null;
  /**
   * Stream into `<path><tempSuffix>` and atomically rename only after download and verification succeed.
   * @defaultValue true
   * @remarks `bool`
   */
  atomic?: boolean;
  /**
   * Suffix appended to temporary part files during `.atomic = true` or `.resumePartial`.
   * @defaultValue ".httpx-part"
   * @remarks `[]const u8`
   */
  tempSuffix?: string;
  /**
   * Create missing parent directories before opening the destination or part file.
   * @defaultValue true
   * @remarks `bool`
   */
  createDirs?: boolean;
  /**
   * Cooperative cancellation atomic flag polled during the transfer loop.
   * @defaultValue null
   * @remarks `?*const std.atomic.Value(bool)`
   */
  cancel?: unknown | null;
  /**
   * Bearer token sent on initial origin requests.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  bearerAuth?: string | null;
  /**
   * `"user:pass"` basic authentication credentials.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  basicAuth?: string | null;
  /**
   * Header name for API-key auth (for example `"X-API-Key"`), paired with `apiKeyValue`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  apiKeyHeader?: string | null;
  /**
   * API key header value paired with `apiKeyHeader`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  apiKeyValue?: string | null;
  /**
   * Cookie header value attached to download requests.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  cookie?: string | null;
}

export interface VerifyOptions {
  /**
   * Expected lowercase or uppercase 64-char hex SHA-256 digest. Computed inline while streaming.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  sha256?: string | null;
  /**
   * Expected hex SHA-384 digest.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  sha384?: string | null;
  /**
   * Expected hex SHA-512 digest.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  sha512?: string | null;
  /**
   * Expected hex MD5 digest.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  md5?: string | null;
  /**
   * Expected hex SHA-1 digest.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  sha1?: string | null;
  /**
   * Require exact downloaded byte length; fails with `error.ChecksumMismatch` / size error on mismatch.
   * @defaultValue null
   * @remarks `?u64`
   */
  expectedSize?: number | null;
  /**
   * Minimum allowed downloaded byte count (`error.ResponseTooSmall` when shorter).
   * @defaultValue null
   * @remarks `?u64`
   */
  minSize?: number | null;
  /**
   * Maximum allowed downloaded byte count (`error.ResponseTooLarge` when exceeded).
   * @defaultValue null
   * @remarks `?u64`
   */
  maxSize?: number | null;
  /**
   * Expected HTTP `ETag` validator header value.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  etag?: string | null;
  /**
   * Expected HTTP `Last-Modified` header value.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  lastModified?: string | null;
  /**
   * URL of a `.sha256`/checksums manifest fetched automatically to extract the target file's hash.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  checksumFileUrl?: string | null;
}

export interface UpdateOptions {
  /**
   * Target local file path to replace safely.
   * @defaultValue ""
   * @remarks `[]const u8`
   */
  path: string;
  /**
   * Verification checks run on `<path>.update-tmp` before modifying the live file.
   * @defaultValue .{}
   * @remarks `VerifyOptions`
   */
  verify?: VerifyOptions;
  /**
   * Progress reporting mode (`.auto`, `.enabled`, `.disabled`, `.quiet`, `.custom`).
   * @defaultValue .auto
   * @remarks `ProgressMode`
   */
  progress?: 'auto' | 'enabled' | 'disabled' | 'quiet' | 'custom';
  /**
   * Copy existing destination file to `<path><backupSuffix>` before atomic rename.
   * @defaultValue true
   * @remarks `bool`
   */
  backupExisting?: boolean;
  /**
   * Filename suffix used when backing up an existing file.
   * @defaultValue ".bak"
   * @remarks `[]const u8`
   */
  backupSuffix?: string;
  /**
   * Cooperative cancellation atomic boolean pointer.
   * @defaultValue null
   * @remarks `?*const std.atomic.Value(bool)`
   */
  cancel?: unknown | null;
}

export interface DownloadResultFields {
  /**
   * Final saved destination path; always read via `httpx.client.download.destinationPath(&result)`.
   * @remarks `[]const u8 (via destinationPath(&res))`
   */
  destination: string;
  /**
   * Total bytes written during this download operation.
   * @remarks `u64`
   */
  downloadedBytes: number;
  /**
   * Total expected file size from `Content-Length` or `Content-Range`, when known.
   * @remarks `?u64`
   */
  totalBytes: number | null;
  /**
   * Total elapsed duration in milliseconds.
   * @remarks `u64`
   */
  elapsedMs: number;
  /**
   * Final HTTP status code (`200`, `206`, `304`, etc.).
   * @remarks `u16`
   */
  statusCode: number;
  /**
   * True when an interrupted `.httpx-part` transfer was resumed via `Range` (`206 Partial Content`).
   * @remarks `bool`
   */
  resumed: boolean;
  /**
   * True when download was skipped by `.skip`, `.verifyExisting`, or 304 `.replaceIfChanged`.
   * @remarks `bool`
   */
  skipped: boolean;
  /**
   * True when an existing target file was replaced.
   * @remarks `bool`
   */
  overwritten: boolean;
  /**
   * True when configured verification rules passed.
   * @remarks `bool`
   */
  verified: boolean;
  /**
   * Hex-encoded SHA-256 digest array when hashing ran (`?[64]u8`).
   * @remarks `?[64]u8`
   */
  sha256Hex: string | null;
}

export interface ProgressInfoFields {
  /**
   * Source download URL.
   * @remarks `[]const u8`
   */
  url: string;
  /**
   * Destination path on disk.
   * @remarks `[]const u8`
   */
  destination: string;
  /**
   * Bytes written so far.
   * @remarks `u64`
   */
  downloadedBytes: number;
  /**
   * Expected total byte length when known.
   * @remarks `?u64`
   */
  totalBytes: number | null;
  /**
   * Completion percentage (`0.0..100.0`) when `totalBytes` is known.
   * @remarks `?f32`
   */
  percentage: number | null;
  /**
   * Throughput in bytes per second.
   * @remarks `f64`
   */
  speedBps: number;
  /**
   * Estimated remaining seconds when `totalBytes` is known.
   * @remarks `?u64`
   */
  etaSeconds: number | null;
  /**
   * Elapsed transfer milliseconds.
   * @remarks `u64`
   */
  elapsedMs: number;
  /**
   * HTTP response status code. Zero means no response is available yet; pre-response cancellation uses 499.
   * @remarks `u16`
   */
  statusCode: number;
  /**
   * Current transfer phase: `.starting`, `.downloading`, `.verifying`, `.completed`, `.failed`, or `.cancelled`.
   * @remarks `ProgressState`
   * @fumadocsType `.starting | .downloading | .verifying | .completed | .failed | .cancelled`
   */
  state: 'starting' | 'downloading' | 'verifying' | 'completed' | 'failed' | 'cancelled';
}

export interface FtpDownloadConfig {
  /**
   * FTP/FTPS server hostname or IP address (non-empty).
   * @remarks `[]const u8`
   */
  host: string;
  /**
   * FTP control port.
   * @defaultValue 21
   * @remarks `u16`
   */
  port?: number;
  /**
   * FTP login username.
   * @defaultValue "anonymous"
   * @remarks `[]const u8`
   */
  user?: string;
  /**
   * FTP login password.
   * @defaultValue "anonymous@"
   * @remarks `[]const u8`
   */
  password?: string;
  /**
   * Enable explicit FTPS (`AUTH TLS`, `PBSZ 0`, `PROT P`).
   * @defaultValue false
   * @remarks `bool`
   */
  secure?: boolean;
  /**
   * Certificate verification policy for FTPS: `.caBundle`, `.none`, or `.customBundle`.
   * @defaultValue .caBundle
   * @remarks `TlsVerifyMode`
   */
  tlsVerify?: 'caBundle' | 'none' | 'customBundle';
  /**
   * Optional custom PEM CA certificate chain for FTPS verification.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  tlsCaPem?: string | null;
}

export interface FtpDownloadRequest {
  /**
   * Remote file path on the FTP server (for example `"/pub/archive.tar.gz"`).
   * @remarks `[]const u8`
   */
  remotePath: string;
  /**
   * Local file path on disk where the file will be saved.
   * @remarks `[]const u8`
   */
  destinationPath: string;
  /**
   * Post-transfer checksum and byte-size validation rules.
   * @defaultValue .{}
   * @remarks `VerifyOptions`
   */
  verify?: VerifyOptions;
  /**
   * Terminal/callback progress reporting mode.
   * @defaultValue .auto
   * @remarks `ProgressMode`
   */
  progress?: 'auto' | 'enabled' | 'disabled' | 'quiet' | 'custom';
  /**
   * Existing file conflict handling policy.
   * @defaultValue .overwrite
   * @remarks `ExistingFilePolicy`
   */
  existing?: 'fail' | 'overwrite' | 'skip' | 'resumePartial' | 'verifyExisting' | 'replaceIfChanged';
  /**
   * Transfer into a temporary part file before atomic rename.
   * @defaultValue true
   * @remarks `bool`
   */
  atomic?: boolean;
  /**
   * Cooperative cancellation atomic boolean flag pointer.
   * @defaultValue null
   * @remarks `?*const std.atomic.Value(bool)`
   */
  cancel?: unknown | null;
}
