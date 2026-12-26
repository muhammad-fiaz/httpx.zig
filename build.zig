const std = @import("std");

const compileStepMaxRss = 4 * 1024 * 1024 * 1024;

fn linkPlatformLibs(compile: *std.Build.Step.Compile, target: std.Build.ResolvedTarget) void {
    const os = target.result.os.tag;
    const arch = target.result.cpu.arch;
    const isWasm = arch == .wasm32 or arch == .wasm64;
    if (!isWasm) {
        compile.root_module.link_libc = true;
    }
    if (os == .windows and !isWasm) {
        compile.root_module.linkSystemLibrary("ws2_32", .{ .use_pkg_config = .no });
        compile.root_module.linkSystemLibrary("mswsock", .{ .use_pkg_config = .no });
    }
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Dependencies
    const zstdDep = b.dependency("zstd", .{ .target = target, .optimize = optimize });
    const brotliDep = b.dependency("brotli", .{ .target = target, .optimize = optimize });
    const envDep = b.dependency("env", .{ .target = target, .optimize = optimize });

    const isWasm = target.result.cpu.arch == .wasm32 or target.result.cpu.arch == .wasm64;
    const loadersDep = if (isWasm) null else b.dependency("loaders", .{ .target = target, .optimize = optimize });

    const regexDep = b.dependency("regex", .{ .target = target, .optimize = optimize });
    const tintDep = b.dependency("tint", .{});
    const ziganticDep = b.dependency("zigantic", .{ .target = target, .optimize = optimize });

    const ziganticModule = b.createModule(.{
        .root_source_file = ziganticDep.path("src/zigantic.zig"),
        .target = target,
        .optimize = optimize,
    });
    ziganticModule.addImport("tint", tintDep.module("tint"));

    const addHttpxImports = struct {
        fn apply(
            mod: *std.Build.Module,
            zstdM: *std.Build.Module,
            brotliM: *std.Build.Module,
            envM: *std.Build.Module,
            loadersM: ?*std.Build.Module,
            tintM: *std.Build.Module,
            regexM: *std.Build.Module,
            ziganticM: *std.Build.Module,
        ) void {
            mod.addImport("zstd", zstdM);
            mod.addImport("brotli", brotliM);
            mod.addImport("env", envM);
            if (loadersM) |ld| mod.addImport("loaders", ld);
            mod.addImport("tint", tintM);
            mod.addImport("regex", regexM);
            mod.addImport("zigantic", ziganticM);
        }
    }.apply;

    const zstdMod = zstdDep.module("zstd");
    const brotliMod = brotliDep.module("brotli");
    const envMod = envDep.module("env");
    const loadersMod = if (loadersDep) |ld| ld.module("loaders") else null;
    const tintMod = tintDep.module("tint");
    const regexMod = regexDep.module("regex");

    // Public module
    const httpxModule = b.addModule("httpx", .{
        .root_source_file = b.path("src/httpx.zig"),
    });
    addHttpxImports(httpxModule, zstdMod, brotliMod, envMod, loadersMod, tintMod, regexMod, ziganticModule);

    // Tests
    const tests = b.addTest(.{
        .name = "httpx-tests",
        .max_rss = compileStepMaxRss,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/httpx.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    addHttpxImports(tests.root_module, zstdMod, brotliMod, envMod, loadersMod, tintMod, regexMod, ziganticModule);
    linkPlatformLibs(tests, target);

    const runTests = b.addRunArtifact(tests);
    runTests.has_side_effects = true;
    const testStep = b.step("test", "Run unit tests");
    if (target.result.os.tag == @import("builtin").os.tag and target.result.cpu.arch == @import("builtin").cpu.arch) {
        testStep.dependOn(&runTests.step);
    } else {
        const installTests = b.addInstallArtifact(tests, .{});
        testStep.dependOn(&installTests.step);
    }

    // Static library
    const libModule = b.createModule(.{
        .root_source_file = b.path("src/httpx.zig"),
        .target = target,
        .optimize = optimize,
    });
    addHttpxImports(libModule, zstdMod, brotliMod, envMod, loadersMod, tintMod, regexMod, ziganticModule);
    const lib = b.addLibrary(.{ .name = "httpx", .linkage = .static, .max_rss = compileStepMaxRss, .root_module = libModule });
    linkPlatformLibs(lib, target);
    b.installArtifact(lib);

    const docsStep = b.step("docs", "Generate library documentation");
    const installDocs = b.addInstallDirectory(.{ .source_dir = lib.getEmittedDocs(), .install_dir = .prefix, .install_subdir = "docs" });
    docsStep.dependOn(&installDocs.step);

    // Auto-discover examples when building httpx directly.
    const io = b.graph.io;
    if (std.Io.Dir.cwd().openDir(io, "examples", .{ .iterate = true }) catch null) |examplesDirConst| {
        var examplesDir = examplesDirConst;
        defer examplesDir.close(io);
        var walker = examplesDir.walk(b.allocator) catch |err| {
            std.debug.panic("cannot walk examples: {}", .{err});
        };
        defer walker.deinit();

        const buildAllExamples = b.step("build-all-examples", "Build all example executables");
        const runAllExamples = b.step("run-all-examples", "Run all examples sequentially");

        // Track used names for duplicate detection.
        var usedNames = std.StringHashMap(void).init(b.allocator);

        while (walker.next(io) catch null) |entry| {
            if (entry.kind != .file) continue;
            if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;

            // Derive step name from relative path: replace / with - and strip .zig
            const relPath = entry.path;
            const withoutExt = relPath[0 .. relPath.len - 4]; // strip .zig
            var nameBuf: [256]u8 = undefined;
            var nameLen: usize = 0;
            for (withoutExt) |c| {
                if (c == '/' or c == '\\') {
                    nameBuf[nameLen] = '-';
                    nameLen += 1;
                } else {
                    nameBuf[nameLen] = c;
                    nameLen += 1;
                }
            }
            const stepName = b.allocator.dupe(u8, nameBuf[0..nameLen]) catch continue;

            if (usedNames.contains(stepName)) {
                std.debug.panic("duplicate example step name: {s}", .{stepName});
            }
            usedNames.put(stepName, {}) catch {};

            const fullPath = b.fmt("examples/{s}", .{relPath});
            const exe = b.addExecutable(.{
                .name = stepName,
                .max_rss = compileStepMaxRss,
                .root_module = b.createModule(.{
                    .root_source_file = b.path(fullPath),
                    .target = target,
                    .optimize = optimize,
                }),
            });
            exe.root_module.addImport("httpx", httpxModule);
            linkPlatformLibs(exe, target);

            const installExe = b.addInstallArtifact(exe, .{});
            buildAllExamples.dependOn(&installExe.step);

            const exampleStep = b.step(b.fmt("example-{s}", .{stepName}), b.fmt("Build {s} example", .{stepName}));
            exampleStep.dependOn(&installExe.step);

            const runExe = b.addRunArtifact(exe);
            runExe.has_side_effects = true;
            runExe.step.dependOn(&installExe.step);
            const runStep = b.step(b.fmt("run-{s}", .{stepName}), b.fmt("Run {s} example", .{stepName}));
            runStep.dependOn(&runExe.step);

            // Long-running interactive examples remain buildable and individually runnable,
            // but are excluded from batch `run-all-examples` so it terminates cleanly.
            const isLongRunning = std.mem.startsWith(u8, stepName, "server-signals-") or
                std.mem.eql(u8, stepName, "development-browserDemoServer");
            if (!isLongRunning) {
                runAllExamples.dependOn(&runExe.step);
            }
        }

        const testAllStep = b.step("test-all", "Run tests and all runnable examples");
        testAllStep.dependOn(testStep);
        testAllStep.dependOn(runAllExamples);
    }
}
