const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sodium = b.option(bool, "sodium", "Expose the libsodium bale links as module \"sodium\"") orelse false;
    const prefix = buildLibrary(b, target, optimize);
    const library = prefix.path(b, "lib/libbale.a");
    const header = b.path("include/bale.h");
    b.addNamedLazyPath("lib", library);
    b.addNamedLazyPath("include", b.path("include"));
    b.getInstallStep().dependOn(&b.addInstallLibFile(library, "libbale.a").step);
    b.getInstallStep().dependOn(&b.addInstallHeaderFile(header, "bale.h").step);

    const bindings = b.addTranslateC(.{
        .root_source_file = header,
        .target = target,
        .optimize = optimize,
    });
    linkBale(bindings.addModule("bale"), library);

    const roundtrip = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    roundtrip.addCSourceFile(.{ .file = b.path("tests/capi/roundtrip_test.c") });
    roundtrip.addIncludePath(b.path("include"));
    linkBale(roundtrip, library);

    const check = b.addExecutable(.{ .name = "bale_capi_test", .root_module = roundtrip });
    b.step("test-compile", "Link the C API round trip").dependOn(&check.step);

    const run = b.addRunArtifact(check);
    run.setCwd(b.addTempFiles().getDirectory());
    run.has_side_effects = true;
    const test_step = b.step("test", "Run the C API round trip");
    test_step.dependOn(&run.step);

    if (!sodium) {
        return;
    }

    // NOTE: only the parts of libsodium that bale compiles can be called; the headers declare more.
    const headers = prefix.path(b, "include/bale-sodium");
    b.addNamedLazyPath("sodium_include", headers);

    const declarations = b.addTranslateC(.{
        .root_source_file = headers.path(b, "sodium.h"),
        .target = target,
        .optimize = optimize,
    });
    declarations.addIncludePath(headers);
    const exported = declarations.addModule("sodium");
    linkBale(exported, library);

    const smoke = b.createModule(.{
        .root_source_file = b.path("tests/capi/sodium_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    smoke.addImport("sodium", exported);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = smoke })).step);
}

fn linkBale(module: *std.Build.Module, library: std.Build.LazyPath) void {
    module.addObjectFile(library);
    module.link_libcpp = true;
    if (module.resolved_target.?.result.os.tag == .windows) {
        module.linkSystemLibrary("advapi32", .{});
        module.linkSystemLibrary("ntdll", .{});
    }
}

fn buildLibrary(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) std.Build.LazyPath {
    const cmake = b.findProgram(.{ .names = &.{"cmake"} });
    const run = b.addSystemCommand(&.{cmake orelse "cmake"});
    if (cmake == null) {
        const missing = b.addFail("building bale requires CMake 3.25 or newer on PATH");
        run.step.dependOn(&missing.step);
    }

    const triple = target.result.zigTriple(b.graph.arena) catch @panic("OOM");
    const build_type = switch (optimize) {
        .debug => "Debug",
        .safe => "RelWithDebInfo",
        .fast => "Release",
        .small => "MinSizeRel",
    };
    run.addArg(b.fmt("-DBALE_ZIG_EXECUTABLE={s}", .{b.graph.zig_exe}));
    run.addArg(b.fmt("-DBALE_ZIG_TARGET={s}", .{triple}));
    run.addArg(b.fmt("-DBALE_BUILD_TYPE={s}", .{build_type}));
    _ = run.addPrefixedOutputDirectoryArg("-DBALE_BUILD_DIR=", "build");
    const prefix = run.addPrefixedOutputDirectoryArg("-DBALE_PREFIX=", "prefix");
    run.addArg("-P");
    run.addFileArg(b.path("cmake/ZigBuild.cmake"));

    // NOTE: CMake tracks the sources itself, so it has to run on every build.
    run.has_side_effects = true;
    run.expectExitCode(0);
    return prefix;
}
