set(BALE_ZIG_TARGET "" CACHE STRING
    "Zig target triple such as aarch64-linux-musl; empty builds for the host")
find_program(BALE_ZIG_EXECUTABLE NAMES zig REQUIRED DOC "Zig executable used as the C and C++ toolchain")
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES BALE_ZIG_TARGET BALE_ZIG_EXECUTABLE)

set(bale_zig_target_args)
if(BALE_ZIG_TARGET)
    if(NOT BALE_ZIG_TARGET MATCHES "^(x86_64|aarch64)-(linux|windows|macos|freebsd)([.-].*)?$")
        message(FATAL_ERROR "Unsupported BALE_ZIG_TARGET: ${BALE_ZIG_TARGET}")
    endif()
    set(bale_zig_arch ${CMAKE_MATCH_1})
    set(bale_zig_os ${CMAKE_MATCH_2})
    set(bale_zig_target_args -target ${BALE_ZIG_TARGET})

    # NOTE: setting CMAKE_SYSTEM_NAME marks the build as cross compiling, which would drop the tests
    # that need to run bale; a Linux target of the host architecture runs natively.
    if(NOT (bale_zig_os STREQUAL "linux" AND CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux"
            AND CMAKE_HOST_SYSTEM_PROCESSOR STREQUAL bale_zig_arch))
        set(CMAKE_SYSTEM_PROCESSOR ${bale_zig_arch})
        if(bale_zig_os STREQUAL "linux")
            set(CMAKE_SYSTEM_NAME Linux)
        elseif(bale_zig_os STREQUAL "windows")
            set(CMAKE_SYSTEM_NAME Windows)
        elseif(bale_zig_os STREQUAL "macos")
            set(CMAKE_SYSTEM_NAME Darwin)
        else()
            set(CMAKE_SYSTEM_NAME FreeBSD)
        endif()
    endif()
endif()

set(CMAKE_C_COMPILER ${BALE_ZIG_EXECUTABLE} cc ${bale_zig_target_args})
set(CMAKE_CXX_COMPILER ${BALE_ZIG_EXECUTABLE} c++ ${bale_zig_target_args})
set(CMAKE_ASM_COMPILER ${BALE_ZIG_EXECUTABLE})
list(JOIN bale_zig_target_args " " bale_zig_target_flags)
set(CMAKE_ASM_COMPILER_ARG1 "cc ${bale_zig_target_flags}")

# NOTE: CMake accepts compiler arguments as list items but CMAKE_AR and CMAKE_RANLIB must each be a
# single program, so the zig subcommands need launcher scripts.
foreach(tool ar ranlib)
    if(CMAKE_HOST_WIN32)
        set(launcher ${CMAKE_BINARY_DIR}/zig-tools/${tool}.cmd)
        file(CONFIGURE OUTPUT ${launcher} CONTENT "@\"${BALE_ZIG_EXECUTABLE}\" ${tool} %*\n" @ONLY)
    else()
        set(launcher ${CMAKE_BINARY_DIR}/zig-tools/${tool})
        set(script "#!/bin/sh\nexec \"${BALE_ZIG_EXECUTABLE}\" ${tool} \"$@\"\n")
        file(CONFIGURE OUTPUT ${launcher} CONTENT "${script}" @ONLY)
        file(CHMOD ${launcher} PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE)
    endif()
    string(TOUPPER ${tool} tool_name)
    set(CMAKE_${tool_name} ${launcher} CACHE FILEPATH "zig ${tool}" FORCE)
endforeach()

# WORKAROUND: CMake 3.31 insists on install_name_tool for Darwin targets;
# only static libraries and executables are built, so a stand-in that does nothing is enough.
if(CMAKE_SYSTEM_NAME STREQUAL "Darwin" AND NOT CMAKE_HOST_APPLE)
    set(launcher ${CMAKE_BINARY_DIR}/zig-tools/install_name_tool)
    file(CONFIGURE OUTPUT ${launcher} CONTENT "#!/bin/sh\nexit 0\n" @ONLY)
    file(CHMOD ${launcher} PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE)
    set(CMAKE_INSTALL_NAME_TOOL ${launcher} CACHE FILEPATH "unused for static builds" FORCE)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    set(CMAKE_EXE_LINKER_FLAGS_INIT "-static")
endif()
