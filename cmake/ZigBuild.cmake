# Script run by build.zig: configures once, then builds and installs the bundled library.
cmake_minimum_required(VERSION 3.25)

# CMake's output is only wanted when a command fails; zig reports any stderr as a problem.
function(run_quietly)
    execute_process(
        COMMAND ${ARGN}
        RESULT_VARIABLE status
        OUTPUT_VARIABLE log
        ERROR_VARIABLE log
    )
    if(NOT status EQUAL 0)
        message(FATAL_ERROR "building bale with CMake failed (${status}):\n${log}")
    endif()
endfunction()

get_filename_component(source_dir ${CMAKE_CURRENT_LIST_DIR} DIRECTORY)
get_filename_component(build_dir ${BALE_BUILD_DIR} ABSOLUTE)
get_filename_component(prefix ${BALE_PREFIX} ABSOLUTE)

# NOTE: cmake --build notices source changes, but only a new configure applies changes made here.
file(SHA256 ${CMAKE_CURRENT_LIST_FILE} script_hash)
set(configured_hash)
if(EXISTS ${build_dir}/zig-build.stamp)
    file(READ ${build_dir}/zig-build.stamp configured_hash)
endif()

if(NOT configured_hash STREQUAL script_hash)
    file(REMOVE ${build_dir}/CMakeCache.txt)
    find_program(ninja NAMES ninja ninja-build)
    if(ninja)
        set(generator -G Ninja)
    elseif(CMAKE_HOST_WIN32)
        message(FATAL_ERROR "building bale with zig on Windows requires Ninja on PATH")
    else()
        set(generator -G "Unix Makefiles")
    endif()

    # NOTE: zig cc instruments Debug objects with UBSan calls whose runtime a zig link of the static
    # library does not provide.
    run_quietly(
        ${CMAKE_COMMAND} -S ${source_dir} -B ${build_dir} ${generator}
            -DCMAKE_TOOLCHAIN_FILE=${source_dir}/cmake/toolchains/zig.cmake
            -DBALE_ZIG_EXECUTABLE=${BALE_ZIG_EXECUTABLE}
            -DBALE_ZIG_TARGET=${BALE_ZIG_TARGET}
            -DCMAKE_BUILD_TYPE=${BALE_BUILD_TYPE}
            -DCMAKE_C_FLAGS=-fno-sanitize=undefined
            -DCMAKE_CXX_FLAGS=-fno-sanitize=undefined
            -DCMAKE_INSTALL_LIBDIR=lib
            -DCMAKE_INSTALL_INCLUDEDIR=include
            -DBALE_BUILD_BUNDLE=ON
            -DBALE_BUILD_TESTS=OFF
            -DBALE_LINK_COMPILE_COMMANDS=OFF
    )
    file(WRITE ${build_dir}/zig-build.stamp ${script_hash})
endif()

cmake_host_system_information(RESULT jobs QUERY NUMBER_OF_LOGICAL_CORES)
run_quietly(${CMAKE_COMMAND} --build ${build_dir} --target bale_bundle --parallel ${jobs})
foreach(component bale bale-sodium)
    run_quietly(${CMAKE_COMMAND} --install ${build_dir} --component ${component} --prefix ${prefix})
endforeach()
