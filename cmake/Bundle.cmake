# Merges bale_capi and every static library it links into one archive.

function(bale_static_closure target out_var)
    set(pending ${target})
    set(seen)
    set(archives)
    while(pending)
        list(POP_FRONT pending item)
        string(REGEX REPLACE "^\\$<LINK_ONLY:(.*)>$" "\\1" item "${item}")
        if(NOT TARGET "${item}")
            continue()
        endif()

        get_target_property(aliased ${item} ALIASED_TARGET)
        if(aliased)
            set(item ${aliased})
        endif()
        if(item IN_LIST seen)
            continue()
        endif()
        list(APPEND seen ${item})

        get_target_property(type ${item} TYPE)
        if(type STREQUAL "STATIC_LIBRARY")
            list(APPEND archives ${item})
        endif()
        if(NOT type STREQUAL "INTERFACE_LIBRARY")
            get_target_property(linked ${item} LINK_LIBRARIES)
            if(linked)
                list(APPEND pending ${linked})
            endif()
        endif()
        get_target_property(interface ${item} INTERFACE_LINK_LIBRARIES)
        if(interface)
            list(APPEND pending ${interface})
        endif()
    endwhile()
    set(${out_var} ${archives} PARENT_SCOPE)
endfunction()

bale_static_closure(bale_capi bale_bundled)

set(bale_bundle_file ${PROJECT_BINARY_DIR}/bundle/libbale.a)
set(bale_bundle_list ${PROJECT_BINARY_DIR}/bundle/archives-$<CONFIG>.txt)
set(bale_bundle_inputs)
set(bale_bundle_lines)
foreach(library IN LISTS bale_bundled)
    list(APPEND bale_bundle_inputs ${library} $<TARGET_FILE:${library}>)
    string(APPEND bale_bundle_lines "$<TARGET_FILE:${library}>\n")
endforeach()
file(GENERATE OUTPUT ${bale_bundle_list} CONTENT "${bale_bundle_lines}")

# NOTE: Apple's ar has no MRI mode; zig's ar does, on every host.
set(bale_libtool)
if(CMAKE_HOST_APPLE AND NOT BALE_ZIG_EXECUTABLE)
    find_program(BALE_LIBTOOL NAMES libtool PATHS /usr/bin NO_DEFAULT_PATH REQUIRED)
    set(bale_libtool ${BALE_LIBTOOL})
endif()

add_custom_command(
    OUTPUT ${bale_bundle_file}
    COMMAND ${CMAKE_COMMAND}
        -DAR=${CMAKE_AR}
        -DRANLIB=${CMAKE_RANLIB}
        -DLIBTOOL=${bale_libtool}
        -DARCHIVES=${bale_bundle_list}
        -DOUTPUT=${bale_bundle_file}
        -P ${CMAKE_CURRENT_LIST_DIR}/MergeArchives.cmake
    DEPENDS ${bale_bundle_inputs} ${CMAKE_CURRENT_LIST_DIR}/MergeArchives.cmake
    COMMENT "Merging libbale.a"
    VERBATIM
)
add_custom_target(bale_bundle ALL DEPENDS ${bale_bundle_file})

add_library(bale_static STATIC IMPORTED GLOBAL)
add_dependencies(bale_static bale_bundle)
set_target_properties(bale_static PROPERTIES
    IMPORTED_LOCATION ${bale_bundle_file}
    IMPORTED_LINK_INTERFACE_LANGUAGES CXX
)
target_include_directories(bale_static INTERFACE ${PROJECT_SOURCE_DIR}/include)
find_package(Threads REQUIRED)
target_link_libraries(bale_static INTERFACE Threads::Threads)
if(WIN32)
    target_link_libraries(bale_static INTERFACE advapi32 ntdll)
endif()

include(GNUInstallDirs)
install(FILES ${bale_bundle_file} DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT bale)
install(
    FILES ${PROJECT_SOURCE_DIR}/include/bale.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    COMPONENT bale
)

set(bale_sodium_headers ${CMAKE_INSTALL_INCLUDEDIR}/bale-sodium)
install(
    DIRECTORY ${BALE_SODIUM_SOURCE_DIR}/include/
    DESTINATION ${bale_sodium_headers}
    COMPONENT bale-sodium
    FILES_MATCHING PATTERN "*.h"
    PATTERN "private" EXCLUDE
)
install(
    FILES ${PROJECT_BINARY_DIR}/sodium_include/sodium/version.h
    DESTINATION ${bale_sodium_headers}/sodium
    COMPONENT bale-sodium
)
