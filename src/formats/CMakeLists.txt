add_subdirectory(ar)
add_subdirectory(bzip2)
add_subdirectory(cab)
add_subdirectory(compressed)
add_subdirectory(cpio)
add_subdirectory(dvzip)
add_subdirectory(gzip)
add_subdirectory(iso)
add_subdirectory(rpm)
add_subdirectory(sevenzip)
add_subdirectory(tar)
add_subdirectory(udf)
add_subdirectory(wim)
add_subdirectory(xz)
add_subdirectory(zip)
add_subdirectory(zstd)

add_library(bale_formats STATIC
    detect.cpp
)
target_link_libraries(bale_formats
    PUBLIC bale_format bale_formats_ar bale_formats_cab bale_formats_compressed bale_formats_cpio bale_formats_iso bale_formats_rpm bale_formats_sevenzip bale_formats_tar bale_formats_udf bale_formats_wim bale_formats_zip bale_io
    PRIVATE bale_warnings
)
