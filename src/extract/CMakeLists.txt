add_library(bale_extract STATIC
    entry_filter.cpp
    extractor.cpp
    extractor_posix.cpp
    extractor_windows.cpp
    extractor_windows_links.cpp
    zip_entry.cpp
)
target_link_libraries(bale_extract
    PUBLIC bale_base bale_formats_zip bale_io bale_security
    PRIVATE bale_warnings
)
if(WIN32)
    target_link_libraries(bale_extract PRIVATE ntdll)
endif()
