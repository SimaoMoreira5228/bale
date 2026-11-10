add_library(bale_formats_udf STATIC
    header.cpp
    reader.cpp
    volume.cpp
)
target_link_libraries(bale_formats_udf
    PUBLIC bale_base bale_io
    PRIVATE bale_warnings
)
