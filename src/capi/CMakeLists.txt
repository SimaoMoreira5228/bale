add_library(bale_capi STATIC
    boundary.cpp
    manifest.cpp
    pack.cpp
    peer.cpp
    receiver.cpp
    source.cpp
    stream.cpp
)
target_include_directories(bale_capi PUBLIC ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(bale_capi PRIVATE bale_base bale_extract bale_transfer bale_warnings)
