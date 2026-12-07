include(FetchContent)

set(DOCTEST_NO_INSTALL ON)
set(DOCTEST_WITH_TESTS OFF)
FetchContent_Declare(doctest
    URL https://github.com/doctest/doctest/archive/refs/tags/v2.5.3.tar.gz
    URL_HASH SHA256=174ebc4e769928959614789c5b4e9c3d0a0f81a62bb608756b127bfebfb21331
)
FetchContent_MakeAvailable(doctest)
include(${doctest_SOURCE_DIR}/scripts/cmake/doctest.cmake)

add_executable(bale_tests
    ../src/archive/archive_test.cpp
    ../src/archive/hardlink_order_test.cpp
    ../src/archive/chunking/brotli_chunk_test.cpp
    ../src/archive/chunking/cdc_test.cpp
    ../src/archive/compression_test.cpp
    ../src/archive/encryption/encrypted_test.cpp
    ../src/archive/encryption/encrypted_attack_test.cpp
    ../src/archive/chunking/lzma2_chunk_test.cpp
    ../src/archive/chunking/pipeline_test.cpp
    ../src/archive/snapshot/delta_test.cpp
    ../src/archive/snapshot/schema_test.cpp
    ../src/archive/signatures/signature_test.cpp
    ../src/archive/snapshot_test.cpp
    ../src/base/checked_test.cpp
    ../src/checksum/blake3_test.cpp
    ../src/checksum/crc_test.cpp
    ../src/cli/commands/sevenzip_cli_test.cpp
    ../src/cli/terminal/json_test.cpp
    ../src/cli/commands/single_file_test.cpp
    ../src/cli/commands/rpm_cli_test.cpp
    ../src/cli/commands/repair_cli_test.cpp
    ../src/cli/terminal/terminal_text_test.cpp
    ../src/cli/commands/wim_cli_test.cpp
    ../src/codecs/brotli_test.cpp
    ../src/codecs/decoders_test.cpp
    ../src/codecs/lzma2_test.cpp
    ../src/codecs/lz4_frame_test.cpp
    ../src/crypto/aead_test.cpp
    ../src/crypto/kdf_test.cpp
    ../src/crypto/secrets_test.cpp
    ../src/crypto/slots_test.cpp
    ../src/extract/entry_filter_test.cpp
    ../src/extract/extractor_test.cpp
    ../src/format/envelope_test.cpp
    ../src/format/tlv_test.cpp
    ../src/formats/bzip2/stream_test.cpp
    ../src/formats/xz/stream_test.cpp
    ../src/fswalk/tree_walker_test.cpp
    ../src/formats/detect_test.cpp
    ../src/formats/wim/reader_test.cpp
    ../src/formats/wim/lzx_test.cpp
    ../src/formats/wim/refuse_test.cpp
    ../src/formats/ar/reader_test.cpp
    ../src/formats/cab/decoder_test.cpp
    ../src/formats/cab/reader_test.cpp
    ../src/formats/cab/tree_test.cpp
    ../src/formats/cpio/reader_test.cpp
    ../src/formats/cpio/writer_test.cpp
    ../src/formats/dvzip/writer_test.cpp
    ../src/formats/gzip/stream_test.cpp
    ../src/formats/iso/reader_test.cpp
    ../src/formats/iso/refuse_test.cpp
    ../src/formats/tar/compressed_reader_test.cpp
    ../src/formats/rpm/reader_test.cpp
    ../src/formats/tar/hardlink_order_test.cpp
    ../src/formats/tar/header_test.cpp
    ../src/formats/tar/reader_test.cpp
    ../src/formats/tar/writer_test.cpp
    ../src/formats/udf/reader_test.cpp
    ../src/formats/udf/refuse_test.cpp
    ../src/formats/sevenzip/reader_test.cpp
    ../src/formats/sevenzip/writer_test.cpp
    ../src/formats/sevenzip/bcj_test.cpp
    ../src/formats/zip/reader_test.cpp
    ../src/formats/zip/writer_test.cpp
    ../src/formats/zstd/stream_test.cpp
    ../src/io/byte_reader_test.cpp
    ../src/io/file_test.cpp
    ../src/parity/reed_solomon_test.cpp
    ../src/archive/parity/parity_adversarial_test.cpp
    ../src/archive/parity/parity_repair_test.cpp
    ../src/archive/parity/parity_recovery_test.cpp
    ../src/archive/parity/parity_metadata_test.cpp
    ../src/archive/parity/parity_roundtrip_test.cpp
    ../src/archive/parity/parity_wire_test.cpp
    reference/reference_test.cpp
    ../src/security/archive_path_test.cpp
    ../src/security/budget_test.cpp
    ../src/security/case_fold_test.cpp
    ../src/transfer/chunks/chunk_source_test.cpp
    ../src/transfer/chunks/manifest_test.cpp
    ../src/transfer/pack/pack_test.cpp
    ../src/transfer/receive/peer_receive_test.cpp
    ../src/transfer/receive/receiver_test.cpp
    ../src/transfer/pack/stream_test.cpp
)
target_include_directories(bale_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(bale_tests PRIVATE
    bale_archive
    bale_checksum
    bale_cli
    bale_codecs
    bale_crypto
    bale_extract
    bale_format
    bale_formats_compressed
    bale_formats_gzip
    bale_formats_iso
    bale_formats_sevenzip
    bale_formats_tar
    bale_formats_zip
    bale_formats_zstd
    bale_fswalk
    bale_io
    bale_security
    bale_transfer
    bale_formats_ar
    bale_formats_cab
    bale_formats_cpio
    bale_formats_dvzip
    bale_formats_rpm
    bale_formats_udf
    bale_formats_wim
    bale_brotli
    bale_bz2
    bale_lz4
    bale_lzma
    bale_parity
    bale_sodium
    bale_warnings
    bale_zlib_ng
    bale_zstd
    doctest::doctest_with_main
)
if(CMAKE_CROSSCOMPILING AND NOT CMAKE_CROSSCOMPILING_EMULATOR)
    add_test(NAME bale_tests COMMAND bale_tests)
else()
    doctest_discover_tests(bale_tests)
endif()
target_compile_definitions(
    bale_tests PRIVATE REFERENCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/reference"
)
target_compile_definitions(
    bale_tests PRIVATE FORMAT_GOLDEN_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../src/formats"
)

find_package(Python3 3.10 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND AND NOT CMAKE_CROSSCOMPILING)
    add_test(
        NAME interoperability.cli
        COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/interoperability/cli_test.py
            $<TARGET_FILE:bale>
    )
    # NOTE: the source tree needs symlinks, Unix modes and names that Windows cannot hold.
    if(NOT WIN32)
        add_test(
            NAME interoperability.convert
            COMMAND Python3::Interpreter -I
                ${CMAKE_CURRENT_SOURCE_DIR}/interoperability/convert_test.py $<TARGET_FILE:bale>
        )
    endif()
    add_test(
        NAME interoperability.formats
        COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/interoperability/formats_test.py
            $<TARGET_FILE:bale>
    )
    add_test(
        NAME reference.differential
        COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/reference/differential_test.py
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/reference
    )
endif()

if(TARGET bale_static)
    add_executable(bale_capi_test capi/roundtrip_test.c)
    set_target_properties(bale_capi_test PROPERTIES
        C_STANDARD 11
        C_STANDARD_REQUIRED ON
        LINKER_LANGUAGE CXX
    )
    target_compile_options(bale_capi_test PRIVATE
        -Wall -Wextra -Wpedantic $<$<BOOL:${BALE_WERROR}>:-Werror>
    )
    target_link_libraries(bale_capi_test PRIVATE bale_static)

    if(NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR)
        add_test(
            NAME capi.roundtrip
            COMMAND ${CMAKE_COMMAND}
                -DPROGRAM=$<TARGET_FILE:bale_capi_test>
                "-DEMULATOR=${CMAKE_CROSSCOMPILING_EMULATOR}"
                -DSCRATCH=${CMAKE_CURRENT_BINARY_DIR}/capi-scratch
                -P ${CMAKE_CURRENT_SOURCE_DIR}/capi/run_in_scratch.cmake
        )
    endif()
endif()
