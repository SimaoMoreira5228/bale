add_library(bale_cli STATIC
    archives/commands.cpp
    archives/list.cpp
    archives/test.cpp
    archives/input.cpp
    archives/output.cpp
    commands/compact.cpp
    commands/convert.cpp
    commands/create.cpp
    commands/update_sevenzip.cpp
    commands/extract.cpp
    commands/extract_containers.cpp
    commands/extract_images.cpp
    commands/formats.cpp
    commands/history.cpp
    commands/info.cpp
    commands/inspect.cpp
    terminal/json.cpp
    terminal/prompt.cpp
    commands/repair.cpp
    terminal/terminal_text.cpp
    archives/unlock.cpp
)
target_link_libraries(bale_cli
    PUBLIC bale_archive bale_extract bale_formats bale_crypto
    PRIVATE bale_warnings bale_sodium
)

add_executable(bale
    main.cpp
    arguments.cpp
    read_commands.cpp
    write_commands.cpp
    extract_command.cpp
)
target_link_libraries(bale PRIVATE
    bale_cli
    bale_warnings
)

if(MINGW)
    target_link_options(bale PRIVATE -municode)
endif()
