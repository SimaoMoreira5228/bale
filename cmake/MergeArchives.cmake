file(STRINGS ${ARCHIVES} inputs)
file(REMOVE ${OUTPUT})

if(LIBTOOL)
    execute_process(
        COMMAND ${LIBTOOL} -static -no_warning_for_no_symbols -o ${OUTPUT} ${inputs}
        COMMAND_ERROR_IS_FATAL ANY
    )
    return()
endif()

# NOTE: MRI scripts cannot quote paths, so the inputs are staged under plain names. Members are
# appended without extraction, which keeps object files that share a name.
get_filename_component(directory ${OUTPUT} DIRECTORY)
set(staging ${directory}/staging)
file(REMOVE_RECURSE ${staging})
file(MAKE_DIRECTORY ${staging})

set(script "create merged.a\n")
set(index 0)
foreach(input IN LISTS inputs)
    file(CREATE_LINK ${input} ${staging}/${index}.a COPY_ON_ERROR)
    string(APPEND script "addlib ${index}.a\n")
    math(EXPR index "${index} + 1")
endforeach()
string(APPEND script "save\nend\n")
file(WRITE ${staging}/merge.mri "${script}")

execute_process(
    COMMAND ${AR} -M
    INPUT_FILE ${staging}/merge.mri
    WORKING_DIRECTORY ${staging}
    COMMAND_ERROR_IS_FATAL ANY
)
execute_process(COMMAND ${RANLIB} ${staging}/merged.a COMMAND_ERROR_IS_FATAL ANY)
file(RENAME ${staging}/merged.a ${OUTPUT})
file(REMOVE_RECURSE ${staging})
