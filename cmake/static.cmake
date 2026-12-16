add_library(libddwaf_static STATIC $<TARGET_OBJECTS:libddwaf_static_objects>)

target_link_libraries(libddwaf_static INTERFACE ${LIBDDWAF_INTERFACE_LIBRARIES})
if (NOT MSVC)
    set_target_properties(libddwaf_static PROPERTIES OUTPUT_NAME ddwaf)
else()
    set_target_properties(libddwaf_static PROPERTIES OUTPUT_NAME ddwaf_static)
endif()

if(LINUX)
    # The equivalent of LIBDDWAF_GATE_LINK_OPTIONS (see objects.cmake), which
    # can only apply to a final link: rename the references in the library's
    # own objects, so that those of the program linking libddwaf.a aren't
    # affected, and the program may wrap __cxa_atexit itself. objcopy renames
    # by original name, so the two renamings don't chain. This requires native
    # objects, which is why LTO objects are never used for the static library.
    if(NOT CMAKE_OBJCOPY)
        message(FATAL_ERROR "objcopy not found, required to build libddwaf.a on Linux (see src/destructor_gate.c)")
    endif()
    add_custom_command(TARGET libddwaf_static POST_BUILD
        COMMAND ${CMAKE_OBJCOPY}
            --redefine-sym __cxa_atexit=ddwaf_gate_cxa_atexit
            --redefine-sym __real___cxa_atexit=__cxa_atexit
            $<TARGET_FILE:libddwaf_static>
        VERBATIM)
elseif(MSVC)
    # The same, for the atexit calls with which MSVC registers destructors (see
    # src/destructor_gate.c). ddwaf.dll doesn't need it.
    find_program(LIBDDWAF_POWERSHELL NAMES pwsh powershell)
    if(NOT LIBDDWAF_POWERSHELL)
        message(FATAL_ERROR "PowerShell not found, required to build ddwaf_static.lib (see src/destructor_gate.c)")
    endif()
    add_custom_command(TARGET libddwaf_static POST_BUILD
        COMMAND ${LIBDDWAF_POWERSHELL} -NoProfile -NonInteractive -ExecutionPolicy Bypass
            -File ${libddwaf_SOURCE_DIR}/cmake/coff_rename_syms.ps1
            -Library $<TARGET_FILE:libddwaf_static>
            -Rename atexit=dd_atx
        VERBATIM)
endif()

install(TARGETS libddwaf_static EXPORT libddwaf-config
    DESTINATION ${CMAKE_INSTALL_LIBDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

if(NOT (CMAKE_BUILD_TYPE MATCHES Debug) AND (APPLE OR LINUX))
    if (NOT CMAKE_STRIP)
        find_program(STRIP strip)
        if (STRIP STREQUAL "STRIP-NOTFOUND")
            message(FATAL_ERROR "strip not found")
        endif()
    else()
        set(STRIP ${CMAKE_STRIP})
    endif()
    add_custom_command(TARGET libddwaf_static POST_BUILD
      COMMAND ${STRIP} -x -S $<TARGET_FILE:libddwaf_static> -o $<TARGET_FILE:libddwaf_static>.stripped)
    install(FILES $<TARGET_FILE:libddwaf_static>.stripped DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()

