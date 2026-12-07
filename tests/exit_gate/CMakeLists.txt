# Harnesses for src/destructor_gate.c; see run_exit_gate_tests.sh (Linux) and
# run_exit_gate_tests.ps1 (Windows).

set(EXIT_GATE_HARNESS ${CMAKE_CURRENT_SOURCE_DIR}/exit_gate_harness.c)

# Linked with the shared library (libddwaf.so, or ddwaf.dll through its import
# library).
add_executable(exit_gate_harness_direct ${EXIT_GATE_HARNESS})
target_include_directories(exit_gate_harness_direct PRIVATE ${LIBDDWAF_PUBLIC_INCLUDES})
target_link_libraries(exit_gate_harness_direct PRIVATE libddwaf_shared
    ${LIBDDWAF_LINUX_LIBRARIES})

# Linked with the static library (and the C++ runtime it needs).
add_executable(exit_gate_harness_static ${EXIT_GATE_HARNESS})
set_target_properties(exit_gate_harness_static PROPERTIES LINKER_LANGUAGE CXX)
target_link_libraries(exit_gate_harness_static PRIVATE libddwaf_static)
target_include_directories(exit_gate_harness_static PRIVATE ${LIBDDWAF_PUBLIC_INCLUDES})

if(LINUX)
    # Isolate the gate's allocations from static objects intentionally leaked
    # by ddwaf_skip_destructors, and check reclamation at unload or exit.
    add_library(exit_gate_unload_fixture SHARED unload_gate_fixture.cpp
        ${libddwaf_SOURCE_DIR}/src/destructor_gate.c)
    target_include_directories(exit_gate_unload_fixture PRIVATE
        ${LIBDDWAF_PUBLIC_INCLUDES} ${libddwaf_SOURCE_DIR}/src)
    target_link_options(exit_gate_unload_fixture PRIVATE
        -Wl,--wrap=__cxa_atexit -Wl,--wrap=malloc -Wl,--wrap=free)
    add_executable(exit_gate_unload_harness unload_gate_harness.c)
    target_link_libraries(exit_gate_unload_harness PRIVATE ${LIBDDWAF_LINUX_LIBRARIES})

    # Drive the real gate with a fake libc registry to control failures and
    # callback timing, and count live records to detect leaks.
    add_executable(destructor_gate_fake_runtime_test destructor_gate_fake_runtime_test.c
        ${libddwaf_SOURCE_DIR}/src/destructor_gate.c)
    target_include_directories(destructor_gate_fake_runtime_test PRIVATE
        ${LIBDDWAF_PUBLIC_INCLUDES} ${libddwaf_SOURCE_DIR}/src)
    target_link_libraries(destructor_gate_fake_runtime_test PRIVATE ${LIBDDWAF_LINUX_LIBRARIES})
    target_link_options(destructor_gate_fake_runtime_test PRIVATE -Wl,--wrap=malloc -Wl,--wrap=free)

    # dlopen()s libddwaf.so.
    add_executable(exit_gate_harness_dlopen ${EXIT_GATE_HARNESS})
    target_compile_definitions(exit_gate_harness_dlopen PRIVATE EXIT_GATE_HARNESS_DLOPEN)
    target_include_directories(exit_gate_harness_dlopen PRIVATE ${LIBDDWAF_PUBLIC_INCLUDES})
    target_link_libraries(exit_gate_harness_dlopen PRIVATE ${LIBDDWAF_LINUX_LIBRARIES})
    add_dependencies(exit_gate_harness_dlopen libddwaf_shared)

    add_custom_target(test_exit_gate
        COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/run_exit_gate_tests.sh
            $<TARGET_FILE:exit_gate_harness_dlopen>
            $<TARGET_FILE:libddwaf_shared>
            $<TARGET_FILE:exit_gate_harness_direct>
            $<TARGET_FILE:exit_gate_harness_static>
        COMMAND $<TARGET_FILE:exit_gate_unload_harness> $<TARGET_FILE:exit_gate_unload_fixture>
        COMMAND $<TARGET_FILE:destructor_gate_fake_runtime_test>
        VERBATIM)
    add_dependencies(test_exit_gate exit_gate_harness_dlopen exit_gate_harness_direct
        exit_gate_harness_static libddwaf_shared exit_gate_unload_harness exit_gate_unload_fixture
        destructor_gate_fake_runtime_test)
else() # MSVC
    # Instrument only the gate's allocation and registration calls. Scenario
    # callbacks and the child-process runner use the normal Windows CRT.
    add_library(destructor_gate_windows_test_gate OBJECT
        ${libddwaf_SOURCE_DIR}/src/destructor_gate.c)
    target_include_directories(destructor_gate_windows_test_gate PRIVATE
        ${LIBDDWAF_PUBLIC_INCLUDES} ${libddwaf_SOURCE_DIR}/src)
    target_compile_definitions(destructor_gate_windows_test_gate PRIVATE
        malloc=gate_test_malloc free=gate_test_free _onexit=gate_test_onexit)
    add_executable(destructor_gate_windows_test destructor_gate_windows_test.c
        $<TARGET_OBJECTS:destructor_gate_windows_test_gate>)
    target_include_directories(destructor_gate_windows_test PRIVATE ${LIBDDWAF_PUBLIC_INCLUDES})

    if(CMAKE_C_COMPILER_ID STREQUAL "MSVC")
        foreach(harness exit_gate_harness_direct exit_gate_harness_static
                destructor_gate_windows_test_gate destructor_gate_windows_test)
            # For <stdatomic.h>.
            target_compile_options(${harness} PRIVATE /experimental:c11atomics)
        endforeach()
    endif()
    # ddwaf.dll must be next to the harness that loads it.
    add_custom_command(TARGET exit_gate_harness_direct POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_FILE:libddwaf_shared> $<TARGET_FILE_DIR:exit_gate_harness_direct>
        VERBATIM)

    # LIBDDWAF_POWERSHELL: see cmake/static.cmake.
    add_custom_target(test_exit_gate
        COMMAND $<TARGET_FILE:destructor_gate_windows_test>
        COMMAND ${LIBDDWAF_POWERSHELL} -NoProfile -NonInteractive -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/run_exit_gate_tests.ps1
            -DllHarness $<TARGET_FILE:exit_gate_harness_direct>
            -StaticHarness $<TARGET_FILE:exit_gate_harness_static>
        VERBATIM)
    add_dependencies(test_exit_gate exit_gate_harness_direct exit_gate_harness_static
        destructor_gate_windows_test)
endif()
