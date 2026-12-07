# Tests for src/destructor_gate.c: a unit test with a fake runtime
# (destructor_gate_test.c), and exit scenarios with the real library
# (exit_gate_harness.c, run by run_exit_gate_tests.sh / .ps1).

# The gate, with its runtime registration and allocations redirected to the
# unit test (on Linux, the test defines __real___cxa_atexit itself).
add_library(destructor_gate_test_gate OBJECT ${libddwaf_SOURCE_DIR}/src/destructor_gate.c)
target_include_directories(destructor_gate_test_gate PRIVATE
    ${LIBDDWAF_PUBLIC_INCLUDES} ${libddwaf_SOURCE_DIR}/src)
target_compile_definitions(destructor_gate_test_gate PRIVATE
    malloc=gate_test_malloc free=gate_test_free $<$<BOOL:${MSVC}>:_onexit=gate_test_onexit>)
add_executable(destructor_gate_test destructor_gate_test.c
    $<TARGET_OBJECTS:destructor_gate_test_gate>)
target_include_directories(destructor_gate_test PRIVATE ${LIBDDWAF_PUBLIC_INCLUDES})

# Linked with the static library (and the C++ runtime it needs).
add_executable(exit_gate_harness_static exit_gate_harness.c)
set_target_properties(exit_gate_harness_static PROPERTIES LINKER_LANGUAGE CXX)
target_link_libraries(exit_gate_harness_static PRIVATE libddwaf_static)
target_include_directories(exit_gate_harness_static PRIVATE ${LIBDDWAF_PUBLIC_INCLUDES})

set(GATE_UNIT_TESTS order skip run registration_failure)

if(LINUX)
    # dlopen()s libddwaf.so.
    add_executable(exit_gate_harness_dlopen exit_gate_harness.c)
    target_compile_definitions(exit_gate_harness_dlopen PRIVATE EXIT_GATE_HARNESS_DLOPEN)
    target_include_directories(exit_gate_harness_dlopen PRIVATE ${LIBDDWAF_PUBLIC_INCLUDES})
    target_link_libraries(exit_gate_harness_dlopen PRIVATE ${LIBDDWAF_LINUX_LIBRARIES})
    add_dependencies(exit_gate_harness_dlopen libddwaf_shared)

    set(GATE_HARNESS_COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/run_exit_gate_tests.sh
        $<TARGET_FILE:exit_gate_harness_dlopen> $<TARGET_FILE:libddwaf_shared>
        $<TARGET_FILE:exit_gate_harness_static>)
    set(GATE_HARNESSES exit_gate_harness_dlopen libddwaf_shared)
else() # MSVC
    # Linked with ddwaf.dll, which must be next to it.
    add_executable(exit_gate_harness_dll exit_gate_harness.c)
    target_include_directories(exit_gate_harness_dll PRIVATE ${LIBDDWAF_PUBLIC_INCLUDES})
    target_link_libraries(exit_gate_harness_dll PRIVATE libddwaf_shared)
    add_custom_command(TARGET exit_gate_harness_dll POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_FILE:libddwaf_shared> $<TARGET_FILE_DIR:exit_gate_harness_dll>
        VERBATIM)

    if(CMAKE_C_COMPILER_ID STREQUAL "MSVC")
        foreach(target destructor_gate_test_gate destructor_gate_test exit_gate_harness_static
                exit_gate_harness_dll)
            # For <stdatomic.h>.
            target_compile_options(${target} PRIVATE /experimental:c11atomics)
        endforeach()
    endif()

    # LIBDDWAF_POWERSHELL: see cmake/static.cmake.
    set(GATE_HARNESS_COMMAND ${LIBDDWAF_POWERSHELL} -NoProfile -NonInteractive
        -ExecutionPolicy Bypass -File ${CMAKE_CURRENT_SOURCE_DIR}/run_exit_gate_tests.ps1
        -DllHarness $<TARGET_FILE:exit_gate_harness_dll>
        -StaticHarness $<TARGET_FILE:exit_gate_harness_static>)
    set(GATE_HARNESSES exit_gate_harness_dll)
endif()

set(GATE_UNIT_TEST_COMMANDS)
foreach(test ${GATE_UNIT_TESTS})
    list(APPEND GATE_UNIT_TEST_COMMANDS COMMAND $<TARGET_FILE:destructor_gate_test> ${test})
endforeach()

add_custom_target(test_exit_gate
    ${GATE_UNIT_TEST_COMMANDS}
    COMMAND ${GATE_HARNESS_COMMAND}
    VERBATIM)
add_dependencies(test_exit_gate destructor_gate_test exit_gate_harness_static ${GATE_HARNESSES})
