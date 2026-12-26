cmake_minimum_required(VERSION 3.16)
project(dpi_engine VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(DPI_BUILD_TESTS "Build unit and integration tests" ON)
option(DPI_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)

# Core library (no external dependencies, compiles cleanly under native & Emscripten)
add_library(dpi_core STATIC
    engine/pcap_reader.cpp
    engine/pcap_writer.cpp
    engine/packet_parser.cpp
    engine/tls_parser.cpp
    engine/http_parser.cpp
    engine/dns_parser.cpp
    engine/flow_table.cpp
    engine/rules.cpp
    engine/report.cpp
    engine/analyzer.cpp
)

if(NOT EMSCRIPTEN)
    find_package(Threads REQUIRED)
    target_sources(dpi_core PRIVATE engine/threaded_engine.cpp)
    target_link_libraries(dpi_core PUBLIC Threads::Threads)
endif()

target_include_directories(dpi_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
)

if(MSVC)
    target_compile_options(dpi_core PUBLIC /W4)
    if(DPI_WARNINGS_AS_ERRORS)
        target_compile_options(dpi_core PUBLIC /WX)
    endif()
else()
    target_compile_options(dpi_core PUBLIC
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
    )
    if(DPI_WARNINGS_AS_ERRORS)
        target_compile_options(dpi_core PUBLIC -Werror)
    endif()
endif()

if(NOT EMSCRIPTEN)
    add_executable(dpi_engine engine/cli_main.cpp)
    target_link_libraries(dpi_engine PRIVATE dpi_core)
endif()

if(DPI_BUILD_TESTS AND NOT EMSCRIPTEN)
    enable_testing()

    add_executable(dpi_tests
        tests/test_main.cpp
        tests/test_phase1.cpp
        tests/test_phase2.cpp
        tests/test_phase3.cpp
        tests/test_phase4.cpp
    )
    target_link_libraries(dpi_tests PRIVATE dpi_core)

    add_executable(dpi_fuzz tests/fuzz_parsers.cpp)
    target_link_libraries(dpi_fuzz PRIVATE dpi_core)

    add_test(NAME dpi_unit_tests COMMAND dpi_tests "${CMAKE_CURRENT_SOURCE_DIR}/samples")
    add_test(NAME dpi_fuzz_stress COMMAND dpi_fuzz)
endif()
