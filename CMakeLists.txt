# SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
# Copyright (c) 2026 R_N_A (Original developer: RNA4219)
cmake_minimum_required(VERSION 3.16)
project(ecsqm VERSION 0.3.4 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(ECSQM_CORE_SOURCES
    src/ecsqm_crypto.c
    src/ecsqm_json.c
    src/ecsqm_sanitize.c
    src/ecsqm_control_and_ledger.c
    src/ecsqm_oracles.c
    src/ecsqm_calibration.c
    src/ecsqm_assurance.c
    src/ecsqm_econ_and_drift.c
    src/ecsqm_kb_and_closedloop.c
)

add_library(ecsqm_core STATIC ${ECSQM_CORE_SOURCES} src/ecsqm_cli.c)
target_include_directories(ecsqm_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(ecsqm_core PRIVATE ECSQM_NO_CLI_MAIN=1)

if(MINGW)
    target_compile_definitions(ecsqm_core PUBLIC __USE_MINGW_ANSI_STDIO=1)
endif()

if(MSVC)
    target_compile_options(ecsqm_core PRIVATE /W4 /WX /utf-8)
    target_compile_definitions(ecsqm_core PRIVATE _CRT_SECURE_NO_WARNINGS=1)
else()
    target_compile_options(ecsqm_core PRIVATE -Wall -Wextra -Werror)
endif()

if(WIN32)
    target_link_libraries(ecsqm_core PUBLIC ws2_32)
else()
    target_link_libraries(ecsqm_core PUBLIC m)
endif()

add_executable(ecsqm ${ECSQM_CORE_SOURCES} src/ecsqm_cli.c)
target_include_directories(ecsqm PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(MINGW)
    target_compile_definitions(ecsqm PRIVATE __USE_MINGW_ANSI_STDIO=1)
endif()
if(MSVC)
    target_compile_options(ecsqm PRIVATE /W4 /WX /utf-8)
    target_compile_definitions(ecsqm PRIVATE _CRT_SECURE_NO_WARNINGS=1)
else()
    target_compile_options(ecsqm PRIVATE -Wall -Wextra -Werror)
endif()
if(WIN32)
    target_link_libraries(ecsqm PRIVATE ws2_32)
else()
    target_link_libraries(ecsqm PRIVATE m)
endif()

enable_testing()
add_executable(test_ecsqm tests/test_ecsqm_c.c)
target_link_libraries(test_ecsqm PRIVATE ecsqm_core)
if(MSVC)
    target_compile_options(test_ecsqm PRIVATE /W4 /WX /utf-8)
    target_compile_definitions(test_ecsqm PRIVATE _CRT_SECURE_NO_WARNINGS=1)
else()
    target_compile_options(test_ecsqm PRIVATE -Wall -Wextra -Werror)
endif()
add_test(NAME ecsqm_c11_suite COMMAND test_ecsqm)
