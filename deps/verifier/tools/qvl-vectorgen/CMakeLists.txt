# Copyright (c) 2026 Confidential Containers Project Authors
#
# SPDX-License-Identifier: Apache-2.0
#
# Builds qvl-vectorgen: generates DCAP quote verification test vectors with
# the Intel DCAP QVL's own test generators, and labels each with the result
# of the QVL reference implementation (qvl_core_verify_quote). See README.md.

cmake_minimum_required(VERSION 3.16)
project(qvl-vectorgen CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(QVL_SRC "" CACHE PATH "Intel DCAP QVL source tree (github.com/intel/confidential-computing.tee.dcap.qvl)")
set(SGX_HEADERS "/usr/include" CACHE PATH "Directory with the SGX/DCAP headers (sgx_qve_header.h, sgx_ql_lib_common.h, ...)")

if(NOT EXISTS "${QVL_SRC}/qvl_core/qvl_core.cpp")
    message(FATAL_ERROR "Set -DQVL_SRC=<path to a QVL checkout> (1.28 or later)")
endif()
find_package(OpenSSL REQUIRED)

set(GEN_DIR "${CMAKE_BINARY_DIR}/gen")

# The QVL normally generates Version.h from its own CMake build.
set(VERSION "qvl-vectorgen")
configure_file("${QVL_SRC}/Src/AttestationLibrary/templates/Version.h.in" "${GEN_DIR}/Version/Version.h" @ONLY)

# QvlCore fills supplemental data minor version 6 ("Mig TD") fields that
# released SGX/DCAP headers don't declare yet. If the installed header lacks
# them, generate a copy with the fields appended. Only this tool uses that
# struct, so its layout only has to be consistent within this build.
file(READ "${SGX_HEADERS}/sgx_qve_header.h" QVE_HEADER)
if(NOT QVE_HEADER MATCHES "tee_report_type")
    string(REPLACE "} sgx_ql_qv_supplemental_t;" "    // Supplemental data minor version 6, added by qvl-vectorgen.
    uint8_t tee_report_type;
    uint16_t sgx_tdqe_svn;
    uint8_t tdx_init_cpu_svn[16];
    uint8_t tdx_init_tee_tcb_svn[16];
    char tdx_init_tee_fmspc[12];
    uint8_t tdx_vmid;
    uint8_t tdx_td_id[32];
    uint8_t tdx_init_server_td_hash[48];
    uint8_t tdx_init_server_td_attr[8];
    uint8_t tdx_curr_server_td_hash[48];
    uint8_t tdx_curr_server_td_attr[8];
} sgx_ql_qv_supplemental_t;" QVE_HEADER "${QVE_HEADER}")
endif()
file(WRITE "${GEN_DIR}/sgx_qve_header.h" "${QVE_HEADER}")

file(GLOB_RECURSE QVL_ENGINE_SOURCES
    "${QVL_SRC}/Src/AttestationLibrary/src/*.cpp"
    "${QVL_SRC}/Src/AttestationParsers/src/*.cpp"
    "${QVL_SRC}/Src/AttestationCommons/src/*.cpp")
list(FILTER QVL_ENGINE_SOURCES EXCLUDE REGEX "/src/Enclave/|/win/")
file(GLOB QVL_CORE_SOURCES "${QVL_SRC}/qvl_core/*.cpp")
file(GLOB QVL_GENERATOR_SOURCES
    "${QVL_SRC}/Src/AttestationLibrary/test/CommonTestUtils/*.cpp"
    "${QVL_SRC}/Src/AttestationParsers/test/CommonTestUtils/*.cpp")
list(FILTER QVL_GENERATOR_SOURCES EXCLUDE REGEX "UT\\.cpp$")

add_library(qvl STATIC ${QVL_ENGINE_SOURCES} ${QVL_CORE_SOURCES} ${QVL_GENERATOR_SOURCES})
target_compile_options(qvl PRIVATE -w)
target_include_directories(qvl PUBLIC
    "${GEN_DIR}"
    "${QVL_SRC}/qvl_core"
    "${QVL_SRC}/qvl_core/include"
    "${QVL_SRC}/Src/AttestationLibrary/include"
    "${QVL_SRC}/Src/AttestationLibrary/src"
    "${QVL_SRC}/Src/AttestationParsers/include"
    "${QVL_SRC}/Src/AttestationParsers/src"
    "${QVL_SRC}/Src/AttestationCommons/include"
    "${QVL_SRC}/Src/AttestationCommons/include/Utils"
    "${QVL_SRC}/Src/AttestationCommons/src"
    "${QVL_SRC}/Src/AttestationLibrary/test/CommonTestUtils"
    "${QVL_SRC}/Src/AttestationParsers/test/CommonTestUtils"
    "${QVL_SRC}/Src/ThirdParty/rapidjson/include")
if(NOT SGX_HEADERS STREQUAL "/usr/include")
    target_include_directories(qvl PUBLIC "${SGX_HEADERS}")
endif()
target_link_libraries(qvl PUBLIC OpenSSL::Crypto)

add_executable(qvl-vectorgen vectorgen.cpp)
target_link_libraries(qvl-vectorgen PRIVATE qvl)
