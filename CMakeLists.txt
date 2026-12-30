cmake_minimum_required(VERSION 3.16)
project(open_gaming_integrity VERSION 1.0.0 LANGUAGES C CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(OGI_BUILD_EXAMPLES "Build reference vendor client & server examples" ON)
option(OGI_BUILD_TOOLS    "Build sud-attest-check and sud-attest-verify CLIs" ON)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

# ---- OGI::client (MIT, zero external dependencies) ----
add_library(ogi_client_static STATIC src/ogi_client.c)
set_target_properties(ogi_client_static PROPERTIES
    OUTPUT_NAME ogi_client
    EXPORT_NAME client_static
    POSITION_INDEPENDENT_CODE ON
)
target_include_directories(ogi_client_static PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/ogi>
)
target_compile_options(ogi_client_static PRIVATE -Wall -Wextra -Werror)

add_library(ogi_client SHARED src/ogi_client.c)
set_target_properties(ogi_client PROPERTIES
    EXPORT_NAME client
    VERSION ${PROJECT_VERSION}
    SOVERSION 1
    POSITION_INDEPENDENT_CODE ON
)
target_include_directories(ogi_client PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/ogi>
)
target_compile_options(ogi_client PRIVATE -Wall -Wextra -Werror)
target_link_options(ogi_client PRIVATE -Wl,-z,relro,-z,now)
add_library(OGI::client ALIAS ogi_client)

# ---- OGI::verify (MIT, OpenSSL libcrypto only, zero libtss2) ----
add_library(ogi_verify STATIC src/ogi_verify.c)
set_target_properties(ogi_verify PROPERTIES
    EXPORT_NAME verify
    POSITION_INDEPENDENT_CODE ON
)
target_include_directories(ogi_verify PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/ogi>
)
target_link_libraries(ogi_verify PUBLIC OpenSSL::Crypto)
target_compile_options(ogi_verify PRIVATE -Wall -Wextra -Werror)
add_library(OGI::verify ALIAS ogi_verify)

# ---- CLI Tools ----
if(OGI_BUILD_TOOLS)
    add_executable(sud-attest-check tools/sud-attest-check.c)
    target_include_directories(sud-attest-check PRIVATE include src)
    target_compile_options(sud-attest-check PRIVATE -Wall -Wextra -Werror)

    add_executable(sud-attest-verify tools/sud-attest-verify.c)
    target_link_libraries(sud-attest-verify PRIVATE ogi_verify ogi_client_static OpenSSL::Crypto)
    target_compile_options(sud-attest-verify PRIVATE -Wall -Wextra -Werror)
endif()

# ---- Reference Examples ----
if(OGI_BUILD_EXAMPLES)
    add_executable(mock_vendor_ac examples/mock_vendor_ac.c)
    target_include_directories(mock_vendor_ac PRIVATE third_party/eac-ebpf/Kernel)
    target_link_libraries(mock_vendor_ac PRIVATE ogi_client_static)
    target_compile_options(mock_vendor_ac PRIVATE -Wall -Wextra -Werror)

    add_executable(mock_ac_server examples/mock_ac_server.c)
    target_link_libraries(mock_ac_server PRIVATE ogi_client_static ogi_verify OpenSSL::Crypto)
    target_compile_options(mock_ac_server PRIVATE -Wall -Wextra -Werror)
endif()

# ---- Install & CMake Package Config (find_package(OGI CONFIG REQUIRED)) ----
install(TARGETS ogi_client ogi_client_static ogi_verify
    EXPORT OGITargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
if(OGI_BUILD_TOOLS)
    install(TARGETS sud-attest-check sud-attest-verify RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

install(FILES
    include/ogi_client.h
    include/ogi_verify.h
    include/ogi.hpp
    include/sud_attest_ipc.h
    include/sud_posture.h
    third_party/eac-ebpf/Kernel/ProcessProtectionEvents.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/ogi
)

install(EXPORT OGITargets
    FILE OGITargets.cmake
    NAMESPACE OGI::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/OGI
)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/OGIConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/OGIConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/OGI
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/OGIConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/OGIConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/OGIConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/OGI
)
