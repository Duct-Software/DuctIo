# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Duct Software, author: Constantin Papizh

function(_duct_ffi_configure_target target)
    set_target_properties(${target} PROPERTIES
        VERSION "${PROJECT_VERSION}"
        SOVERSION "${PROJECT_VERSION_MAJOR}"
    )
    target_include_directories(${target}
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:include>
    )
    if(DUCT_WITH_OPENSSL)
        target_link_libraries(${target} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    duct_platform_configure(${target})
    duct_apply_lto(${target})
    target_compile_features(${target} PUBLIC c_std_23)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wenum-conversion -Wformat=2)
    if(DUCT_ENABLE_RUNTIME_STATS)
        target_compile_definitions(${target} PRIVATE DUCT_RUNTIME_STATS=1)
    else()
        target_compile_definitions(${target} PRIVATE DUCT_RUNTIME_STATS=0)
    endif()
endfunction()

add_library(duct_ffi STATIC src/duct_ffi.c)
add_library(DuctIo::ffi ALIAS duct_ffi)
target_link_libraries(duct_ffi PUBLIC DuctIo::ductio)
_duct_ffi_configure_target(duct_ffi)

if(DUCT_BUILD_FFI_SHARED)
    # The whole-archive pull of libductio.a into the shared object needs every
    # member PIC: non-PIC TLS relocations are rejected by the ELF linker.
    set_property(TARGET ductio PROPERTY POSITION_INDEPENDENT_CODE ON)
    add_library(duct_ffi_shared SHARED src/duct_ffi.c)
    add_library(DuctIo::ffi_shared ALIAS duct_ffi_shared)
    set_target_properties(duct_ffi_shared PROPERTIES
        OUTPUT_NAME duct_ffi
        C_VISIBILITY_PRESET default
    )
    target_compile_definitions(duct_ffi_shared PRIVATE DUCT_FFI_BUILD_SHARED=1)

    if(WIN32)
        # Single export mechanism for duct_ffi_shared + WHOLE_ARCHIVE libductio.a on MinGW/Clang64.
        set_target_properties(duct_ffi_shared PROPERTIES
            ARCHIVE_OUTPUT_NAME duct_ffi_dll
        )
        target_link_options(duct_ffi_shared PRIVATE "-Wl,--export-all-symbols")
    endif()

    if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.24")
        target_link_libraries(duct_ffi_shared PUBLIC $<LINK_LIBRARY:WHOLE_ARCHIVE,DuctIo::ductio>)
    elseif(APPLE)
        target_link_libraries(duct_ffi_shared PUBLIC "-Wl,-force_load,$<TARGET_FILE:ductio>" DuctIo::ductio)
    else()
        target_link_libraries(duct_ffi_shared PUBLIC "-Wl,--whole-archive" "$<TARGET_FILE:ductio>" "-Wl,--no-whole-archive" DuctIo::ductio)
    endif()

    _duct_ffi_configure_target(duct_ffi_shared)
endif()
