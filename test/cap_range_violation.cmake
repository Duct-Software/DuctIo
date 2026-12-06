# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Duct Software, author: Constantin Papizh
#
# The knobs' range is the law: a violating value must fail the build, and the
# honest values must not. Three cases run in order: a control compile against
# the real build's own generated config must succeed, then two scratch
# configures with a violating knob must each refuse to compile the conn block
# header. Every case compiles the same one-file TU; the only variable is the
# generated config, so a refusal names the static_assert chain and nothing
# else.
#
# Run via: cmake -P cap_range_violation.cmake -DVIO_SRC_DIR=... (see test/CMakeLists.txt)

foreach(_v VIO_SRC_DIR VIO_BUILD_DIR VIO_GEN_DIR VIO_PLATFORM_DIR VIO_CC)
    if(NOT DEFINED "${_v}")
        message(FATAL_ERROR "${_v} is not set; pass it with -D${_v}=...")
    endif()
endforeach()

set(_src_inc "${VIO_SRC_DIR}/src/include")
set(_pub_inc "${VIO_SRC_DIR}/include")
set(_os_inc "${VIO_SRC_DIR}/os/include")
set(_tu "${VIO_SRC_DIR}/test/cap_range_violation_tu.c")

function(vio_compile out_var gen_dir)
    set(_obj "${gen_dir}/../cap_vio_tu.o")
    execute_process(
        COMMAND ${VIO_CC} -std=gnu2x
                -I${gen_dir} -I${_pub_inc} -I${_src_inc} -I${_os_inc} -I${VIO_PLATFORM_DIR}
                -c ${_tu} -o ${_obj}
        RESULT_VARIABLE _rc
        OUTPUT_QUIET ERROR_QUIET)
    set(${out_var} "${_rc}" PARENT_SCOPE)
endfunction()

vio_compile(_ctl_rc "${VIO_GEN_DIR}")
if(NOT _ctl_rc EQUAL 0)
    message(FATAL_ERROR "the control case refused to compile against the real "
                        "config: the TU or the include dirs are broken, the "
                        "violation cases below would mean nothing")
endif()

foreach(_case floor block)
    if(_case STREQUAL "floor")
        set(_rx 64)
        set(_case_dir "${VIO_BUILD_DIR}/cap_vio_floor")
    else()
        set(_rx 536870912)
        set(_case_dir "${VIO_BUILD_DIR}/cap_vio_block")
    endif()
    file(MAKE_DIRECTORY "${_case_dir}")
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -S "${VIO_SRC_DIR}" -B "${_case_dir}" -G Ninja
                -DDUCT_CONN_RX_OLB_CAP=${_rx}
        RESULT_VARIABLE _cfg
        OUTPUT_QUIET ERROR_QUIET)
    if(NOT _cfg EQUAL 0)
        message(FATAL_ERROR "the ${_case} scratch configure failed for its own "
                            "reasons (${_cfg}), before any static_assert could speak")
    endif()
    vio_compile(_cc_rc "${_case_dir}/include")
    if(_cc_rc EQUAL 0)
        message(FATAL_ERROR "the ${_case} case compiled: a violating "
                            "DUCT_CONN_RX_OLB_CAP of ${_rx} did not fail the build")
    endif()
    message(STATUS "cap_range ${_case} case: the build refused the violating knob")
endforeach()

message(STATUS "cap_range violations: OK")
