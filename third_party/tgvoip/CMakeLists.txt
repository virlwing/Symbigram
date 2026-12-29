cmake_minimum_required(VERSION 3.20)
project(tgvoip_phase2 C)

# ---------------------------------------------------------------------------
# Pinned dependencies
# ---------------------------------------------------------------------------
set(TGVOIP_MBEDTLS_TAG "v3.6.8" CACHE STRING "mbedtls tag")
set(TGVOIP_OPUS_TAG "v1.5.2" CACHE STRING "Opus tag")
set(MBEDTLS_SOURCE_DIR "" CACHE PATH "Local mbedtls source tree (optional)")
set(OPUS_SOURCE_DIR "" CACHE PATH "Local Opus source tree (optional)")

include(FetchContent)

# mbedtls options must be set before it is added.
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
set(MBEDTLS_USER_CONFIG_FILE
    "${CMAKE_CURRENT_SOURCE_DIR}/engine/mbedtls_user_config.h"
    CACHE FILEPATH "" FORCE)

if(MBEDTLS_SOURCE_DIR)
    add_subdirectory("${MBEDTLS_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/mbedtls")
else()
    FetchContent_Declare(mbedtls
        GIT_REPOSITORY https://github.com/Mbed-TLS/mbedtls.git
        GIT_TAG "${TGVOIP_MBEDTLS_TAG}"
        GIT_SHALLOW TRUE
        GIT_SUBMODULES_RECURSE TRUE
    )
    FetchContent_MakeAvailable(mbedtls)
endif()

# Opus is only needed for the media loopback stages. Keep it optional so the
# crypto-only build is fast.
option(TGVOIP_BUILD_OPUS "Build fixed-point Opus for media tests" ON)
if(TGVOIP_BUILD_OPUS)
    set(OPUS_BUILD_SHARED_LIBRARY OFF CACHE BOOL "" FORCE)
    set(OPUS_BUILD_TESTING OFF CACHE BOOL "" FORCE)
    set(OPUS_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(OPUS_FIXED_POINT ON CACHE BOOL "" FORCE)
    set(OPUS_ENABLE_FLOAT_API OFF CACHE BOOL "" FORCE)
    if(OPUS_SOURCE_DIR)
        add_subdirectory("${OPUS_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/opus")
    else()
        FetchContent_Declare(opus
            GIT_REPOSITORY https://github.com/xiph/opus.git
            GIT_TAG "${TGVOIP_OPUS_TAG}"
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(opus)
    endif()
endif()

enable_testing()

# ---------------------------------------------------------------------------
# Strict C89 targets
# ---------------------------------------------------------------------------
function(tgvoip_strict_c89 target)
    set_target_properties(${target} PROPERTIES
        C_STANDARD 90
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    target_compile_options(${target} PRIVATE -Wall -Wextra -pedantic -Werror)
endfunction()

add_library(tgvoip_engine STATIC
    engine/call_crypto.c
    engine/call_identity.c
    engine/call_media.c
    engine/turn_udp.c
    engine/call_signaling.c
    engine/call_control.c
    engine/call_controller.c
    engine/dtls_srtp.c
    engine/ice_stun.c
    engine/ice_agent.c
    engine/srtp.c
    engine/voice_rtcp.c
    engine/reflector.c
)
target_include_directories(tgvoip_engine PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/engine"
)
target_link_libraries(tgvoip_engine PUBLIC mbedtls mbedx509 mbedcrypto)
tgvoip_strict_c89(tgvoip_engine)

add_library(tgvoip_hal_sim STATIC
    hal_sim/hal_sim.c
)
target_include_directories(tgvoip_hal_sim PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/hal_sim"
)
tgvoip_strict_c89(tgvoip_hal_sim)

add_executable(test_vectors
    tests/test_vectors.c
)
target_link_libraries(test_vectors PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_vectors)
add_test(NAME test_vectors
    COMMAND test_vectors "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/golden.txt"
)

add_executable(test_controller
    tests/test_controller.c
)
target_link_libraries(test_controller PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_controller)
add_test(NAME test_controller COMMAND test_controller)

add_executable(test_control
    tests/test_control.c
)
target_link_libraries(test_control PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_control)
add_test(NAME test_control
    COMMAND test_control "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/golden.txt"
)

add_executable(test_signaling
    tests/test_signaling.c
)
target_link_libraries(test_signaling PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_signaling)
add_test(NAME test_signaling
    COMMAND test_signaling "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/signaling_golden.txt"
)

add_executable(test_ice_agent
    tests/test_ice_agent.c
)
target_link_libraries(test_ice_agent PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_ice_agent)
add_test(NAME test_ice_agent COMMAND test_ice_agent)

add_executable(test_call_media
    tests/test_call_media.c
)
target_link_libraries(test_call_media PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_call_media)
add_test(NAME test_call_media COMMAND test_call_media)

add_executable(test_identity
    tests/test_identity.c
)
target_link_libraries(test_identity PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_identity)
add_test(NAME test_identity COMMAND test_identity)

add_executable(test_stun
    tests/test_stun.c
)
target_link_libraries(test_stun PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_stun)
add_test(NAME test_stun COMMAND test_stun)

add_executable(test_call_stack
    tests/test_call_stack.c
)
target_link_libraries(test_call_stack PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_call_stack)
add_test(NAME test_call_stack
    COMMAND test_call_stack "${CMAKE_CURRENT_SOURCE_DIR}/tests/certs"
)

add_executable(test_dtls
    tests/test_dtls.c
)
target_link_libraries(test_dtls PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_dtls)
add_test(NAME test_dtls
    COMMAND test_dtls "${CMAKE_CURRENT_SOURCE_DIR}/tests/certs"
)

add_executable(test_srtp
    tests/test_srtp.c
)
target_link_libraries(test_srtp PRIVATE tgvoip_engine tgvoip_hal_sim)
tgvoip_strict_c89(test_srtp)
add_test(NAME test_srtp
    COMMAND test_srtp "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/srtp_golden.txt"
)

if(TGVOIP_BUILD_OPUS)
    target_sources(tgvoip_engine PRIVATE
        engine/opus_codec.c
        engine/voip_jitter.c
    )
    target_link_libraries(tgvoip_engine PUBLIC opus)

    add_executable(test_opus
        tests/test_opus.c
    )
    target_link_libraries(test_opus PRIVATE tgvoip_engine tgvoip_hal_sim)
    tgvoip_strict_c89(test_opus)
    add_test(NAME test_opus COMMAND test_opus)

    add_executable(test_jitter
        tests/test_jitter.c
    )
    target_link_libraries(test_jitter PRIVATE tgvoip_engine tgvoip_hal_sim)
    tgvoip_strict_c89(test_jitter)
    add_test(NAME test_jitter COMMAND test_jitter)

    add_executable(test_media
        tests/test_media.c
    )
    target_link_libraries(test_media PRIVATE tgvoip_engine tgvoip_hal_sim)
    tgvoip_strict_c89(test_media)
    add_test(NAME test_media COMMAND test_media)
endif()
