# NIST P-384 (secp384r1) keys, ECDSA and ECDH, with s2n-bignum doing the
# arithmetic. s2n-bignum supports only x86_64 and aarch64, so src/CMakeLists.txt
# adds this directory only for those.

find_library(S2N_BIGNUM_LIBRARY NAMES s2nbignum REQUIRED)
find_path(S2N_BIGNUM_INCLUDE_DIR NAMES s2n-bignum.h REQUIRED)

add_library(secp384r1 STATIC EXCLUDE_FROM_ALL src/secp384r1.c)
target_include_directories(secp384r1 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(secp384r1 SYSTEM PRIVATE ${S2N_BIGNUM_INCLUDE_DIR})
target_link_libraries(secp384r1 PRIVATE ${S2N_BIGNUM_LIBRARY} OpenSSL::Crypto)

if(BUILD_TESTS)
  add_executable(secp384r1_tests src/tests.c)
  target_link_libraries(secp384r1_tests PRIVATE secp384r1 OpenSSL::Crypto)
  add_test(NAME secp384r1_tests COMMAND secp384r1_tests)
endif()
