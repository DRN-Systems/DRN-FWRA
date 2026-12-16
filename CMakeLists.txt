cmake_minimum_required(VERSION 3.16)
project(drn_fwra VERSION 0.19.0 LANGUAGES C)

option(DRN_FWRA_BUILD_TESTS "Build host-side tests" ON)
option(DRN_FWRA_STRICT "Enable strict compiler warnings" ON)
option(DRN_FWRA_ENABLE_ASM "Use inline assembly for SHA-256 rotates on x86/AArch64" ON)
option(DRN_FWRA_BUILD_EXAMPLES "Build file-inspection and assurance API examples" OFF)
option(DRN_FWRA_BUILD_BENCHMARKS "Build microbenchmarks" OFF)
option(DRN_FWRA_BUILD_FUZZERS "Build libFuzzer harnesses (Clang only)" OFF)
option(DRN_FWRA_WITH_OPENSSL "Build optional OpenSSL signature, hashing and state-MAC adapters" OFF)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

add_library(drn_fwra STATIC
  src/drn_fwra.c
  src/drn_sha256.c
  src/drn_mcuboot.c
  src/drn_fdt.c
  src/drn_fit.c
  src/drn_fwra_diff.c
  src/drn_fwra_manifest.c
  src/drn_fwra_delta.c
  src/drn_fwra_sbom.c
  src/drn_fwra_compat.c
  src/drn_fwra_simulate.c
  src/drn_fwra_sbom_json.c
  src/drn_fwra_elf_abi.c
  src/drn_fwra_dwarf.c
  src/drn_fwra_binary_sbom.c
  src/drn_fwra_layout.c
  src/drn_fwra_layout_fdt.c
  src/drn_fwra_layout_transition.c
  src/drn_uefi_capsule.c
  src/drn_tuf.c
  src/drn_fit_verify.c
)
target_include_directories(drn_fwra PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_compile_features(drn_fwra PUBLIC c_std_11)
if(DRN_FWRA_ENABLE_ASM)
  target_compile_definitions(drn_fwra PRIVATE DRN_FWRA_ENABLE_ASM=1)
endif()
set_target_properties(drn_fwra PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO EXPORT_NAME FWRA)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(drn_fwra PRIVATE -ffreestanding -fno-builtin)
  if(DRN_FWRA_STRICT)
    target_compile_options(drn_fwra PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
  endif()
endif()

if(DRN_FWRA_BUILD_TESTS)
  enable_testing()
  add_executable(test_fwra tests/test_fwra.c)
  target_link_libraries(test_fwra PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_fwra PRIVATE -Wall -Wextra -Wpedantic)
  endif()
  add_test(NAME drn_fwra_tests COMMAND test_fwra)
  add_executable(test_release_policy tests/test_release_policy.c)
  target_link_libraries(test_release_policy PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_release_policy PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
  endif()
  add_test(NAME drn_fwra_release_policy_tests COMMAND test_release_policy)
  add_executable(test_manifest tests/test_manifest.c)
  target_link_libraries(test_manifest PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_manifest PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
  endif()
  add_test(NAME drn_fwra_manifest_tests COMMAND test_manifest)
  add_executable(test_delta tests/test_delta.c)
  target_link_libraries(test_delta PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_delta PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
  endif()
  add_test(NAME drn_fwra_delta_tests COMMAND test_delta)
  add_executable(test_update_assurance tests/test_update_assurance.c)
  target_link_libraries(test_update_assurance PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_update_assurance PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
  endif()
  add_test(NAME drn_fwra_update_assurance_tests COMMAND test_update_assurance)
  add_executable(test_sbom_json tests/test_sbom_json.c)
  target_link_libraries(test_sbom_json PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_sbom_json PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
  endif()
  add_test(NAME drn_fwra_sbom_json_tests COMMAND test_sbom_json)
  add_library(drn_fwra_elf_fixture_v1 SHARED tests/elf_fixture.c)
  add_library(drn_fwra_elf_fixture_v2 SHARED tests/elf_fixture.c)
  target_compile_definitions(drn_fwra_elf_fixture_v1 PRIVATE DRN_FWRA_FIXTURE_VARIANT=1)
  target_compile_definitions(drn_fwra_elf_fixture_v2 PRIVATE DRN_FWRA_FIXTURE_VARIANT=2)
  set_target_properties(drn_fwra_elf_fixture_v1 drn_fwra_elf_fixture_v2 PROPERTIES
    C_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN YES)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_link_options(drn_fwra_elf_fixture_v1 PRIVATE
      -nostdlib
      "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/tests/elf_fixture_v1.map"
      "LINKER:--build-id=sha1")
    target_link_options(drn_fwra_elf_fixture_v2 PRIVATE
      -nostdlib
      "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/tests/elf_fixture_v2.map"
      "LINKER:--build-id=sha1")
  endif()
  # Keep ABI fixture object sizes representative. AddressSanitizer inflates
  # instrumented globals with red-zones, masking intentional 4/8-byte ABI
  # differences. The comparator and test executable remain sanitizer-instrumented.
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(drn_fwra_elf_fixture_v1 PRIVATE -fno-sanitize=address)
    target_compile_options(drn_fwra_elf_fixture_v2 PRIVATE -fno-sanitize=address)
  endif()
  add_library(drn_fwra_elf_fixture_imports SHARED tests/elf_fixture_imports.c)
  add_library(drn_fwra_elf_fixture_imports_v2 SHARED tests/elf_fixture_imports.c)
  target_compile_definitions(drn_fwra_elf_fixture_imports_v2 PRIVATE DRN_FWRA_IMPORT_VARIANT=2)
  set_target_properties(drn_fwra_elf_fixture_imports drn_fwra_elf_fixture_imports_v2 PROPERTIES
    C_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN YES)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_link_options(drn_fwra_elf_fixture_imports PRIVATE
      "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/tests/elf_fixture_imports.map"
      "LINKER:--build-id=sha1")
    target_link_options(drn_fwra_elf_fixture_imports_v2 PRIVATE
      "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/tests/elf_fixture_imports.map"
      "LINKER:--build-id=sha1")
    target_compile_options(drn_fwra_elf_fixture_imports PRIVATE -fno-sanitize=address,undefined)
    target_compile_options(drn_fwra_elf_fixture_imports_v2 PRIVATE -fno-sanitize=address,undefined)
  endif()
  add_executable(test_binary_assurance tests/test_binary_assurance.c)
  add_dependencies(test_binary_assurance drn_fwra_elf_fixture_v1 drn_fwra_elf_fixture_v2
                   drn_fwra_elf_fixture_imports drn_fwra_elf_fixture_imports_v2)
  target_compile_definitions(test_binary_assurance PRIVATE
    DRN_FWRA_FIXTURE_V1="$<TARGET_FILE:drn_fwra_elf_fixture_v1>"
    DRN_FWRA_FIXTURE_V2="$<TARGET_FILE:drn_fwra_elf_fixture_v2>"
    DRN_FWRA_IMPORT_FIXTURE="$<TARGET_FILE:drn_fwra_elf_fixture_imports>"
    DRN_FWRA_IMPORT_FIXTURE_V2="$<TARGET_FILE:drn_fwra_elf_fixture_imports_v2>")
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_definitions(test_binary_assurance PRIVATE
      DRN_FWRA_TEST_GNU_VERSIONS=1 DRN_FWRA_TEST_IMPORT_VERSIONS=1)
  endif()
  target_link_libraries(test_binary_assurance PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_binary_assurance PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
  endif()
  add_test(NAME drn_fwra_binary_assurance_tests COMMAND test_binary_assurance)
  add_library(drn_fwra_dwarf_fixture_v1 SHARED tests/dwarf_fixture_v1.c)
  add_library(drn_fwra_dwarf_fixture_v2 SHARED tests/dwarf_fixture_v2.c)
  add_library(drn_fwra_dwarf_fixture_v5 SHARED tests/dwarf_fixture_v5.c)
  add_library(drn_fwra_dwarf_fixture_rel OBJECT tests/dwarf_fixture_v1.c)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(drn_fwra_dwarf_fixture_v1 PRIVATE -g -gdwarf-4 -fno-eliminate-unused-debug-types)
    target_compile_options(drn_fwra_dwarf_fixture_v2 PRIVATE -g -gdwarf-4 -fno-eliminate-unused-debug-types)
    target_compile_options(drn_fwra_dwarf_fixture_v5 PRIVATE -g -gdwarf-5 -fno-eliminate-unused-debug-types)
    target_compile_options(drn_fwra_dwarf_fixture_rel PRIVATE -g -gdwarf-4 -fno-eliminate-unused-debug-types)
    # Keep compiler-rt's own DWARF units out of these fixture ELF files. The
    # parser under test remains sanitizer-instrumented in test_dwarf itself.
    target_compile_options(drn_fwra_dwarf_fixture_v1 PRIVATE -fno-sanitize=address,undefined)
    target_compile_options(drn_fwra_dwarf_fixture_v2 PRIVATE -fno-sanitize=address,undefined)
    target_compile_options(drn_fwra_dwarf_fixture_v5 PRIVATE -fno-sanitize=address,undefined)
    target_compile_options(drn_fwra_dwarf_fixture_rel PRIVATE -fno-sanitize=address,undefined)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
      target_link_options(drn_fwra_dwarf_fixture_v1 PRIVATE -nostdlib -fno-sanitize=address,undefined)
      target_link_options(drn_fwra_dwarf_fixture_v2 PRIVATE -nostdlib -fno-sanitize=address,undefined)
      target_link_options(drn_fwra_dwarf_fixture_v5 PRIVATE -nostdlib -fno-sanitize=address,undefined)
    endif()
  endif()
  # C++ is optional: the library remains a C11 project and does not require
  # a C++ compiler. When available, build a real non-virtual/virtual-inheritance
  # fixture to exercise the bounded C++ class-layout subset.
  include(CheckLanguage)
  check_language(CXX)
  if(CMAKE_CXX_COMPILER AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    enable_language(CXX)
    add_library(drn_fwra_dwarf_cpp_fixture SHARED tests/dwarf_cpp_fixture.cpp)
    target_compile_options(drn_fwra_dwarf_cpp_fixture PRIVATE
      -g -gdwarf-4 -O0 -fno-rtti -fno-exceptions -fno-eliminate-unused-debug-types)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
      target_link_options(drn_fwra_dwarf_cpp_fixture PRIVATE -nostdlib)
    endif()
  endif()
  add_executable(test_dwarf tests/test_dwarf.c)
  add_dependencies(test_dwarf drn_fwra_dwarf_fixture_v1 drn_fwra_dwarf_fixture_v2 drn_fwra_dwarf_fixture_v5 drn_fwra_dwarf_fixture_rel)
  if(TARGET drn_fwra_dwarf_cpp_fixture)
    add_dependencies(test_dwarf drn_fwra_dwarf_cpp_fixture)
    target_compile_definitions(test_dwarf PRIVATE
      DRN_FWRA_DWARF_CPP_FIXTURE="$<TARGET_FILE:drn_fwra_dwarf_cpp_fixture>")
  endif()
  target_link_libraries(test_dwarf PRIVATE drn_fwra)
  target_compile_definitions(test_dwarf PRIVATE
    DRN_FWRA_DWARF_FIXTURE_V1="$<TARGET_FILE:drn_fwra_dwarf_fixture_v1>"
    DRN_FWRA_DWARF_FIXTURE_V2="$<TARGET_FILE:drn_fwra_dwarf_fixture_v2>"
    DRN_FWRA_DWARF_FIXTURE_V5="$<TARGET_FILE:drn_fwra_dwarf_fixture_v5>"
    DRN_FWRA_DWARF_FIXTURE_REL="$<TARGET_OBJECTS:drn_fwra_dwarf_fixture_rel>")
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_dwarf PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
  endif()
  add_test(NAME drn_fwra_dwarf_tests COMMAND test_dwarf)
  # GCC currently emits DWARF4 .debug_types with -fdebug-types-section;
  # Clang accepts the option but does not emit this fixture section.
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    add_library(drn_fwra_dwarf_fixture_types SHARED tests/dwarf_fixture_v1.c)
    target_compile_options(drn_fwra_dwarf_fixture_types PRIVATE
      -g -gdwarf-4 -fdebug-types-section -fno-eliminate-unused-debug-types)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
      target_link_options(drn_fwra_dwarf_fixture_types PRIVATE -nostdlib)
    endif()
    add_dependencies(test_dwarf drn_fwra_dwarf_fixture_types)
    target_compile_definitions(test_dwarf PRIVATE
      DRN_FWRA_DWARF_FIXTURE_TYPES="$<TARGET_FILE:drn_fwra_dwarf_fixture_types>")
  endif()
  add_executable(test_layout_transition tests/test_layout_transition.c)
  target_link_libraries(test_layout_transition PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_layout_transition PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
  endif()
  add_test(NAME drn_fwra_layout_transition_tests COMMAND test_layout_transition)
  add_executable(test_layout_fdt tests/test_layout_fdt.c)
  target_link_libraries(test_layout_fdt PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_layout_fdt PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
  endif()
  add_test(NAME drn_fwra_layout_fdt_tests COMMAND test_layout_fdt)
  add_executable(test_formats tests/test_formats.c)
  target_link_libraries(test_formats PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_formats PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
  endif()
  add_test(NAME drn_fwra_format_tests COMMAND test_formats)
  add_executable(test_uefi_tuf tests/test_uefi_tuf.c)
  target_link_libraries(test_uefi_tuf PRIVATE drn_fwra)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_uefi_tuf PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
  endif()
  add_test(NAME drn_fwra_uefi_tuf_tests COMMAND test_uefi_tuf)
endif()

if(DRN_FWRA_WITH_OPENSSL)
  find_package(OpenSSL 1.1.1 REQUIRED COMPONENTS Crypto)
  add_library(drn_fwra_openssl STATIC src/drn_crypto_openssl.c)
  target_include_directories(drn_fwra_openssl PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  )
  target_compile_features(drn_fwra_openssl PUBLIC c_std_11)
  target_link_libraries(drn_fwra_openssl PUBLIC drn_fwra OpenSSL::Crypto)
  add_library(DRN::FWRAOpenSSL ALIAS drn_fwra_openssl)
  set_target_properties(drn_fwra_openssl PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO EXPORT_NAME FWRAOpenSSL)
  if(DRN_FWRA_STRICT AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(drn_fwra_openssl PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
  endif()
  if(DRN_FWRA_BUILD_TESTS)
    add_executable(test_openssl tests/test_openssl.c)
    target_link_libraries(test_openssl PRIVATE drn_fwra_openssl OpenSSL::Crypto)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
      target_compile_options(test_openssl PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    endif()
    add_test(NAME drn_fwra_openssl_tests COMMAND test_openssl)
    add_executable(fwra_fit_mkimage_check tests/fit_mkimage_check.c)
    target_link_libraries(fwra_fit_mkimage_check PRIVATE drn_fwra_openssl OpenSSL::Crypto)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
      target_compile_options(fwra_fit_mkimage_check PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
    endif()
    add_test(NAME drn_fwra_mkimage_interop
      COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/fit-mkimage-interop/run.sh ${CMAKE_CURRENT_BINARY_DIR})
    set_tests_properties(drn_fwra_mkimage_interop PROPERTIES SKIP_RETURN_CODE 77)
  endif()
endif()

if(DRN_FWRA_BUILD_EXAMPLES)
  add_executable(fwra_inspect_mcuboot examples/inspect_mcuboot.c)
  target_link_libraries(fwra_inspect_mcuboot PRIVATE drn_fwra)
  add_executable(fwra_inspect_fit examples/inspect_fit.c)
  target_link_libraries(fwra_inspect_fit PRIVATE drn_fwra)
  add_executable(fwra_audit_release_profile examples/audit_release_profile.c)
  target_link_libraries(fwra_audit_release_profile PRIVATE drn_fwra)
  add_executable(fwra_compare_release_delta examples/compare_release_delta.c)
  target_link_libraries(fwra_compare_release_delta PRIVATE drn_fwra)
  add_executable(fwra_correlate_sbom examples/correlate_sbom.c)
  target_link_libraries(fwra_correlate_sbom PRIVATE drn_fwra)
  add_executable(fwra_simulate_update examples/simulate_update.c)
  target_link_libraries(fwra_simulate_update PRIVATE drn_fwra)
  add_executable(fwra_parse_sbom_json examples/parse_sbom_json.c)
  target_link_libraries(fwra_parse_sbom_json PRIVATE drn_fwra)
  add_executable(fwra_compare_elf_abi examples/compare_elf_abi.c)
  target_link_libraries(fwra_compare_elf_abi PRIVATE drn_fwra)
  add_executable(fwra_compare_elf_dwarf examples/compare_elf_dwarf.c)
  target_link_libraries(fwra_compare_elf_dwarf PRIVATE drn_fwra)
  add_executable(fwra_audit_flash_layout examples/audit_flash_layout.c)
  target_link_libraries(fwra_audit_flash_layout PRIVATE drn_fwra)
  add_executable(fwra_import_fdt_layout examples/import_fdt_layout.c)
  target_link_libraries(fwra_import_fdt_layout PRIVATE drn_fwra)
  add_executable(fwra_compare_layout_transition examples/compare_layout_transition.c)
  target_link_libraries(fwra_compare_layout_transition PRIVATE drn_fwra)
  add_executable(fwra_correlate_binary_sbom examples/correlate_binary_sbom.c)
  target_link_libraries(fwra_correlate_binary_sbom PRIVATE drn_fwra)
endif()

if(DRN_FWRA_BUILD_BENCHMARKS)
  add_executable(fwra_bench_sha256 bench/bench_sha256.c)
  target_link_libraries(fwra_bench_sha256 PRIVATE drn_fwra)
endif()

if(DRN_FWRA_BUILD_FUZZERS)
  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "DRN_FWRA_BUILD_FUZZERS requires Clang/libFuzzer")
  endif()
  target_compile_options(drn_fwra PRIVATE -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
  add_executable(fuzz_fwra_formats tests/fuzz_formats.c)
  target_link_libraries(fuzz_fwra_formats PRIVATE drn_fwra)
  target_compile_options(fuzz_fwra_formats PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
  target_link_options(fuzz_fwra_formats PRIVATE -fsanitize=fuzzer,address,undefined)
endif()

# The core library is sanitizer-instrumented in fuzz builds. Any ordinary
# executable that links it must also link the ASan/UBSan runtimes (but not
# libFuzzer's main entry point).
if(DRN_FWRA_BUILD_FUZZERS)
  foreach(_target test_fwra test_release_policy test_manifest test_delta test_update_assurance test_sbom_json test_binary_assurance test_dwarf test_layout_transition test_layout_fdt test_formats test_uefi_tuf
                  fwra_inspect_mcuboot fwra_inspect_fit fwra_audit_release_profile fwra_compare_release_delta fwra_correlate_sbom fwra_simulate_update fwra_parse_sbom_json fwra_compare_elf_abi fwra_audit_flash_layout fwra_import_fdt_layout fwra_compare_layout_transition fwra_correlate_binary_sbom fwra_bench_sha256
                  fwra_fit_mkimage_check fwra_compare_elf_dwarf)
    if(TARGET ${_target})
      target_link_options(${_target} PRIVATE -fsanitize=address,undefined)
    endif()
  endforeach()
endif()

add_library(DRN::FWRA ALIAS drn_fwra)

install(TARGETS drn_fwra
  EXPORT drn_fwraTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
install(FILES
  include/drn_fwra.h
  include/drn_fwra_formats.h
  include/drn_fwra_diff.h
  include/drn_fwra_manifest.h
  include/drn_fwra_delta.h
  include/drn_fwra_sbom.h
  include/drn_fwra_compat.h
  include/drn_fwra_simulate.h
  include/drn_fwra_sbom_json.h
  include/drn_fwra_elf_abi.h
  include/drn_fwra_dwarf.h
  include/drn_fwra_binary_sbom.h
  include/drn_fwra_layout.h
  include/drn_fwra_layout_transition.h
  include/drn_fwra_layout_fdt.h
  include/drn_fwra_uefi.h
  include/drn_fwra_tuf.h
  include/drn_fwra_fit_verify.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
if(DRN_FWRA_WITH_OPENSSL)
  install(TARGETS drn_fwra_openssl
    EXPORT drn_fwraTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  )
  install(FILES include/drn_fwra_openssl.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endif()
install(EXPORT drn_fwraTargets
  FILE drn_fwraTargets.cmake
  NAMESPACE DRN::
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/drn_fwra
)
configure_package_config_file(
  cmake/drn_fwraConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/drn_fwraConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/drn_fwra
)
write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/drn_fwraConfigVersion.cmake
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMajorVersion
)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/drn_fwraConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/drn_fwraConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/drn_fwra
)
