cmake_minimum_required(VERSION 3.16)
project(ssh-monitor-agent VERSION 0.3.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(SSHMON_WERROR "Treat warnings as errors" OFF)
option(SSHMON_FUZZ "Build the libFuzzer parser target (clang)" OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)
find_package(CURL REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(nlohmann_json 3 REQUIRED)
find_package(Threads REQUIRED)

add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong)
if(SSHMON_WERROR)
  add_compile_options(-Werror)
endif()

add_library(sshmon_core STATIC
  src/parsers/ssh_parser.cpp
  src/parsers/nginx_parser.cpp
  src/parsers/event.cpp
  src/storage/storage.cpp
  src/collectors/journal_collector.cpp
  src/collectors/file_collector.cpp
  src/transport/http_transport.cpp
  src/config/config.cpp
  src/config/log.cpp
  src/agent_service.cpp)
target_include_directories(sshmon_core PUBLIC include)
target_compile_definitions(sshmon_core PUBLIC SSHMON_VERSION="${PROJECT_VERSION}")
target_link_libraries(sshmon_core PUBLIC PkgConfig::SYSTEMD CURL::libcurl SQLite::SQLite3
                      nlohmann_json::nlohmann_json Threads::Threads)

add_executable(ssh-monitor-agent src/main.cpp)
target_link_libraries(ssh-monitor-agent PRIVATE sshmon_core)
target_link_options(ssh-monitor-agent PRIVATE -pie -Wl,-z,relro,-z,now)
set_target_properties(ssh-monitor-agent PROPERTIES POSITION_INDEPENDENT_CODE ON)

include(CTest)
if(BUILD_TESTING)
  find_package(GTest REQUIRED)
  add_executable(unit_tests tests/unit/test_parser.cpp tests/unit/test_storage.cpp tests/unit/test_file_collector.cpp
                            tests/unit/test_nginx_parser.cpp)
  target_link_libraries(unit_tests PRIVATE sshmon_core GTest::gtest_main)
  target_compile_definitions(unit_tests PRIVATE SSHMON_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
  include(GoogleTest)
  gtest_discover_tests(unit_tests)
endif()

if(SSHMON_FUZZ)
  add_executable(fuzz_parser tests/fuzz/fuzz_parser.cpp src/parsers/ssh_parser.cpp)
  target_include_directories(fuzz_parser PRIVATE include)
  target_compile_options(fuzz_parser PRIVATE -fsanitize=fuzzer,address,undefined)
  target_link_options(fuzz_parser PRIVATE -fsanitize=fuzzer,address,undefined)
endif()

# --- install / package (paths are absolute on purpose: this is a system daemon) ---
include(GNUInstallDirs)
install(TARGETS ssh-monitor-agent RUNTIME DESTINATION bin)
install(FILES packaging/systemd/ssh-monitor-agent.service packaging/systemd/ssh-monitor-agent-update.service
              packaging/systemd/ssh-monitor-agent-update.timer DESTINATION lib/systemd/system)
install(PROGRAMS packaging/update.sh DESTINATION /usr/lib/ssh-monitor)
install(FILES config/agent.json.example DESTINATION /etc/ssh-monitor RENAME agent.json)

set(CPACK_GENERATOR DEB)
set(CPACK_PACKAGE_NAME ssh-monitor-agent)
set(CPACK_PACKAGING_INSTALL_PREFIX /usr)
set(CPACK_PACKAGE_CONTACT "ops@example.com")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "SSH Security Monitor Agent: ships sshd authentication events to a central API")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_DEPENDS "adduser, systemd")
set(CPACK_DEBIAN_PACKAGE_SECTION admin)
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/conffiles;${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postinst;${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/prerm;${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postrm")
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION ON)
set(CPACK_STRIP_FILES ON)
include(CPack)
