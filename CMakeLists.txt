cmake_minimum_required(VERSION 3.10)
project(pin_login CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED libsodium)
pkg_check_modules(SQLCIPHER REQUIRED sqlcipher)

add_executable(main login_test.cpp auth.cpp pin_storage.cpp)
target_include_directories(main PRIVATE ${SODIUM_INCLUDE_DIRS})
target_link_directories(main PRIVATE ${SODIUM_LIBRARY_DIRS})
target_link_libraries(main PRIVATE ${SODIUM_LIBRARIES})
target_include_directories(main PRIVATE ${SQLCIPHER_INCLUDE_DIRS})
target_link_directories(main PRIVATE ${SQLCIPHER_LIBRARY_DIRS})
target_link_libraries(main PRIVATE ${SQLCIPHER_LIBRARIES})

target_compile_definitions(main PRIVATE SQLITE_HAS_CODEC)