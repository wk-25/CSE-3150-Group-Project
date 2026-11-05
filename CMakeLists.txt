cmake_minimum_required(VERSION 3.10)
project(pin_login CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED libsodium)

add_executable(main main.cpp)
target_include_directories(main PRIVATE ${SODIUM_INCLUDE_DIRS})
target_link_directories(main PRIVATE ${SODIUM_LIBRARY_DIRS})
target_link_libraries(main PRIVATE ${SODIUM_LIBRARIES})