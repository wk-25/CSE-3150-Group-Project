cmake_minimum_required(VERSION 3.14)
project(pin_login CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)
FetchContent_Declare(json URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz)
FetchContent_MakeAvailable(json)

add_library(reader serial.cpp read.cpp)
target_link_libraries(reader PUBLIC nlohmann_json::nlohmann_json)

add_executable(read_test read_test.cpp)
target_link_libraries(read_test PRIVATE reader)

find_package(PkgConfig)
if (PkgConfig_FOUND)    
    pkg_check_modules(SODIUM libsodium)
endif()
if(SODIUM_FOUND)
    add_executable(pin_login pin_login.cpp)
    target_include_directories(pin_login PRIVATE ${SODIUM_INCLUDE_DIRS})
    target_link_directories(pin_login PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_link_libraries(pin_login PRIVATE ${SODIUM_LIBRARIES})
endif()