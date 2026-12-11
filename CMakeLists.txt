cmake_minimum_required(VERSION 3.14)
project(pin_login CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)
FetchContent_Declare(json URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz)
FetchContent_MakeAvailable(json)

find_package(Threads REQUIRED)
find_package(PkgConfig)
if(PkgConfig_FOUND)
    pkg_check_modules(SODIUM libsodium)
    pkg_check_modules(SQLCIPHER sqlcipher)
endif()
find_package(wxWidgets COMPONENTS core base)

add_library(reader serial.cpp read.cpp)
target_link_libraries(reader PUBLIC nlohmann_json::nlohmann_json)

add_executable(read_test read_test.cpp)
target_link_libraries(read_test PRIVATE reader)

if(SODIUM_FOUND AND SQLCIPHER_FOUND)
    add_executable(main test.cpp auth.cpp pin_storage.cpp)
    target_include_directories(main PRIVATE ${SODIUM_INCLUDE_DIRS}
    ${SQLCIPHER_INCLUDE_DIRS})
    target_link_directories(main PRIVATE ${SODIUM_LIBRARY_DIRS} ${SQLCIPHER_LIBRARY_DIRS})
    target_link_libraries(main PRIVATE ${SODIUM_LIBRARIES} ${SQLCIPHER_LIBRARIES})
    target_compile_definitions(main PRIVATE SQLLITE_HAS_CODEC)
else()
    message(STATUS "libsodium or sqlcipher not found: skipping 'main'")
endif()

if(SODIUM_FOUND AND SQLCIPHER_FOUND AND wxWidgets_FOUND)
    include(${wxWidgets_USE_FILE})
    add_executable(key_gui gui.cpp auth.cpp pin_storage.cpp initdb.cpp)
    target_include_directories(key_gui PRIVATE ${SODIUM_INCLUDE_DIRS}
    ${SQLCIPHER_LIBRARY_DIRS})
    target_link_directories(key_gui PRIVATE ${SODIUM_INCLUDE_DIRS} ${SQLCIPHER_INCLUDE_DIRS})
    target_link_libraries(key_gui PRIVATE reader ${wxWidgets_LIBRARIES} ${SODIUM_LIBRARIES} ${SQLCIPHER_LIBRARIES} Threads::Threads)
    taget_compile_definitions(key_gui PRIVATE SQLLITE_HAS_CODEC)
else()
    message(STATUS "wxWidgets, libsodium or sqlcipher not found: skipping 'key_gui'")
endif()