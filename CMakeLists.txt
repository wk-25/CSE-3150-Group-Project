cmake_minimum_required(VERSION 3.14)
project(safe_project CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ================= LIBRARIES =================
# JSON library (downloaded automatically the first time you run cmake)
include(FetchContent)
FetchContent_Declare(json URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz)
FetchContent_MakeAvailable(json)

find_package(Threads REQUIRED)                         # std::thread for the fingerprint calls
find_package(PkgConfig)
if(PkgConfig_FOUND)
    pkg_check_modules(SODIUM libsodium)                # password hashing (Allura)
    pkg_check_modules(SQLCIPHER sqlcipher)             # encrypted SQLite (Allura + Will)
endif()
# On Windows (MSYS2), finding wxWidgets runs a shell script called wx-config.
# That needs MSYS2's "sh", so put MSYS2's tool folder first while CMake looks.
if(MINGW AND EXISTS "C:/msys64/usr/bin/sh.exe")
    set(ENV{PATH} "C:/msys64/usr/bin;$ENV{PATH}")
endif()
find_package(wxWidgets COMPONENTS core base)           # the GUI (Nate)

# ================= NICK: FINGERPRINT READER =================
# Needs nothing extra, so it always builds (Windows or Mac)
add_library(reader serial.cpp read.cpp)
target_link_libraries(reader PUBLIC nlohmann_json::nlohmann_json)

add_executable(read_test read_test.cpp)
target_link_libraries(read_test PRIVATE reader)

# ================= ALLURA: LOGIN DATABASE TEST =================
if(SODIUM_FOUND AND SQLCIPHER_FOUND)
    add_executable(main test.cpp auth.cpp pin_storage.cpp)
    target_include_directories(main PRIVATE ${SODIUM_INCLUDE_DIRS} ${SQLCIPHER_INCLUDE_DIRS})
    target_link_directories(main PRIVATE ${SODIUM_LIBRARY_DIRS} ${SQLCIPHER_LIBRARY_DIRS})
    target_link_libraries(main PRIVATE ${SODIUM_LIBRARIES} ${SQLCIPHER_LIBRARIES})
    target_compile_definitions(main PRIVATE SQLITE_HAS_CODEC)
else()
    message(STATUS "libsodium or sqlcipher not found: skipping 'main'")
endif()

# ================= NATE: THE APP (GUI + DATABASES + READER) =================
# files_api.cpp is NOT listed here because gui.cpp #includes it
if(SODIUM_FOUND AND SQLCIPHER_FOUND AND wxWidgets_FOUND)
    include(${wxWidgets_USE_FILE})
    add_executable(safe_gui gui.cpp auth.cpp pin_storage.cpp initdb.cpp)
    target_include_directories(safe_gui PRIVATE ${SODIUM_INCLUDE_DIRS} ${SQLCIPHER_INCLUDE_DIRS})
    target_link_directories(safe_gui PRIVATE ${SODIUM_LIBRARY_DIRS} ${SQLCIPHER_LIBRARY_DIRS})
    target_link_libraries(safe_gui PRIVATE reader ${wxWidgets_LIBRARIES}
                          ${SODIUM_LIBRARIES} ${SQLCIPHER_LIBRARIES} Threads::Threads)
    target_compile_definitions(safe_gui PRIVATE SQLITE_HAS_CODEC)
    add_custom_command(TARGET safe_gui POST_BUILD 
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                ${CMAKE_SOURCE_DIR}/SafeLogo.png $<TARGET_FILE_DIR:safe_gui>)
else()
    message(STATUS "wxWidgets, libsodium or sqlcipher not found: skipping 'safe_gui'")
endif()
