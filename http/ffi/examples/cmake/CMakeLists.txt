# SPDX-License-Identifier: AGPL-3.0-or-later
cmake_minimum_required(VERSION 3.21)
project(KitsunebiConsumer LANGUAGES C CXX)
find_package(Kitsunebi 0.4 CONFIG REQUIRED COMPONENTS ${REQUIRED_FEATURES})
enable_testing()
foreach(link IN ITEMS http http_static)
    add_executable(c_${link} main.c)
    target_compile_features(c_${link} PRIVATE c_std_11)
    target_link_libraries(c_${link} PRIVATE Kitsunebi::${link})
    add_test(NAME c_${link} COMMAND c_${link})
    add_executable(cpp_${link} main.cpp)
    target_compile_features(cpp_${link} PRIVATE cxx_std_17)
    target_link_libraries(cpp_${link} PRIVATE Kitsunebi::${link})
    add_test(NAME cpp_${link} COMMAND cpp_${link})
endforeach()

if(WIN32)
    add_custom_command(TARGET c_http POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "$<TARGET_FILE:Kitsunebi::http>" "$<TARGET_FILE_DIR:c_http>" VERBATIM)
    add_dependencies(cpp_http c_http)
endif()
