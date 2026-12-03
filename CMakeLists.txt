cmake_minimum_required(VERSION 3.20)
project(PortScanner VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(PortScanner 
                src/main.cpp
                src/packets/icmp_echo.cpp
                src/packets/ack.cpp
                src/packets/syn.cpp
                src/discovery/ack.cpp
                src/discovery/ping.cpp
                src/discovery/arp.cpp
                src/utils/utils.cpp
                src/net/netfunctions.cpp
                src/packets/tcp.cpp
                src/scan/scan.cpp
                src/packets/arp.cpp
                )
                
target_include_directories(PortScanner PRIVATE src)
include(CTest)
enable_testing()

find_package(CLI11 CONFIG REQUIRED)
target_link_libraries(PortScanner PRIVATE CLI11::CLI11)

set(CPACK_PROJECT_NAME ${PROJECT_NAME})
set(CPACK_PROJECT_VERSION ${PROJECT_VERSION})
set_target_properties(PortScanner PROPERTIES OUTPUT_NAME pts)
include(CPack)
