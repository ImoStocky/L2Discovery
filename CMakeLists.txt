cmake_minimum_required(VERSION 3.6)
project(myL2monitor)

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -std=c++11")

set(SOURCE_FILES main.cpp lldpPacket.cpp cdpPacket.cpp)

add_executable(myL2monitor ${SOURCE_FILES})

target_link_libraries(myL2monitor pcap)
target_link_libraries(myL2monitor pthread)
