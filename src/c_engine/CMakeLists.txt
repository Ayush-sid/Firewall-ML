cmake_minimum_required(VERSION 3.16)
project(ai_firewall_engine C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_library(PCAP_LIBRARY NAMES pcap REQUIRED)
find_path(PCAP_INCLUDE_DIR NAMES pcap.h REQUIRED)

add_executable(ai_firewall_engine
    packet_capture.c
    packet_parser.c
    traffic_stats.c
)

target_include_directories(ai_firewall_engine PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${PCAP_INCLUDE_DIR}
)

target_compile_options(ai_firewall_engine PRIVATE -Wall -Wextra -O2)
target_link_libraries(ai_firewall_engine PRIVATE ${PCAP_LIBRARY})

include(CTest)
if(BUILD_TESTING)
    add_executable(test_packet_parser
        tests/test_packet_parser.c
        packet_parser.c
    )
    target_include_directories(test_packet_parser PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${PCAP_INCLUDE_DIR}
    )
    target_compile_options(test_packet_parser PRIVATE -Wall -Wextra)
    target_link_libraries(test_packet_parser PRIVATE ${PCAP_LIBRARY})
    add_test(NAME packet_parser COMMAND test_packet_parser)
endif()
