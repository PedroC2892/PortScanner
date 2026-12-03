#pragma once
#include <cstdint>
#include <set>
#include <string>

namespace utils
{
    std::string nowToString();
    std::set<uint16_t> parsePorts(const std::string &spec);
    void printIp(uint32_t ip);
    // read big-endian (network order) values from a received packet
    uint16_t readU16(const uint8_t *p);
    uint32_t readU32(const uint8_t *p);
}