#pragma once
#include <cstdint>
#include <vector>

namespace packets
{
    constexpr uint32_t kAckNumber = 3456789; // moved from ack.hpp
    constexpr uint8_t kTcpFin = 0x01;
    constexpr uint8_t kTcpSyn = 0x02;
    constexpr uint8_t kTcpRst = 0x04;
    constexpr uint8_t kTcpAck = 0x10;

    std::vector<uint8_t> tcpSegment(uint16_t srcPort, uint16_t dstPort,
                                    uint32_t seq, uint32_t ack, uint8_t flags,
                                    uint32_t srcIp, uint32_t dstIp);
}