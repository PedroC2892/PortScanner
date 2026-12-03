#pragma once
#include <cstdint>
#include <vector>

namespace packets
{

    class Ack
    {
    public:
        std::vector<uint8_t> bytes(uint16_t srcPort, uint16_t dstPort, uint32_t seq, uint32_t srcIp, uint32_t dstIp) const;
    };
}