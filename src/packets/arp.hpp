#pragma once
#include <cstdint>
#include <vector>
#include "net/netfunctions.hpp"

namespace packets
{
    class Arp
    {
    public:
        // ARP request "who has dstIp? tell srcIp": 28 bytes, without the Ethernet header
        std::vector<uint8_t> bytes(const net::MacAddress &srcMac, uint32_t srcIp, uint32_t dstIp) const;
    };
}
