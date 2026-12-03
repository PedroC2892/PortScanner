#include <algorithm>
#include <cstdint>
#include <vector>
#include "arp.hpp"

namespace packets
{
    std::vector<uint8_t> Arp::bytes(const net::MacAddress &srcMac, uint32_t srcIp, uint32_t dstIp) const
    {
        std::vector<uint8_t> bytesVector(28); // all zeros: target MAC stays 00:00:00:00:00:00
        // bytes 0-1: hardware type = 0x0001 (Ethernet)
        bytesVector[1] = 0x01;
        // bytes 2-3: protocol type = 0x0800 (IPv4)
        bytesVector[2] = 0x08;
        // byte 4: hardware address length, byte 5: protocol address length
        bytesVector[4] = 6;
        bytesVector[5] = 4;
        // bytes 6-7: operation = 0x0001 (request)
        bytesVector[7] = 0x01;
        // bytes 8-13: sender MAC
        std::copy(srcMac.begin(), srcMac.end(), bytesVector.begin() + 8);
        // bytes 14-17: sender IP
        bytesVector[14] = srcIp >> 24;
        bytesVector[15] = (srcIp >> 16) & 0xFF;
        bytesVector[16] = (srcIp >> 8) & 0xFF;
        bytesVector[17] = srcIp & 0xFF;
        // bytes 18-23: target MAC (unknown, already zero)
        // bytes 24-27: target IP
        bytesVector[24] = dstIp >> 24;
        bytesVector[25] = (dstIp >> 16) & 0xFF;
        bytesVector[26] = (dstIp >> 8) & 0xFF;
        bytesVector[27] = dstIp & 0xFF;
        // ARP has no checksum
        return bytesVector;
    }
}
