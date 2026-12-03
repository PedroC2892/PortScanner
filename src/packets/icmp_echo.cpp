#include <cstdio>
#include <vector>
#include <cstdint>
#include <arpa/inet.h>
#include <CLI/CLI.hpp>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include "icmp_echo.hpp"
#include "net/netfunctions.hpp"

namespace packets
{
    constexpr uint8_t kEchoRequest = 8;
    IcmpEcho::IcmpEcho(uint16_t id, uint16_t seq)
        : id_(id), seq_(seq) {}


    std::vector<uint8_t> IcmpEcho::bytes() const
    {
        std::vector<uint8_t> bytesVector(8);
        bytesVector[0] = kEchoRequest;
        uint8_t highByteId = id_ >> 8;
        uint8_t lowByteId = id_ & 0xFF;
        uint8_t highByteSeq = seq_ >> 8;
        uint8_t lowByteSeq = seq_ & 0xFF;
        bytesVector[4] = highByteId;
        bytesVector[5] = lowByteId;
        bytesVector[6] = highByteSeq;
        bytesVector[7] = lowByteSeq;
        uint16_t checksum = net::internetChecksum(bytesVector);
        uint8_t highByteCheckSum = checksum >> 8;
        uint8_t lowByteCheckSum = checksum & 0xFF;
        bytesVector[2] = highByteCheckSum;
        bytesVector[3] = lowByteCheckSum;
        return bytesVector;
    }

}