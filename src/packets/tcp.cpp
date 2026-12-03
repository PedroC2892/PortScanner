#include <chrono>
#include <cstdint>
#include <set>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <print>
#include "tcp.hpp"
#include "net/netfunctions.hpp"

namespace packets
{
    std::vector<uint8_t> tcpSegment(uint16_t srcPort, uint16_t dstPort,
                                    uint32_t seq, uint32_t ack, uint8_t flags,
                                    uint32_t srcIp, uint32_t dstIp)
    {
        std::vector<uint8_t> bytesVector(20);
        std::vector<uint8_t> pseudoHeader(12);
        uint16_t window = 1024;
        uint8_t highByteSrcPort = srcPort >> 8;
        uint8_t lowByteSrcPort = srcPort & 0xFF;
        uint8_t highByteDstPort = dstPort >> 8;
        uint8_t lowByteDstPort = dstPort & 0xFF;
        uint8_t highByteWindow = window >> 8;
        uint8_t lowByteWindow = window & 0xFF;
        bytesVector[0] = highByteSrcPort;
        bytesVector[1] = lowByteSrcPort;
        bytesVector[2] = highByteDstPort;
        bytesVector[3] = lowByteDstPort;
        bytesVector[4] = seq >> 24;
        bytesVector[5] = (seq >> 16) & 0xFF;
        bytesVector[6] = (seq >> 8) & 0xFF;
        bytesVector[7] = seq & 0xFF;
        // if not ACK packet , ack value is 0
        // this is all 0
        bytesVector[8] = ack >> 24;
        bytesVector[9] = (ack >> 16) & 0xFF;
        bytesVector[10] = (ack >> 8) & 0xFF;
        bytesVector[11] = ack & 0xFF;
        bytesVector[12] = 0x50;
        // Type of packet FLAG
        bytesVector[13] = flags;
        bytesVector[14] = highByteWindow;
        bytesVector[15] = lowByteWindow;
        pseudoHeader[0] = srcIp >> 24;
        pseudoHeader[1] = (srcIp >> 16) & 0xFF;
        pseudoHeader[2] = (srcIp >> 8) & 0xFF;
        pseudoHeader[3] = srcIp & 0xFF;
        pseudoHeader[4] = dstIp >> 24;
        pseudoHeader[5] = (dstIp >> 16) & 0xFF;
        pseudoHeader[6] = (dstIp >> 8) & 0xFF;
        pseudoHeader[7] = dstIp & 0xFF;
        // pseudoHeader[8] = 0;
        pseudoHeader[9] = IPPROTO_TCP;
        pseudoHeader[10] = 20 >> 8;
        pseudoHeader[11] = 20 & 0xFF;
        pseudoHeader.insert(pseudoHeader.end(), bytesVector.begin(), bytesVector.end());
        uint16_t checksum = net::internetChecksum(pseudoHeader);
        uint8_t highByteChecksum = checksum >> 8;
        uint8_t lowByteChecksum = checksum & 0xFF;
        bytesVector[16] = highByteChecksum;
        bytesVector[17] = lowByteChecksum;
        // bytesVector[18] = 0;
        // bytesVector[19] = 0;
        return bytesVector;
    }
}