
#include <chrono>
#include <cstdint>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include "ack.hpp"
#include "net/netfunctions.hpp"
#include "tcp.hpp"

namespace packets
{
    std::vector<uint8_t> Ack::bytes(uint16_t srcPort, uint16_t dstPort, uint32_t seq, uint32_t srcIp, uint32_t dstIp) const
    {
        return tcpSegment(srcPort, dstPort,
                          seq, kAckNumber, kTcpAck,
                          srcIp, dstIp);
    }
}