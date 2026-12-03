#pragma once
#include <cstdint>
#include <vector>
#include <set>

namespace discovery
{
    std::set<uint32_t> receiveAckReplies(int tcpSock, int timeoutMs, uint16_t srcPort);
    std::set<uint32_t> ackSweep(uint32_t firstHost, uint32_t lastHost, uint32_t srcIp, uint16_t dstPort);
}