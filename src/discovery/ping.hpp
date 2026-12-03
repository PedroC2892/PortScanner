#pragma once
#include <chrono>
#include <cstdint>
#include <set>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include "ack.hpp"
#include "net/netfunctions.hpp"
#include "packets/icmp_echo.hpp"

namespace discovery
{
    std::set<uint32_t> pingSweep(uint32_t firstHost, uint32_t lastHost, uint32_t sourceIp);
    std::set<uint32_t> receiveReplies(int icmpSock, int timeoutMs, uint16_t myId);
}