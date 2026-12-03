#pragma once
#include <cstdint>
#include <set>

namespace discovery
{
    // ARP ping (like nmap -PR): only works for hosts on the same local network
    std::set<uint32_t> arpSweep(uint32_t firstHost, uint32_t lastHost, uint32_t srcIp);
}
