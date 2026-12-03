#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <set>
#include <stdexcept>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>


namespace net
{
    using MacAddress = std::array<uint8_t, 6>;

    // Local interface that owns a given IPv4 address
    struct Interface
    {
        int index;      // for sockaddr_ll.sll_ifindex
        MacAddress mac; // for the ARP sender MAC
        uint32_t netmask;
    };

    // functions
    Interface getInterfaceForIp(uint32_t ipHostOrder);
    int openArpSocket();
    uint16_t internetChecksum(const std::vector<uint8_t> &bytes);
    std::vector<uint32_t> getHostRangeTargetIp(const std::string &target);
    uint32_t ipStringToHostOrder(const std::string &ipString);
    bool validateNetMask(int mask);
    std::pair<std::string, std::string> splitString(const std::string &str, const std::string &delimiter);
    int openRawSocket();
    int openIcmpSocket();
    int openTcpSocket();
    uint32_t ipStringToNetworkOrder(const std::string &ipString);
    std::vector<uint8_t> buildIpv4Header(uint32_t dstHostOrder,
                                         uint32_t srcHostOrder,
                                         uint8_t protocol,
                                         uint16_t payloadLen);
    uint32_t getSourceIp(const uint32_t &dstHostOrder);
}