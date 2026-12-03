#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <set>
#include <stdexcept>
#include <vector>
#include <algorithm>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sys/socket.h>
#include <unistd.h>
#include "netfunctions.hpp"

namespace net
{
    uint16_t internetChecksum(const std::vector<uint8_t> &bytes)
    {
        uint32_t sum = 0;
        bool isOdd = true;
        size_t vectorSize = bytes.size();
        size_t vectorSizeIndexable = vectorSize - 1;
        if (vectorSize % 2 == 0)
        {
            isOdd = false;
        }
        for (size_t i = 0; i + 1 < vectorSize; i += 2)
        {
            sum += (bytes[i] << 8) | bytes[i + 1];
        }
        if (isOdd)
        {
            sum += (bytes[vectorSizeIndexable] << 8);
        }
        // while the upper 16 bits != 0 , add top and bottom together
        while (sum >> 16 != 0)
        {
            sum = (sum >> 16) + (sum & 0xFFFF);
        }
        uint16_t checksum = static_cast<uint16_t>(~sum);
        return checksum;
    }

    std::pair<std::string, std::string> splitString(const std::string &str, const std::string &delimiter)
    {
        size_t pos = str.find(delimiter);
        if (pos == std::string::npos)
        {
            return {str, ""}; // Delimiter not found
        }
        return {str.substr(0, pos), str.substr(pos + delimiter.length())};
    }

    bool validateNetMask(int mask)
    {
        bool isValid = false;
        if (mask < 32 && mask > 8)
        {
            isValid = true;
            return isValid;
        }
        return isValid;
    }

    // transforms a string ip into host order while validating said IP
    uint32_t ipStringToHostOrder(const std::string &ipString)
    {
        struct in_addr addr;
        // transform Ip string to binary
        // Ip validation
        if (inet_pton(AF_INET, ipString.c_str(), &addr) != 1)
        {
            throw std::invalid_argument("Invalid IP address: " + ipString);
        }
        // transform into host byte order
        uint32_t ipaddress = ntohl(addr.s_addr);
        return ipaddress;
    }

    // transforms a vector of host order ips to a list of network order ips
    uint32_t ipStringToNetworkOrder(const std::string &ipString)
    {
        struct in_addr addr;
        // transform Ip string to binary
        // Ip validation
        if (inet_pton(AF_INET, ipString.c_str(), &addr) != 1)
        {
            throw std::invalid_argument("Invalid IP address: " + ipString);
        }
        // transform into network byte order
        uint32_t ipaddress = addr.s_addr;
        return ipaddress;
    }

    // returns a std::vector with the network address and broadcast address
    // vector[0] = first address after the network address
    // vector[1] = last address before the broadcast address
    // if no mask is provided vector[0] and vector[1] are both the given address
    // all of this is in host format
    std::vector<uint32_t> getHostRangeTargetIp(const std::string &target)
    {
        std::vector<uint32_t> NetAndBroadcastAddressesVector(2);
        // separate the string at the / if not single address
        auto [targetIp, mask] = splitString(target, "/");
        uint32_t ipaddress = ipStringToHostOrder(targetIp);
        if (mask == "" || mask == "32")
        {
            NetAndBroadcastAddressesVector[0] = ipaddress;
            NetAndBroadcastAddressesVector[1] = ipaddress;
            return NetAndBroadcastAddressesVector;
        }
        else
        {
            // mask != ""
            int maskInt = std::stoi(mask);
            if (validateNetMask(maskInt) == false)
            {
                // invalid mask
                throw std::invalid_argument("Net mask must be < 32 and > 8");
            }
            uint32_t netmask = 0xFFFFFFFF << (32 - maskInt);
            // address calculation
            uint32_t networkAdress = ipaddress & netmask;
            uint32_t broadcastAdress = ipaddress | ~netmask;
            NetAndBroadcastAddressesVector[0] = networkAdress + 1;
            NetAndBroadcastAddressesVector[1] = broadcastAdress - 1;
            return NetAndBroadcastAddressesVector;
        }
    }

    // returns socket descriptor
    int openRawSocket()
    {
        int sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
        if (sock < 0)
        {
            throw std::runtime_error(std::string("socket raw: ") + strerror(errno));
        }
        int one = 1;
        if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof one) < 0)
            throw std::runtime_error(std::string("setsockopt: ") + strerror(errno));
        return sock;
    }

    int openIcmpSocket()
    {
        int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (sock < 0)
        {
            throw std::runtime_error(std::string("socket icmp: ") + strerror(errno));
        }
        return sock;
    }

    int openTcpSocket()
    {
        int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
        if (sock < 0)
        {
            throw std::runtime_error(std::string("socket icmp: ") + strerror(errno));
        }
        return sock;
    }

    // Layer 2 socket for ARP. SOCK_DGRAM: the kernel builds the Ethernet header,
    // we only send/receive the 28 ARP bytes.
    int openArpSocket()
    {
        int sock = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ARP));
        if (sock < 0)
        {
            throw std::runtime_error(std::string("socket arp: ") + strerror(errno));
        }
        return sock;
    }

    Interface getInterfaceForIp(uint32_t ipHostOrder)
    {
        // 1. find the interface name that has this IP
        ifaddrs *list = nullptr;
        if (getifaddrs(&list) < 0)
            throw std::runtime_error(std::string("getifaddrs: ") + strerror(errno));
        std::string name;
        uint32_t netmask = 0;
        for (ifaddrs *ifa = list; ifa != nullptr; ifa = ifa->ifa_next)
        {
            if (ifa->ifa_addr == nullptr || ifa->ifa_addr->sa_family != AF_INET)
                continue;
            auto *addr = reinterpret_cast<sockaddr_in *>(ifa->ifa_addr);
            if (addr->sin_addr.s_addr == htonl(ipHostOrder))
            {
                name = ifa->ifa_name;
                auto *mask = reinterpret_cast<sockaddr_in *>(ifa->ifa_netmask);
                netmask = ntohl(mask->sin_addr.s_addr);
                break;
            }
        }
        freeifaddrs(list);
        if (name.empty())
            throw std::runtime_error("no local interface has the source IP");

        // 2. name -> index
        Interface iface{};
        iface.netmask = netmask;
        iface.index = static_cast<int>(if_nametoindex(name.c_str()));
        if (iface.index == 0)
            throw std::runtime_error(std::string("if_nametoindex: ") + strerror(errno));

        // 3. name -> MAC (any socket works for this ioctl)
        ifreq ifr{};
        std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1); // bounded: no overflow
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s < 0)
            throw std::runtime_error(std::string("socket: ") + strerror(errno));
        int rc = ioctl(s, SIOCGIFHWADDR, &ifr);
        int savedErrno = errno;
        close(s);
        if (rc < 0)
            throw std::runtime_error(std::string("ioctl SIOCGIFHWADDR: ") + strerror(savedErrno));
        if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER)
            throw std::runtime_error("interface " + name + " is not Ethernet: ARP discovery needs a local Ethernet/Wi-Fi network");
        std::copy_n(reinterpret_cast<uint8_t *>(ifr.ifr_hwaddr.sa_data), 6, iface.mac.begin());
        return iface;
    }

    uint32_t getSourceIp(const uint32_t &dstHostOrder)
    {
        struct sockaddr_in dstAddr{};
        const uint32_t dstNetworkOrder = htonl(dstHostOrder);
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s < 0)
        {
            close(s);
            throw std::runtime_error(std::string("socket creation: ") + strerror(errno));
        }
        dstAddr.sin_family = AF_INET;
        dstAddr.sin_port = htons(53);
        dstAddr.sin_addr.s_addr = dstNetworkOrder;
        if (-1 == connect(s, reinterpret_cast<sockaddr *>(&dstAddr), sizeof dstAddr))
        {
            close(s);
            throw std::runtime_error(std::string("socket connect: ") + strerror(errno));
        }
        sockaddr_in local{};
        socklen_t len = sizeof local;
        if (-1 == getsockname(s, reinterpret_cast<sockaddr *>(&local), &len))
            throw std::runtime_error(std::string("get socket name: ") + strerror(errno));
        uint32_t srcIpHostOrder = ntohl(local.sin_addr.s_addr);
        close(s);
        return srcIpHostOrder;
    }

    std::vector<uint8_t> buildIpv4Header(uint32_t dstHostOrder,
                                         uint32_t srcHostOrder,
                                         uint8_t protocol,
                                         uint16_t payloadLen)
    {
        std::vector<uint8_t> ipHeaderVector(20);
        ipHeaderVector[0] = (4 << 4) | 5;
        // bytes 2-3: total length = IP header + payload
        uint16_t totallen = 20 + payloadLen;
        ipHeaderVector[2] = totallen >> 8;
        ipHeaderVector[3] = totallen & 0xFF;
        // byte 8: TTL
        ipHeaderVector[8] = 64;
        // byte 9: protocol
        ipHeaderVector[9] = protocol;
        // bytes 10-11: checksum
        // bytes 12-15: source IP
        ipHeaderVector[12] = srcHostOrder >> 24;
        ipHeaderVector[13] = (srcHostOrder >> 16) & 0xFF;
        ipHeaderVector[14] = (srcHostOrder >> 8) & 0xFF;
        ipHeaderVector[15] = srcHostOrder & 0xFF;
        // bytes 16-19: destination IP
        ipHeaderVector[16] = dstHostOrder >> 24;
        ipHeaderVector[17] = (dstHostOrder >> 16) & 0xFF;
        ipHeaderVector[18] = (dstHostOrder >> 8) & 0xFF;
        ipHeaderVector[19] = dstHostOrder & 0xFF;
        auto checksum = internetChecksum(ipHeaderVector);
        ipHeaderVector[10] = checksum >> 8;
        ipHeaderVector[11] = checksum & 0xFF;

        return ipHeaderVector;
    }
}