#include <chrono>
#include <cstdint>
#include <cstdio>
#include <set>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include "ack.hpp"
#include "net/netfunctions.hpp"
#include "packets/icmp_echo.hpp"
#include "utils/utils.hpp"

namespace discovery
{
    std::set<uint32_t> receivePingReplies(int icmpSock, int timeoutMs, uint16_t myId)
    {
        std::set<uint32_t> alive;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        while (true)
        {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
                break;
            int remainingMs = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            pollfd pfd{icmpSock, POLLIN, 0};
            int r = poll(&pfd, 1, remainingMs);
            if (r == 0)
                break; // timeout: nothing arrived in time
            if (r < 0)
            {
                std::perror("poll");
                break;
            }
            uint8_t buf[1500];
            ssize_t n = recv(icmpSock, buf, sizeof buf, 0);
            if (n < 0)
                continue;
            if (n < 20)
                continue;                  // does not even fit an IP header
            int ihl = (buf[0] & 0x0F) * 4; // IP header size
            if (ihl < 20 || n < ihl + 8)
                continue; // does not fit IP + ICMP

            uint8_t *icmp = buf + ihl; // icmp[0] is the first ICMP byte
            if (icmp[0] != 0)
            {
                continue;
            }
            uint16_t id = ((uint16_t)icmp[4] << 8) | icmp[5];
            if (id != myId)
            {
                continue;
            }
            uint32_t srcIp = ((uint32_t)buf[12] << 24) |
                             ((uint32_t)buf[13] << 16) |
                             ((uint32_t)buf[14] << 8) |
                             (uint32_t)buf[15];
            alive.insert(srcIp);
        }
        return alive;
    }

    std::set<uint32_t> pingSweep(uint32_t firstHost, uint32_t lastHost, uint32_t sourceIp)
    {
        int icmpSock = net::openIcmpSocket();
        int rawSocket = net::openRawSocket();
        uint16_t myId = getpid() & 0xFFFF;
        uint16_t seq = 0;
        for (uint32_t ip = firstHost; ip <= lastHost; ip++)
        {
            // std::printf("last ip : %u\n", lastHost);
            // utils::printIp(lastHost);
            // std::printf("\n");
            packets::IcmpEcho echo(myId, seq++);
            std::vector<uint8_t> icmp = echo.bytes();
            std::vector<uint8_t> packet = net::buildIpv4Header(ip,
                                                               sourceIp,
                                                               IPPROTO_ICMP,
                                                               icmp.size());
            packet.insert(packet.end(), icmp.begin(), icmp.end());
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(ip);
            ssize_t sent = sendto(rawSocket, packet.data(), packet.size(), 0,
                                  reinterpret_cast<sockaddr *>(&addr), sizeof addr);
            if (sent < 0)
                std::perror("sendto");
        }
        std::set<uint32_t> alive = receivePingReplies(icmpSock, 2000, myId);

        close(rawSocket);
        close(icmpSock);
        return alive;
    }
}