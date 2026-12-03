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
#include "packets/ack.hpp"
#include "net/netfunctions.hpp"
#include "packets/tcp.hpp"

namespace discovery
{
    // acksweep and reception
    std::set<uint32_t> receiveAckReplies(int tcpSock, int timeoutMs, uint16_t srcPort)
    {
        std::set<uint32_t> alive;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

        while (true)
        {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
                break;
            int remainingMs = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            pollfd pfd{tcpSock, POLLIN, 0};
            int r = poll(&pfd, 1, remainingMs);
            if (r == 0)
                break;
            if (r < 0)
            {
                std::perror("poll");
                break;
            }
            uint8_t buf[1500];
            ssize_t n = recv(tcpSock, buf, sizeof buf, 0);
            if (n < 0)
                continue;
            if (n < 20)
                continue;
            int ihl = (buf[0] & 0x0F) * 4;
            if (ihl < 20 || n < ihl + 20)
                continue;

            uint8_t *tcp = buf + ihl;
            if ((tcp[13] & 0x04) == 0)
            {
                continue;
            }
            uint16_t rstDstPort = ((uint16_t)tcp[2] << 8) | tcp[3];
            if (rstDstPort != srcPort)
            {
                continue;
            }
            uint32_t rstSeq = ((uint32_t)tcp[4] << 24) |
                              ((uint32_t)tcp[5] << 16) |
                              ((uint32_t)tcp[6] << 8) |
                              (uint32_t)tcp[7];
            if (rstSeq != packets::kAckNumber)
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
    
    std::set<uint32_t> ackSweep(uint32_t firstHost, uint32_t lastHost, uint32_t srcIp, uint16_t dstPort)
    {
        int tcpSock = net::openTcpSocket();
        int rawSocket = net::openRawSocket();
        uint16_t seq = 0;
        uint16_t srcPort = 61000 + (getpid() % (65534 - 61000));
        packets::Ack ack;
        for (uint32_t ip = firstHost; ip <= lastHost; ip++)
        {
            std::vector<uint8_t> tcp = ack.bytes(srcPort, dstPort, seq, srcIp, ip);
            std::vector<uint8_t> packet = net::buildIpv4Header(ip,
                                                               srcIp,
                                                               IPPROTO_TCP,
                                                               tcp.size());
            packet.insert(packet.end(), tcp.begin(), tcp.end());
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(ip);
            ssize_t sent = sendto(rawSocket, packet.data(), packet.size(), 0,
                                  reinterpret_cast<sockaddr *>(&addr), sizeof addr);
            if (sent < 0)
                std::perror("sendto");
        }
        std::set<uint32_t> alive = receiveAckReplies(tcpSock, 2000, srcPort);
        close(rawSocket);
        close(tcpSock);
        return alive;
    }
}