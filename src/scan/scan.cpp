#include <chrono>
#include <cstdint>
#include <cstdio>
#include <random>
#include <set>
#include <vector>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include "scan.hpp"
#include "net/netfunctions.hpp"
#include "packets/tcp.hpp"
#include "utils/utils.hpp"

namespace scan
{
    using utils::readU16;
    using utils::readU32;

    static void receiveSynScanReplies(int tcpSock, int timeoutMs, uint16_t srcPort, uint32_t dstIp, uint32_t seq, Result &result)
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
            if (n < 20)
                continue;
            int ihl = (buf[0] & 0x0F) * 4;
            if (ihl < 20 || n < ihl + 20)
                continue;

            if (readU32(buf + 12) != dstIp) // IP source: is it our target?
                continue;
            const uint8_t *tcp = buf + ihl;
            if (readU16(tcp + 2) != srcPort) // TCP dst port: is it for us?
                continue;
            if (readU32(tcp + 8) != seq + 1) // ack number: does it answer our SYN?
                continue;
            auto it = result.find(readU16(tcp)); // TCP src port = port we probed
            if (it == result.end())
                continue;
            uint8_t flags = tcp[13];
            if ((flags & (packets::kTcpSyn | packets::kTcpAck)) == (packets::kTcpSyn | packets::kTcpAck))
                it->second = PortState::Open;
            else if (flags & packets::kTcpRst)
                it->second = PortState::Closed;
        }
    }

    Result synScan(uint32_t dstIp, uint32_t srcIp, const std::set<uint16_t> &ports)
    {
        int tcpSock = net::openTcpSocket();
        int rawSocket = net::openRawSocket();
        uint16_t srcPort = 61000 + (getpid() % (65534 - 61000));
        uint16_t seq = std::random_device{}();

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(dstIp);

        Result result;
        for (uint16_t port : ports)
        {
            result[port] = PortState::Filtered; // stays Filtered if nothing comes back
            std::vector<uint8_t> tcp = packets::tcpSegment(srcPort, port, seq, 0,
                                                           packets::kTcpSyn, srcIp, dstIp);
            std::vector<uint8_t> packet = net::buildIpv4Header(dstIp, srcIp, IPPROTO_TCP, tcp.size());
            packet.insert(packet.end(), tcp.begin(), tcp.end());
            if (sendto(rawSocket, packet.data(), packet.size(), 0,
                       reinterpret_cast<sockaddr *>(&addr), sizeof addr) < 0)
                std::perror("sendto");
        }
        receiveSynScanReplies(tcpSock, 2000, srcPort, dstIp, seq, result);
        close(rawSocket);
        close(tcpSock);
        return result;
    }
    // TODO future scans
    // Result finScan(uint32_t dstIp, uint32_t srcIp, const std::set<uint16_t> &ports);
    // Result ackScan(uint32_t dstIp, uint32_t srcIp,stre const std::set<uint16_t> &ports);
}