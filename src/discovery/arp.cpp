#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <set>
#include <stdexcept>
#include <vector>
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include "arp.hpp"
#include "net/netfunctions.hpp"
#include "packets/arp.hpp"
#include "utils/utils.hpp"

namespace discovery
{
    static std::set<uint32_t> receiveArpReplies(int arpSock, int timeoutMs, uint32_t myIp,
                                                uint32_t firstHost, uint32_t lastHost)
    {
        std::set<uint32_t> alive;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        while (true)
        {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
                break;
            int remainingMs = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            pollfd pfd{arpSock, POLLIN, 0};
            int r = poll(&pfd, 1, remainingMs);
            if (r == 0)
                break;
            if (r < 0)
            {
                std::perror("poll");
                break;
            }
            // SOCK_DGRAM: buf starts at the ARP header, no Ethernet header
            uint8_t buf[1500];
            ssize_t n = recv(arpSock, buf, sizeof buf, 0);
            if (n < 28)
                continue; // does not fit an ARP packet
            if (utils::readU16(buf + 6) != 2)
                continue; // operation: only replies
            if (utils::readU32(buf + 24) != myIp)
                continue; // target IP: the reply must be for us
            uint32_t senderIp = utils::readU32(buf + 14);
            if (senderIp < firstHost || senderIp > lastHost)
                continue; // not a host we asked about
            alive.insert(senderIp);
        }
        return alive;
    }

    std::set<uint32_t> arpSweep(uint32_t firstHost, uint32_t lastHost, uint32_t srcIp)
    {
        net::Interface iface = net::getInterfaceForIp(srcIp);
        int arpSock = net::openArpSocket();

        // bind: only send/receive on the interface that owns srcIp
        sockaddr_ll local{};
        local.sll_family = AF_PACKET;
        local.sll_protocol = htons(ETH_P_ARP);
        local.sll_ifindex = iface.index;
        if (bind(arpSock, reinterpret_cast<sockaddr *>(&local), sizeof local) < 0)
        {
            close(arpSock);
            throw std::runtime_error(std::string("bind arp: ") + strerror(errno));
        }

        // destination of the Ethernet frame: broadcast (the kernel writes this header)
        sockaddr_ll dst = local;
        dst.sll_halen = 6;
        std::memset(dst.sll_addr, 0xff, 6);

        packets::Arp arp;
        for (uint32_t ip = firstHost; ip <= lastHost; ip++)
        {
            std::vector<uint8_t> packet = arp.bytes(iface.mac, srcIp, ip);
            if (sendto(arpSock, packet.data(), packet.size(), 0,
                       reinterpret_cast<sockaddr *>(&dst), sizeof dst) < 0)
                std::perror("sendto");
        }
        std::set<uint32_t> alive = receiveArpReplies(arpSock, 2000, srcIp, firstHost, lastHost);
        close(arpSock);
        return alive;
    }
}
