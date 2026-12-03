#include <chrono>
#include <cstdint>
#include <cstdio>
#include <set>
#include <stdexcept>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sys/socket.h>
#include <print>
#include <netdb.h>
#include <CLI/CLI.hpp>
#include "packets/icmp_echo.hpp"
#include "net/netfunctions.hpp"
#include "discovery/ping.hpp"
#include "discovery/ack.hpp"
#include "discovery/arp.hpp"
#include "utils/utils.hpp"
#include "scan/scan.hpp"

void printHex(const std::vector<uint8_t> &bytes)
{
    for (auto b : bytes)
        std::printf("%02x ", b);
    std::printf("\n");
}

int main(int argc, char **argv)
{
    // arguments
    // 1. create the CLI::App object
    CLI::App app{"Port Scanner"};
    // 2. declare the variables that will receive the values (target, method)
    std::string target;
    bool ping = false;
    bool arp = false;
    bool noDiscovery = false;
    std::vector<uint16_t> ackPorts;
    scan::ScanType scanType = scan::ScanType::None;
    std::string portSpec = "1-1024";

    app.add_option("target", target, "Target IPv4 or network (e.g. 192.168.0.0/24)")
        ->required();
    // host discovery
    app.add_flag("--ping", ping, "Host discovery with ICMP echo (like nmap -PE)");
    app.add_flag("--arp", arp, "Host discovery with ARP requests, local network only (like nmap -PR)");
    CLI::Option *ackOpt = app.add_option("--ack", ackPorts,
                                         "Host discovery with TCP ACK to the given ports (like nmap -PA), e.g. --ack=80,443")
                              ->delimiter(',')
                              ->check(CLI::Range(1, 65535));
    app.add_flag("--no-discovery", noDiscovery, "Skip host discovery and scan every target")
        ->excludes("--ping")
        ->excludes("--arp")
        ->excludes(ackOpt);
    // port scan
    app.add_option("-s,--scan", scanType,
                   "Port scan technique: syn (half-open, nmap -sS), "
                   "ack (firewall mapping, nmap -sA), fin (stealth FIN, nmap -sF)")
        ->transform(CLI::CheckedTransformer(scan::kScanTypeNames, CLI::ignore_case));
    app.add_option("-p,--ports", portSpec,
                   "Ports to scan: list and/or ranges, e.g. 22,80,443 or 10-1000; '-' scans all 65535 ports")
        ->capture_default_str();

    // 4. CLI11_PARSE(app, argc, argv);
    CLI11_PARSE(app, argc, argv);

    bool useDefault = !noDiscovery && !ping && !arp && ackPorts.empty();

    auto beginTime = std::chrono::steady_clock::now();
    try
    {
        std::vector<uint32_t> targetIps = net::getHostRangeTargetIp(target);
        uint32_t firstHost = targetIps[0];
        uint32_t lastHost = targetIps[1];
        uint64_t scanned = (uint64_t)lastHost - firstHost + 1;
        uint32_t srcIp = net::getSourceIp(firstHost);
        // Parse before sending any packet: a bad -p fails right away.
        std::set<uint16_t> ports;

        net::Interface iface = net::getInterfaceForIp(srcIp);
        uint32_t minhaRede = srcIp & iface.netmask;

        bool isLocal = (firstHost & iface.netmask) == minhaRede &&
                       (lastHost & iface.netmask) == minhaRede;

        if (useDefault)
        {
            if (isLocal)
            {
                arp = true;
            }
            else
            {
                ping = true;
            }
        }

        if (scanType != scan::ScanType::None)
        {
            ports = utils::parsePorts(portSpec);
        }

        std::set<uint32_t> hostsUp;

        if (noDiscovery)
        {
            // uint64_t: with uint32_t, ++ip after 255.255.255.255 wraps to 0 and never ends
            for (uint64_t ip = firstHost; ip <= lastHost; ++ip)
                hostsUp.insert(static_cast<uint32_t>(ip));
        }
        if (ping)
        {

            std::printf("Starting PING host discovery at %s\n", utils::nowToString().c_str());
            in_addr addr{};
            std::set<uint32_t> responsesIp = discovery::pingSweep(firstHost, lastHost, srcIp);
            hostsUp.insert(responsesIp.begin(), responsesIp.end());
            for (uint32_t ip : responsesIp)
            {
                addr.s_addr = htonl(ip);
                char str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &addr, str, sizeof str);
                std::printf("Host UP: %s\n", str);
            }
            std::printf("Scanned from ");
            utils::printIp(firstHost);
            std::printf(" to ");
            utils::printIp(lastHost);
            std::printf("\n");
            std::printf("%llu addresses scanned, %zu hosts up\n",
                        (unsigned long long)scanned, responsesIp.size());
        }
        if (arp)
        {
            std::printf("Starting ARP host discovery at %s\n", utils::nowToString().c_str());
            std::set<uint32_t> responsesIp = discovery::arpSweep(firstHost, lastHost, srcIp);
            hostsUp.insert(responsesIp.begin(), responsesIp.end());
            for (uint32_t ip : responsesIp)
            {
                std::printf("Host UP: ");
                utils::printIp(ip);
                std::printf("\n");
            }
            std::printf("Scanned from ");
            utils::printIp(firstHost);
            std::printf(" to ");
            utils::printIp(lastHost);
            std::printf("\n");
            std::printf("%llu addresses scanned, %zu hosts up\n",
                        (unsigned long long)scanned, responsesIp.size());
        }
        if (!ackPorts.empty())
        {
            std::printf("Starting ACK host discovery at %s\n", utils::nowToString().c_str());
            std::print("Ports for ACK scan: {}\n", ackPorts);
            std::set<uint32_t> responsesIp;
            for (uint16_t port : ackPorts)
            {
                std::set<uint32_t> responsesIpPerPort = discovery::ackSweep(firstHost, lastHost, srcIp, port);
                hostsUp.insert(responsesIpPerPort.begin(), responsesIpPerPort.end());
                responsesIp.insert(responsesIpPerPort.begin(), responsesIpPerPort.end());
            }
            for (uint32_t ip : responsesIp)
            {
                std::printf("Host UP: ");
                utils::printIp(ip);
                std::printf("\n");
            }
            std::printf("Scanned from ");
            utils::printIp(firstHost);
            std::printf(" to ");
            utils::printIp(lastHost);
            std::printf("\n");
            std::printf("%llu addresses scanned, %zu hosts up\n",
                        (unsigned long long)scanned, responsesIp.size());
        }
        if (scanType != scan::ScanType::None)
        {
            for (uint32_t ip : hostsUp)
            {
                scan::Result result;
                switch (scanType)
                {
                case scan::ScanType::Syn:
                    result = scan::synScan(ip, srcIp, ports);
                    break;
                // TODO Future scans
                // case scan::ScanType::Ack:
                //     result = scan::ackScan(ip, srcIp, ports);
                //     break;
                // case scan::ScanType::Fin:
                //     result = scan::finScan(ip, srcIp, ports);
                //     break;
                case scan::ScanType::None:
                    break;
                }
                size_t open = 0, closed = 0, filtered = 0;
                for (auto [port, state] : result)
                {
                    if (state == scan::PortState::Open)
                        ++open;
                    else if (state == scan::PortState::Closed)
                        ++closed;
                    else
                        ++filtered;
                }

                // if (open + closed == 0)
                //     continue; // no reply at all: no proof the host exists, skip it

                utils::printIp(ip);
                std::printf(":\n");
                std::printf("  PORT   STATE     SERVICE\n");
                for (auto [port, state] : result)
                {
                    servent *s = getservbyport(htons(port), "tcp");
                    const char *name = s ? s->s_name : "unknown";
                    // if (state == scan::PortState::Open)
                    //{
                    //     std::printf("  %u/tcp OPEN\n", port);
                    // }
                    // if (state == scan::PortState::Closed)
                    //{
                    //     std::printf("  %u/tcp CLOSED\n", port);
                    // }
                    switch (state)
                    {
                    case scan::PortState::Open:
                        std::printf("  %u/tcp OPEN      %s\n", port, name);
                        break;
                    case scan::PortState::Closed:
                        std::printf("  %u/tcp CLOSED    %s\n", port, name);
                        break;
                    case scan::PortState::Filtered:
                        std::printf("  %u/tcp FILTERED  %s\n", port, name);
                        break;
                    default:
                        std::printf("######FUCK######\nThis shoudl not happen\n");
                        break;
                    }
                }
                std::printf("  %zu open, %zu closed, %zu filtered\n", open, closed, filtered);
            }
        }
    }
    catch (const std::exception &e)
    {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    auto endTime = std::chrono::steady_clock::now();
    int executionTime = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - beginTime).count();
    std::printf("Scan finished in %.2f seconds\n", executionTime / 1000.0);
}
