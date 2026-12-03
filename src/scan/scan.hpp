#pragma once
#include <cstdint>
#include <map>
#include <set>
#include <string>

namespace scan
{
    enum class ScanType
    {
        None,
        Syn
        // Future
        // Ack,
        // Fin
    };
    enum class PortState
    {
        Open,
        Closed,
        Filtered,
        Unfiltered,
        OpenFiltered
    };
    using Result = std::map<uint16_t, PortState>;

    // Name typed by the user -> enum. Single place to register a new type.
    inline const std::map<std::string, ScanType> kScanTypeNames{
        {"syn", ScanType::Syn},
        //{"ack", ScanType::Ack},
        //{"fin", ScanType::Fin},
    };

    Result synScan(uint32_t dstIp, uint32_t srcIp, const std::set<uint16_t> &ports);
    static void receiveSynScanReplies(int tcpSock, int timeoutMs, uint16_t srcPort, uint32_t dstIp, uint32_t seq, Result &result);

    Result ackScan(uint32_t dstIp, uint32_t srcIp, const std::set<uint16_t> &ports);
    Result finScan(uint32_t dstIp, uint32_t srcIp, const std::set<uint16_t> &ports);
}