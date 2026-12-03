#include <charconv> // std::from_chars
#include <chrono>
#include <cstdint>
#include <ctime>
#include <iomanip> // std::put_time
#include <set>
#include <sstream> // std::ostringstream, std::stringstream
#include <stdexcept>
#include <string>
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
#include "utils.hpp"

namespace utils
{
    std::string nowToString()
    {
        std::time_t tt = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
        std::tm tm{};
        localtime_r(&tt, &tm); // hora local; usa gmtime_r(&tt, &tm) para UTC
        std::ostringstream oss;
        oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S %Z"); // %Z = fuso horário, ex: WET
        return oss.str();
    }

    // Converts "80" to 80. An empty string means "open end" and returns fallback.
    static int toPort(const std::string &s, int fallback)
    {
        if (s.empty())
            return fallback;
        int value = 0;
        auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
        if (ec != std::errc{} || ptr != s.data() + s.size() || value < 1 || value > 65535)
            throw std::invalid_argument("invalid port: " + s);
        return value;
    }

    std::set<uint16_t> parsePorts(const std::string &spec)
    {
        std::set<uint16_t> ports;
        std::stringstream ss(spec);
        std::string item;
        while (std::getline(ss, item, ','))
        {
            auto dash = item.find('-');
            int first = toPort(item.substr(0, dash), 1);
            int last = (dash == std::string::npos) ? first
                                                   : toPort(item.substr(dash + 1), 65535);
            if (item.empty() || first > last)
                throw std::invalid_argument("invalid port range: " + item);
            for (int p = first; p <= last; ++p) // int, not uint16_t: see below
                ports.insert(static_cast<uint16_t>(p));
        }
        return ports;
    }
    
    void printIp(uint32_t ip)
    {
        in_addr addr{};
        addr.s_addr = htonl(ip);
        char str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &addr, str, sizeof str);
        std::printf("%s", str);
    }

    uint16_t readU16(const uint8_t *p)
    {
        return (uint16_t)(p[0] << 8 | p[1]);
    }

    uint32_t readU32(const uint8_t *p)
    {
        return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
    }
}