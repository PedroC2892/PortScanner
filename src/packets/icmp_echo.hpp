#pragma once
#include <cstdint>
#include <vector>

namespace packets
{
    class IcmpEcho
    {
    public:
        IcmpEcho(uint16_t id, uint16_t seq);
        std::vector<uint8_t> bytes() const;

    private:
        uint16_t id_;
        uint16_t seq_;
    };
}