# PortScanner

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-00599C.svg?logo=cplusplus)](https://en.cppreference.com/w/cpp/23)
[![CMake](https://img.shields.io/badge/build-CMake-064F8C.svg?logo=cmake)](https://cmake.org)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey.svg)](#requirements)

A network scanner for Linux written from scratch in modern C++, inspired by
[nmap](https://nmap.org). It builds its own ICMP, ARP and TCP packets on raw
sockets to discover live hosts and to scan TCP ports.

PortScanner is a learning project: the goal is to understand how host
discovery and port scanning work at the packet level, not to replace nmap.

## Features

- **Host discovery**
  - ICMP echo sweep (`--ping`, like `nmap -PE`)
  - ARP sweep on the local network (`--arp`, like `nmap -PR`)
  - TCP ACK probes to chosen ports (`--ack`, like `nmap -PA`)
  - Automatic choice when no method is given: ARP for targets on the local
    network, ICMP echo for remote targets
- **Port scanning**
  - TCP SYN half-open scan (`-s syn`, like `nmap -sS`)
  - Open, closed and filtered port states, with service names from
    `/etc/services`
- **Targets**: a single IPv4 address or a CIDR network such as `192.168.1.0/24`
  (prefix length from `/9` to `/32`)
- **Port lists**: single ports, ranges and combinations (`22,80,443`,
  `10-1000`), or `-` for all 65535 ports

## Requirements

- Linux
- A C++23 compiler (GCC 14 or newer, or Clang 19 with libc++)
- CMake 3.20 or newer
- [CLI11](https://github.com/CLIUtils/CLI11)
- Root privileges or the `CAP_NET_RAW` capability at run time

| Distribution    | Packages                               |
|-----------------|----------------------------------------|
| Debian / Ubuntu | `build-essential cmake libcli11-dev`   |
| Fedora          | `gcc-c++ cmake cli11-devel`            |
| Arch Linux      | `base-devel cmake cli11`               |

## Building

```sh
git clone https://github.com/PedroC2892/PortScanner.git
cd PortScanner
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

The binary is written to `build/pts`.

## Usage

PortScanner opens raw sockets, so it must run as root or with `CAP_NET_RAW`:

```sh
sudo ./build/pts <target> [options]

# Or grant the capability once and run as a normal user
sudo setcap cap_net_raw+ep ./build/pts
./build/pts <target> [options]
```

### Options

```
target                  Target IPv4 address or network (e.g. 192.168.0.0/24)
--ping                  Host discovery with ICMP echo
--arp                   Host discovery with ARP requests, local network only
--ack PORTS             Host discovery with TCP ACK to the given ports, e.g. --ack=80,443
--no-discovery          Skip host discovery and scan every target
-s, --scan TYPE         Port scan technique: syn
-p, --ports PORTS       Ports to scan (default: 1-1024)
-h, --help              Show help and exit
```

### Examples

Find the live hosts on the local network:

```sh
sudo ./build/pts 192.168.1.0/24
```

Scan the most common ports of one host:

```sh
sudo ./build/pts 192.168.1.10 -s syn -p 22,80,443
```

Scan every port, without host discovery:

```sh
sudo ./build/pts 192.168.1.10 --no-discovery -s syn -p -
```

## Project structure

```
src/
├── main.cpp          Command line parsing and scan orchestration
├── discovery/        Host discovery sweeps (ICMP echo, ARP, TCP ACK)
├── net/              Interface, source address and target range helpers
├── packets/          Packet builders and parsers (ICMP, ARP, TCP, SYN, ACK)
├── scan/             Port scanning techniques and port states
└── utils/            Port list parsing, time and address formatting
scripts/              Helpers to start and stop a Docker test target
```

## Roadmap

- [x] ICMP echo, ARP and TCP ACK host discovery
- [x] TCP SYN scan
- [ ] TCP ACK scan for firewall mapping (`nmap -sA`)
- [ ] TCP FIN scan (`nmap -sF`)

## Legal notice

Only scan networks and hosts that you own or have written permission to test.
Unauthorized scanning can be illegal and can trigger intrusion detection
systems.

## License

Released under the [MIT License](LICENSE).
