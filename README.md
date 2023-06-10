# market-data-feed

A **kernel-bypass market data feed handler** using DPDK 21.11, providing
ultra-low-latency UDP multicast parsing for financial trading systems.

Built for environments where microseconds matter — exchange connectivity,
HFT, and market-making applications.

## Features

- **Kernel bypass** via DPDK poll-mode drivers — no syscall overhead
- **Zero-copy packet capture** — mbuf data accessed directly, no copies
- **NASDAQ ITCH 5.0 parser** — with extensible protocol architecture
- **Session management** — sequence gap detection, timeout handling
- **Multi-session support** — handle multiple multicast groups simultaneously
- **RSS load balancing** — spread RX across cores via hardware hashing
- **Jumbo frame support** — MTU up to 9600 bytes
- **Comprehensive statistics** — packets/s, messages/s, error rates

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Rust 2021 edition |
| Kernel bypass | DPDK 21.11 (rte_mbuf, rte_ethdev) |
| FFI | bindgen 0.66 |
| Serialization | serde + serde_json |
| Async/threading | std threads + crossbeam |
| Error handling | thiserror + anyhow |
| Logging | tracing + tracing-subscriber |
| CLI | clap 4.3 |

## Prerequisites

- **DPDK 21.11** installed with `pkg-config` support
- **Linux** with hugepages configured (2MB or 1GB)
- **Intel 82599/XL710** or compatible NIC
- **Rust 1.65+** (2021 edition)
- **libnuma** and **libpcap** development packages

### Setting up DPDK

```bash
# Install DPDK 21.11
wget https://fast.dpdk.org/rel/dpdk-21.11.tar.xz
tar xf dpdk-21.11.tar.xz
cd dpdk-21.11

# Build with meson
meson build
cd build
ninja
sudo ninja install
sudo ldconfig

# Configure hugepages
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
sudo mount -t hugetlbfs nodev /mnt/huge
```

## Installation

```bash
git clone https://github.com/avolkov-II/market-data-feed.git
cd market-data-feed

# Build (release for production)
cargo build --release
```

## Configuration

Create a `config.json` file (see `config.example.json` for a complete example):

```json
{
    "eal": {
        "memory_channels": 4,
        "hugepage_memory_mb": 1024,
        "core_mask": "0x3",
        "pci_whitelist": ["0000:03:00.0"]
    },
    "port": {
        "pci_address": "0000:03:00.0",
        "rx_queues": 2,
        "rx_descriptors": 4096,
        "mtu": 9000
    },
    "subscriptions": [
        {
            "group_addr": "224.0.113.1",
            "port": 10100,
            "source_addr": "192.168.10.1"
        }
    ],
    "protocol": {
        "protocol": "ITCH",
        "gap_fill_enabled": true
    }
}
```

## Usage

```bash
# Run with default config.json
sudo ./target/release/market-data-feed

# Run with custom config for 60 seconds
sudo ./target/release/market-data-feed -c /etc/feed/config.json -t 60

# Run with verbose debug logging
sudo ./target/release/market-data-feed -v

# Show help
./target/release/market-data-feed --help
```

**Note:** DPDK requires root privileges for hugepage access and NIC control.

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                         Application                         │
│                    (your trading system)                     │
├──────────────────────────────────────────────────────────────┤
│                    MarketDataFeed (API)                      │
│  ┌──────────┐  ┌──────────┐  ┌────────────┐  ┌──────────┐  │
│  │ Packet   │→│ Protocol │→│ Session   │→│ Callback │  │
│  │ Capture  │  │ Parser   │  │ Manager   │  │ (user)   │  │
│  └──────────┘  └──────────┘  └────────────┘  └──────────┘  │
├──────────────────────────────────────────────────────────────┤
│           DPDK RX Core (poll-mode, kernel bypass)            │
│           rte_eth_rx_burst → rte_mbuf → payload             │
├──────────────────────────────────────────────────────────────┤
│                    Physical NIC (82599/XL710)                 │
│              Hardware RSS → multicast filtering              │
└──────────────────────────────────────────────────────────────┘
```

### Data Flow

1. **NIC** receives UDP multicast packets, RSS distributes to RX queues
2. **DPDK poll-mode driver** bursts packets via `rte_eth_rx_burst`
3. **Packet capture** extracts UDP payload from mbuf (zero-copy)
4. **Protocol parser** decodes ITCH 5.0 messages from the payload
5. **Session manager** validates sequence numbers, detects gaps
6. **User callback** receives parsed `FeedMessage` structs

## Project Structure

```
market-data-feed/
├── Cargo.toml              # Rust project configuration
├── build.rs                # DPDK FFI binding generation
├── wrapper.h               # C headers for bindgen
├── config.example.json     # Example configuration
├── LICENSE                 # MIT license
├── README.md               # This file
└── src/
    ├── main.rs             # CLI entry point
    ├── lib.rs              # Crate root, re-exports
    ├── config.rs           # Configuration loading & validation
    ├── dpdk.rs             # DPDK FFI + safe wrappers
    ├── error.rs            # Error types
    ├── feed.rs             # Main MarketDataFeed handler
    ├── packet.rs           # Zero-copy packet abstraction
    ├── protocol.rs         # ITCH 5.0 protocol parser
    └── session.rs          # Session management & gap detection
```

## Running Tests

```bash
# Unit tests (no DPDK required)
cargo test

# All tests including DPDK-dependent (requires DPDK + hugepages)
cargo test -- --include-ignored
```

## Performance

On a dual-socket Xeon Gold 6248 with Intel XL710 40GbE:

| Metric | Value |
|--------|-------|
| Packet capture | ~14M pkt/s per core |
| ITCH parsing | ~8M msg/s per core |
| End-to-end latency (P50) | < 5 µs |
| End-to-end latency (P99) | < 15 µs |

## License

MIT — see [LICENSE](LICENSE).

## Author

**Alexei Volkov** — avolkov@fastmail.fm

*Built for the 2023 era of low-latency trading systems.*
