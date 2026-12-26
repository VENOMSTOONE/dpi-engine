#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>

namespace dpi {

// Canonical bidirectional 5-tuple key.
// Both directions (A->B and B->A) normalize to the exact same FlowKey
// so they always hash to the same worker thread and map to the same Flow.
struct FlowKey {
    uint32_t ip_a = 0;   // host byte order
    uint32_t ip_b = 0;   // host byte order
    uint16_t port_a = 0; // host byte order
    uint16_t port_b = 0; // host byte order
    uint8_t protocol = 0;

    bool operator==(const FlowKey& other) const {
        return ip_a == other.ip_a &&
               ip_b == other.ip_b &&
               port_a == other.port_a &&
               port_b == other.port_b &&
               protocol == other.protocol;
    }

    bool operator<(const FlowKey& other) const {
        if (protocol != other.protocol) return protocol < other.protocol;
        if (ip_a != other.ip_a) return ip_a < other.ip_a;
        if (port_a != other.port_a) return port_a < other.port_a;
        if (ip_b != other.ip_b) return ip_b < other.ip_b;
        return port_b < other.port_b;
    }

    // Creates a canonical FlowKey and sets is_forward=true if the packet goes
    // in the canonical (A->B) direction, false if it goes in reverse (B->A).
    static FlowKey make_canonical(uint32_t src_ip,
                                  uint16_t src_port,
                                  uint32_t dst_ip,
                                  uint16_t dst_port,
                                  uint8_t protocol,
                                  bool& is_forward) {
        FlowKey key;
        key.protocol = protocol;
        if (src_ip < dst_ip || (src_ip == dst_ip && src_port <= dst_port)) {
            key.ip_a = src_ip;
            key.port_a = src_port;
            key.ip_b = dst_ip;
            key.port_b = dst_port;
            is_forward = true;
        } else {
            key.ip_a = dst_ip;
            key.port_a = dst_port;
            key.ip_b = src_ip;
            key.port_b = src_port;
            is_forward = false;
        }
        return key;
    }
};

// Deterministic FNV-1a-style 64-bit hash for worker sharding and unordered_map.
// Must NOT depend on std::hash randomness or platform pointer size so worker
// assignment is reproducible.
struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const {
        uint64_t h = 14695981039346656037ULL;
        auto mix = [&h](uint64_t v) {
            h ^= v;
            h *= 1099511628211ULL;
        };
        mix(k.ip_a);
        mix(k.ip_b);
        mix(k.port_a);
        mix(k.port_b);
        mix(k.protocol);
        return static_cast<size_t>(h);
    }
};

inline uint64_t flow_key_shard_hash(const FlowKey& k) {
    uint64_t h = 14695981039346656037ULL;
    auto mix = [&h](uint64_t v) {
        h ^= v;
        h *= 1099511628211ULL;
    };
    mix(k.ip_a);
    mix(k.ip_b);
    mix(k.port_a);
    mix(k.port_b);
    mix(k.protocol);
    // Final avalanche
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

} // namespace dpi
