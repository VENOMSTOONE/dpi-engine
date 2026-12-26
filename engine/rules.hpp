#pragma once

#include "engine/flow_table.hpp"

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

namespace dpi {

struct DomainAppRule {
    std::string pattern; // lowercase exact or wildcard suffix (e.g. "*.example.com")
    std::string app;
};

struct BlockDecision {
    bool blocked = false;
    std::string reason; // e.g. "blocked_ip:203.0.113.99"
};

class RuleSet {
public:
    // Loads rules from JSON text. Returns false with error_out populated on invalid syntax.
    bool load_json(const std::string& json_text, std::string& error_out);

    // Loads rules from a file path.
    bool load_file(const std::string& path, std::string& error_out);

    void clear();

    void add_app_rule(const std::string& pattern, const std::string& app);
    void add_block_ip(uint32_t ip_host_order);
    void add_block_domain(const std::string& pattern);
    void add_block_app(const std::string& app);

    // Returns application name for domain, or "Unknown" if no rule matches.
    std::string classify_domain(const std::string& domain) const;

    // Evaluates IP, domain, and application block rules against a flow.
    BlockDecision evaluate(const Flow& flow) const;

    // Helper: matches exact or wildcard suffix ("*.example.com" matches sub.example.com and example.com).
    static bool domain_matches(const std::string& domain, const std::string& pattern);

    size_t app_rule_count() const { return app_rules_.size(); }
    size_t block_ip_count() const { return block_ips_.size(); }
    size_t block_domain_count() const { return block_domains_.size(); }
    size_t block_app_count() const { return block_apps_lower_.size(); }

private:
    std::vector<DomainAppRule> app_rules_;
    std::unordered_set<uint32_t> block_ips_;
    std::vector<std::string> block_domains_;
    std::unordered_set<std::string> block_apps_lower_;
};

} // namespace dpi
