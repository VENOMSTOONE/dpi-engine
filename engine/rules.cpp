#include "engine/rules.hpp"

#include "engine/packet_parser.hpp"

#include <cctype>
#include <fstream>
#include <sstream>

namespace dpi {

namespace {

std::string to_lower_copy(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::string trim_copy(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

// Tiny recursive-descent JSON reader supporting only the subset needed for rules files:
// objects, arrays, and strings (with standard escape handling).
class JsonMiniParser {
public:
    explicit JsonMiniParser(const std::string& text) : s_(text), pos_(0) {}

    void skip_ws() {
        while (pos_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
    }

    bool consume(char expected) {
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool peek(char& out) {
        skip_ws();
        if (pos_ >= s_.size()) {
            return false;
        }
        out = s_[pos_];
        return true;
    }

    bool parse_string(std::string& out, std::string& err) {
        skip_ws();
        if (pos_ >= s_.size() || s_[pos_] != '"') {
            err = "expected string literal at offset " + std::to_string(pos_);
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') {
                return true;
            }
            if (c == '\\') {
                if (pos_ >= s_.size()) {
                    err = "unterminated escape sequence";
                    return false;
                }
                char esc = s_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    default:
                        err = "unsupported escape sequence in rules JSON";
                        return false;
                }
            } else {
                out.push_back(c);
            }
        }
        err = "unterminated string literal";
        return false;
    }

    bool parse_string_array(std::vector<std::string>& out, std::string& err) {
        out.clear();
        if (!consume('[')) {
            err = "expected '[' at offset " + std::to_string(pos_);
            return false;
        }
        char ch = 0;
        if (peek(ch) && ch == ']') {
            ++pos_;
            return true;
        }
        while (true) {
            std::string val;
            if (!parse_string(val, err)) {
                return false;
            }
            out.push_back(std::move(val));
            if (consume(',')) {
                continue;
            }
            if (consume(']')) {
                return true;
            }
            err = "expected ',' or ']' in array at offset " + std::to_string(pos_);
            return false;
        }
    }

    bool parse_app_rules_array(RuleSet& rules, std::string& err) {
        if (!consume('[')) {
            err = "expected '[' for app_rules at offset " + std::to_string(pos_);
            return false;
        }
        char ch = 0;
        if (peek(ch) && ch == ']') {
            ++pos_;
            return true;
        }
        while (true) {
            if (!consume('{')) {
                err = "expected '{' in app_rules entry at offset " + std::to_string(pos_);
                return false;
            }
            std::string pattern;
            std::string app;
            if (peek(ch) && ch == '}') {
                ++pos_;
            } else {
                while (true) {
                    std::string key;
                    if (!parse_string(key, err)) {
                        return false;
                    }
                    if (!consume(':')) {
                        err = "expected ':' after key '" + key + "'";
                        return false;
                    }
                    std::string val;
                    if (!parse_string(val, err)) {
                        return false;
                    }
                    if (key == "pattern") {
                        pattern = std::move(val);
                    } else if (key == "app") {
                        app = std::move(val);
                    } else {
                        err = "unknown field '" + key + "' in app_rules entry";
                        return false;
                    }
                    if (consume(',')) {
                        continue;
                    }
                    if (consume('}')) {
                        break;
                    }
                    err = "expected ',' or '}' in app_rules entry";
                    return false;
                }
            }
            if (pattern.empty() || app.empty()) {
                err = "app_rules entry requires non-empty 'pattern' and 'app'";
                return false;
            }
            rules.add_app_rule(pattern, app);

            if (consume(',')) {
                continue;
            }
            if (consume(']')) {
                return true;
            }
            err = "expected ',' or ']' in app_rules array";
            return false;
        }
    }

    bool at_end() {
        skip_ws();
        return pos_ >= s_.size();
    }

private:
    const std::string& s_;
    size_t pos_;
};

} // namespace

void RuleSet::clear() {
    app_rules_.clear();
    block_ips_.clear();
    block_domains_.clear();
    block_apps_lower_.clear();
}

void RuleSet::add_app_rule(const std::string& pattern, const std::string& app) {
    std::string pat = to_lower_copy(trim_copy(pattern));
    while (!pat.empty() && pat.back() == '.') {
        pat.pop_back();
    }
    if (!pat.empty() && !app.empty()) {
        app_rules_.push_back(DomainAppRule{std::move(pat), trim_copy(app)});
    }
}

void RuleSet::add_block_ip(uint32_t ip_host_order) {
    block_ips_.insert(ip_host_order);
}

void RuleSet::add_block_domain(const std::string& pattern) {
    std::string pat = to_lower_copy(trim_copy(pattern));
    while (!pat.empty() && pat.back() == '.') {
        pat.pop_back();
    }
    if (!pat.empty()) {
        block_domains_.push_back(std::move(pat));
    }
}

void RuleSet::add_block_app(const std::string& app) {
    std::string a = to_lower_copy(trim_copy(app));
    if (!a.empty()) {
        block_apps_lower_.insert(std::move(a));
    }
}

bool RuleSet::load_file(const std::string& path, std::string& error_out) {
    std::ifstream f(path);
    if (!f.is_open()) {
        error_out = "failed to open rules file: " + path;
        return false;
    }
    std::ostringstream ss;
    ss << f.rdbuf();
    return load_json(ss.str(), error_out);
}

bool RuleSet::load_json(const std::string& json_text, std::string& error_out) {
    error_out.clear();
    RuleSet parsed;
    JsonMiniParser p(json_text);

    if (!p.consume('{')) {
        error_out = "rules JSON must start with '{'";
        return false;
    }

    char ch = 0;
    if (p.peek(ch) && ch == '}') {
        p.consume('}');
        if (!p.at_end()) {
            error_out = "unexpected trailing characters after '}'";
            return false;
        }
        *this = std::move(parsed);
        return true;
    }

    while (true) {
        std::string key;
        if (!p.parse_string(key, error_out)) {
            return false;
        }
        if (!p.consume(':')) {
            error_out = "expected ':' after key '" + key + "'";
            return false;
        }

        if (key == "app_rules") {
            if (!p.parse_app_rules_array(parsed, error_out)) {
                return false;
            }
        } else if (key == "block_ips") {
            std::vector<std::string> ips;
            if (!p.parse_string_array(ips, error_out)) {
                return false;
            }
            for (const std::string& ip_str : ips) {
                uint32_t ip_val = 0;
                if (!parse_ipv4_string(trim_copy(ip_str), ip_val)) {
                    error_out = "invalid IPv4 address in block_ips: '" + ip_str + "'";
                    return false;
                }
                parsed.add_block_ip(ip_val);
            }
        } else if (key == "block_domains") {
            std::vector<std::string> domains;
            if (!p.parse_string_array(domains, error_out)) {
                return false;
            }
            for (const std::string& d : domains) {
                parsed.add_block_domain(d);
            }
        } else if (key == "block_apps") {
            std::vector<std::string> apps;
            if (!p.parse_string_array(apps, error_out)) {
                return false;
            }
            for (const std::string& a : apps) {
                parsed.add_block_app(a);
            }
        } else {
            error_out = "unknown top-level key in rules JSON: '" + key + "'";
            return false;
        }

        if (p.consume(',')) {
            continue;
        }
        if (p.consume('}')) {
            break;
        }
        error_out = "expected ',' or '}' in rules JSON";
        return false;
    }

    if (!p.at_end()) {
        error_out = "unexpected trailing characters in rules JSON";
        return false;
    }

    *this = std::move(parsed);
    return true;
}

bool RuleSet::domain_matches(const std::string& domain, const std::string& pattern) {
    if (domain.empty() || pattern.empty()) {
        return false;
    }
    const std::string d = to_lower_copy(domain);
    const std::string p = to_lower_copy(pattern);

    if (p.size() >= 2 && p[0] == '*' && p[1] == '.') {
        const std::string suffix = p.substr(2);
        if (d == suffix) {
            return true;
        }
        if (d.size() > suffix.size() + 1) {
            const size_t pos = d.size() - suffix.size();
            return d[pos - 1] == '.' && d.compare(pos, suffix.size(), suffix) == 0;
        }
        return false;
    }

    return d == p;
}

std::string RuleSet::classify_domain(const std::string& domain) const {
    if (domain.empty()) {
        return "Unknown";
    }
    for (const auto& rule : app_rules_) {
        if (domain_matches(domain, rule.pattern)) {
            return rule.app;
        }
    }
    return "Unknown";
}

BlockDecision RuleSet::evaluate(const Flow& flow) const {
    if (block_ips_.count(flow.client_ip) > 0) {
        return BlockDecision{true, "blocked_ip:" + ipv4_to_string(flow.client_ip)};
    }
    if (block_ips_.count(flow.server_ip) > 0) {
        return BlockDecision{true, "blocked_ip:" + ipv4_to_string(flow.server_ip)};
    }
    if (!flow.domain.empty()) {
        for (const auto& pat : block_domains_) {
            if (domain_matches(flow.domain, pat)) {
                return BlockDecision{true, "blocked_domain:" + pat};
            }
        }
    }
    if (!flow.app.empty() && block_apps_lower_.count(to_lower_copy(flow.app)) > 0) {
        return BlockDecision{true, "blocked_app:" + flow.app};
    }
    return BlockDecision{false, ""};
}

} // namespace dpi
