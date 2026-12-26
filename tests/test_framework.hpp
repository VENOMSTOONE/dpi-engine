#pragma once

#include <iostream>
#include <string>

namespace dpi_test {

inline int g_failures = 0;
inline int g_checks = 0;

inline void report_failure(const char* expr, const char* file, int line, const std::string& msg = "") {
    ++g_failures;
    std::cerr << "[FAIL] " << file << ":" << line << ": " << expr;
    if (!msg.empty()) {
        std::cerr << " (" << msg << ")";
    }
    std::cerr << "\n";
}

} // namespace dpi_test

#define DPI_CHECK(expr)                                                     \
    do {                                                                    \
        ++::dpi_test::g_checks;                                             \
        if (!(expr)) {                                                      \
            ::dpi_test::report_failure(#expr, __FILE__, __LINE__);          \
        }                                                                   \
    } while (0)

#define DPI_CHECK_EQ(actual, expected)                                      \
    do {                                                                    \
        ++::dpi_test::g_checks;                                             \
        const auto _a = (actual);                                           \
        const auto _e = (expected);                                         \
        if (!(_a == _e)) {                                                  \
            ::dpi_test::report_failure(#actual " == " #expected, __FILE__, __LINE__); \
        }                                                                   \
    } while (0)
