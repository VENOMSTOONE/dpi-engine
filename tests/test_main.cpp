#include "tests/test_framework.hpp"

#include <iostream>
#include <string>

void run_phase1_tests(const std::string& samples_dir);
void run_phase2_tests(const std::string& samples_dir);
void run_phase3_tests(const std::string& samples_dir);
void run_phase4_tests(const std::string& samples_dir);

int main(int argc, char** argv) {
    std::string samples_dir = (argc > 1) ? argv[1] : "samples";

    run_phase1_tests(samples_dir);
    run_phase2_tests(samples_dir);
    run_phase3_tests(samples_dir);
    run_phase4_tests(samples_dir);

    std::cout << "Checks run: " << dpi_test::g_checks
              << ", Failures: " << dpi_test::g_failures << "\n";
    return dpi_test::g_failures == 0 ? 0 : 1;
}
