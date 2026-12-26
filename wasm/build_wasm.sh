#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/web/public/wasm"
mkdir -p "${OUT_DIR}"

emcc -std=c++17 -O2 -Wall -Wextra -Wpedantic \
  -I"${ROOT_DIR}" \
  "${ROOT_DIR}/engine/pcap_reader.cpp" \
  "${ROOT_DIR}/engine/pcap_writer.cpp" \
  "${ROOT_DIR}/engine/packet_parser.cpp" \
  "${ROOT_DIR}/engine/tls_parser.cpp" \
  "${ROOT_DIR}/engine/http_parser.cpp" \
  "${ROOT_DIR}/engine/dns_parser.cpp" \
  "${ROOT_DIR}/engine/flow_table.cpp" \
  "${ROOT_DIR}/engine/rules.cpp" \
  "${ROOT_DIR}/engine/report.cpp" \
  "${ROOT_DIR}/engine/analyzer.cpp" \
  "${ROOT_DIR}/wasm/dpi_wasm.cpp" \
  -s MODULARIZE=1 \
  -s EXPORT_NAME="createDpiModule" \
  -s ALLOW_MEMORY_GROWTH=1 \
  -s MAXIMUM_MEMORY=268435456 \
  -s ENVIRONMENT="web,worker" \
  -s EXPORTED_FUNCTIONS='["_malloc","_free","_dpi_analyze","_dpi_get_report_ptr","_dpi_get_report_len","_dpi_get_filtered_pcap_ptr","_dpi_get_filtered_pcap_len","_dpi_clear_results"]' \
  -s EXPORTED_RUNTIME_METHODS='["HEAPU8","UTF8ToString","stringToUTF8","lengthBytesUTF8"]' \
  -s NO_FILESYSTEM=1 \
  -o "${OUT_DIR}/dpi_engine.js"

echo "Built WASM artifacts in ${OUT_DIR}"
