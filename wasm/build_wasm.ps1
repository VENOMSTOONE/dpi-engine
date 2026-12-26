$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RootDir "web\public\wasm"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$emcc = Get-Command emcc -ErrorAction SilentlyContinue
if (-not $emcc) {
    throw "emcc not found on PATH. Install Emscripten (emsdk) and activate emsdk_env.bat first."
}

& emcc -std=c++17 -O2 -Wall -Wextra -Wpedantic `
  "-I$RootDir" `
  "$RootDir\engine\pcap_reader.cpp" `
  "$RootDir\engine\pcap_writer.cpp" `
  "$RootDir\engine\packet_parser.cpp" `
  "$RootDir\engine\tls_parser.cpp" `
  "$RootDir\engine\http_parser.cpp" `
  "$RootDir\engine\dns_parser.cpp" `
  "$RootDir\engine\flow_table.cpp" `
  "$RootDir\engine\rules.cpp" `
  "$RootDir\engine\report.cpp" `
  "$RootDir\engine\analyzer.cpp" `
  "$RootDir\wasm\dpi_wasm.cpp" `
  -s MODULARIZE=1 `
  -s EXPORT_NAME=createDpiModule `
  -s ALLOW_MEMORY_GROWTH=1 `
  -s MAXIMUM_MEMORY=268435456 `
  -s ENVIRONMENT=web,worker `
  -s "EXPORTED_FUNCTIONS=['_malloc','_free','_dpi_analyze','_dpi_get_report_ptr','_dpi_get_report_len','_dpi_get_filtered_pcap_ptr','_dpi_get_filtered_pcap_len','_dpi_clear_results']" `
  -s "EXPORTED_RUNTIME_METHODS=['HEAPU8','UTF8ToString','stringToUTF8','lengthBytesUTF8']" `
  -s NO_FILESYSTEM=1 `
  -o "$OutDir\dpi_engine.js"

if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Write-Host "Built WASM artifacts in $OutDir"
