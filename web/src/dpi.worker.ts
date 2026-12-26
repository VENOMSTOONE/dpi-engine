import type { WorkerRequest, WorkerResponse } from './types';

interface DpiWasmModule {
  HEAPU8: Uint8Array;
  _malloc(size: number): number;
  _free(ptr: number): void;
  _dpi_analyze(pcapPtr: number, pcapLen: number, rulesPtr: number, rulesLen: number): number;
  _dpi_get_report_ptr(): number;
  _dpi_get_report_len(): number;
  _dpi_get_filtered_pcap_ptr(): number;
  _dpi_get_filtered_pcap_len(): number;
  _dpi_clear_results(): void;
  UTF8ToString(ptr: number, maxBytesToRead?: number): string;
  stringToUTF8(str: string, outPtr: number, maxBytesToWrite: number): void;
  lengthBytesUTF8(str: string): number;
}

declare global {
  interface WorkerGlobalScope {
    createDpiModule?: (opts?: { locateFile?: (path: string) => string }) => Promise<DpiWasmModule>;
  }
}

let modulePromise: Promise<DpiWasmModule> | null = null;

async function getModule(): Promise<DpiWasmModule> {
  if (modulePromise) {
    return modulePromise;
  }

  modulePromise = (async () => {
    // Load the Emscripten classic JS glue relative to the app base path.
    const wasmDir = new URL(/* @vite-ignore */ '../wasm/', import.meta.url).href;
    const jsUrl = `${wasmDir}dpi_engine.js`;

    const resp = await fetch(jsUrl);
    if (!resp.ok) {
      throw new Error(
        `WebAssembly engine not found at ${jsUrl} (HTTP ${resp.status}). Build it with wasm/build_wasm.sh or wasm/build_wasm.ps1.`
      );
    }

    const code = await resp.text();
    const factory = new Function(`${code}\nreturn createDpiModule;`)() as (opts?: {
      locateFile?: (path: string) => string;
    }) => Promise<DpiWasmModule>;

    return factory({
      locateFile: (file: string) => `${wasmDir}${file}`,
    });
  })();

  try {
    return await modulePromise;
  } catch (err) {
    modulePromise = null;
    throw err;
  }
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const { id, pcapBytes, rulesJson } = event.data;

  try {
    const mod = await getModule();

    const pcapPtr = mod._malloc(pcapBytes.byteLength);
    if (!pcapPtr) {
      throw new Error('Failed to allocate WASM memory for PCAP buffer.');
    }

    const rulesLen = mod.lengthBytesUTF8(rulesJson);
    const rulesPtr = mod._malloc(rulesLen + 1);
    if (!rulesPtr) {
      mod._free(pcapPtr);
      throw new Error('Failed to allocate WASM memory for rules JSON.');
    }

    try {
      mod.HEAPU8.set(pcapBytes, pcapPtr);
      mod.stringToUTF8(rulesJson, rulesPtr, rulesLen + 1);

      const okCode = mod._dpi_analyze(pcapPtr, pcapBytes.byteLength, rulesPtr, rulesLen);
      const reportPtr = mod._dpi_get_report_ptr();
      const reportLen = mod._dpi_get_report_len();
      const reportJson = reportPtr && reportLen > 0 ? mod.UTF8ToString(reportPtr, reportLen) : '';

      let filteredPcap: Uint8Array | null = null;
      if (okCode === 1) {
        const outPtr = mod._dpi_get_filtered_pcap_ptr();
        const outLen = mod._dpi_get_filtered_pcap_len();
        if (outPtr && outLen > 0) {
          // Copy out of WASM heap before clearing internal buffers.
          filteredPcap = mod.HEAPU8.slice(outPtr, outPtr + outLen);
        }
      }

      mod._dpi_clear_results();

      const msg: WorkerResponse = {
        id,
        ok: okCode === 1,
        reportJson,
        filteredPcap,
      };
      if (filteredPcap) {
        self.postMessage(msg, { transfer: [filteredPcap.buffer] });
      } else {
        self.postMessage(msg);
      }
    } finally {
      mod._free(pcapPtr);
      mod._free(rulesPtr);
    }
  } catch (err) {
    const msg: WorkerResponse = {
      id,
      ok: false,
      reportJson: '',
      filteredPcap: null,
      error: err instanceof Error ? err.message : String(err),
    };
    self.postMessage(msg);
  }
};
