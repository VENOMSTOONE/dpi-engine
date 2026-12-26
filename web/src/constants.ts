export const MAX_PCAP_BYTES = 20 * 1024 * 1024;

export const GITHUB_URL = 'https://github.com/VENOMSTOONE/dpi-engine';

export const DEFAULT_RULES_JSON = JSON.stringify(
  {
    app_rules: [
      { pattern: '*.video.example.com', app: 'Streaming' },
      { pattern: 'video.example.com', app: 'Streaming' },
      { pattern: '*.github.example', app: 'Code' },
      { pattern: '*.example.org', app: 'Docs' },
      { pattern: '*.tracker.example', app: 'Ads' },
      { pattern: '*.example.net', app: 'Messaging' },
      { pattern: '*.youtube.com', app: 'YouTube' },
      { pattern: '*.googlevideo.com', app: 'YouTube' },
      { pattern: '*.github.com', app: 'GitHub' },
      { pattern: '*.cloudflare.com', app: 'Cloudflare' },
      { pattern: '*.google.com', app: 'Google' },
    ],
    block_ips: ['203.0.113.99'],
    block_domains: ['*.tracker.example'],
    block_apps: [],
  },
  null,
  2
);

export interface BenchmarkRow {
  threads: number;
  medianMs: number;
  packetsPerSec: number;
  mbPerSec: number;
  speedup: string;
}

// Exact measured numbers from docs/BENCHMARKS.md (Release -O3, AMD Ryzen 5 5500U, 100k packets).
export const NATIVE_BENCHMARKS: BenchmarkRow[] = [
  { threads: 1, medianMs: 53.7, packetsPerSec: 1861590, mbPerSec: 273.3, speedup: '1.00x' },
  { threads: 2, medianMs: 199.9, packetsPerSec: 500332, mbPerSec: 73.4, speedup: '0.27x' },
  { threads: 4, medianMs: 186.5, packetsPerSec: 536333, mbPerSec: 78.7, speedup: '0.29x' },
  { threads: 8, medianMs: 186.9, packetsPerSec: 535109, mbPerSec: 78.6, speedup: '0.29x' },
];
