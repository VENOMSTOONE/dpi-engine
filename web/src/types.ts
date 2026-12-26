export interface AppTrafficStat {
  app: string;
  flows: number;
  packets: number;
  bytes: number;
  blocked_flows: number;
}

export interface FlowRecord {
  client_ip: string;
  client_port: number;
  server_ip: string;
  server_port: number;
  protocol: string;
  domain: string;
  domain_source: 'none' | 'tls_sni' | 'http_host' | 'dns_query';
  app: string;
  packets_fwd: number;
  bytes_fwd: number;
  packets_rev: number;
  bytes_rev: number;
  total_packets: number;
  total_bytes: number;
  tcp_flags: number;
  first_ts_sec: number;
  first_ts_subsec: number;
  last_ts_sec: number;
  last_ts_subsec: number;
  blocked: boolean;
  block_reason: string;
}

export interface AnalysisSummary {
  total_packets: number;
  parsed_packets: number;
  malformed_packets: number;
  unsupported_packets: number;
  allowed_packets: number;
  blocked_packets: number;
  total_bytes: number;
  allowed_bytes: number;
  blocked_bytes: number;
  total_flows: number;
  blocked_flows: number;
  threads: number;
  truncated: boolean;
}

export interface AnalysisReport {
  mode: 'offline';
  ok: boolean;
  error?: string;
  summary: AnalysisSummary;
  apps: AppTrafficStat[];
  flows: FlowRecord[];
}

export interface WorkerRequest {
  id: number;
  pcapBytes: Uint8Array;
  rulesJson: string;
}

export interface WorkerResponse {
  id: number;
  ok: boolean;
  reportJson: string;
  filteredPcap: Uint8Array | null;
  error?: string;
}
