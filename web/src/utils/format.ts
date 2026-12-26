export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatTcpFlags(mask: number): string {
  if (mask === 0) return '-';
  const names: string[] = [];
  if (mask & 0x01) names.push('FIN');
  if (mask & 0x02) names.push('SYN');
  if (mask & 0x04) names.push('RST');
  if (mask & 0x08) names.push('PSH');
  if (mask & 0x10) names.push('ACK');
  if (mask & 0x20) names.push('URG');
  return names.join(' ');
}

export function formatTimestamp(sec: number, subsec: number): string {
  const date = new Date(sec * 1000);
  const iso = Number.isNaN(date.getTime())
    ? String(sec)
    : date.toISOString().replace('T', ' ').replace('Z', '');
  return `${iso} (+${subsec}us)`;
}

export function formatDomainSource(src: string): string {
  switch (src) {
    case 'tls_sni':
      return 'TLS SNI';
    case 'http_host':
      return 'HTTP Host';
    case 'dns_query':
      return 'DNS Query';
    default:
      return 'None';
  }
}

export function downloadBlob(data: BlobPart, filename: string, mime: string): void {
  const blob = new Blob([data], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
