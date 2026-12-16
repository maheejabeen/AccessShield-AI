export function fmtDate(v) {
  if (!v) return '—';
  const d = new Date(v);
  return d.toLocaleString(undefined, { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function fmtRelative(v) {
  if (!v) return '—';
  const s = Math.round((Date.now() - new Date(v).getTime()) / 1000);
  if (s < 60) return `${Math.max(s, 0)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export const pretty = (s) => (s || '').toString().replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase());

export const SEVERITY_COLORS = {
  LOW: '#38bdf8',
  MEDIUM: '#f5b544',
  HIGH: '#f97316',
  CRITICAL: '#ef4444',
};

/** Downloads a file from an authenticated endpoint. */
export async function downloadFile(apiFn, path, filename) {
  const res = await apiFn(path, { raw: true });
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
