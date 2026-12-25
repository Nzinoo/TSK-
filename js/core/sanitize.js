// TSK Shared Security & Formatting Helpers
export function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function safeUrl(raw) {
  if (!raw) return '';
  try {
    const u = new URL(String(raw), window.location.href);
    return (u.protocol === 'https:' || u.protocol === 'http:') ? u.href : '';
  } catch {
    return '';
  }
}

export function maskPhone(phone) {
  const s = String(phone || '').trim();
  if (s.length < 4) return s ? '****' : '—';
  return `${s.slice(0, 4)}****${s.slice(-2)}`;
}

export function csvCell(value) {
  let s = String(value == null ? '' : value);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return `"${s.replace(/"/g, '""')}"`;
}

export function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString('en-KE', { year: 'numeric', month: 'short', day: 'numeric' });
}

export function statusBadge(status) {
  const st = String(status || '').toLowerCase();
  if (st === 'verified') return 'bg-emerald-50 text-emerald-700 border-emerald-200';
  if (st === 'pending_approval' || st === 'pending_email') return 'bg-amber-50 text-amber-700 border-amber-200';
  if (st === 'suspended' || st === 'rejected') return 'bg-rose-50 text-rose-700 border-rose-200';
  return 'bg-slate-100 text-slate-600 border-slate-200';
}
