export function formatTime(timestamp?: string): string {
  if (!timestamp) return '';
  const date = new Date(timestamp);
  if (isNaN(date.getTime())) return '';
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

export function formatDate(timestamp?: string): string {
  if (!timestamp) return '';
  const date = new Date(timestamp);
  if (isNaN(date.getTime())) return '';
  return date.toLocaleDateString([], { day: '2-digit', month: 'short', year: 'numeric' });
}

export function formatDateTime(timestamp?: string): string {
  if (!timestamp) return '';
  const date = new Date(timestamp);
  if (isNaN(date.getTime())) return '';
  return `${formatDate(timestamp)} • ${formatTime(timestamp)}`;
}

export function formatFileSize(bytes?: number): string {
  if (!bytes || bytes === 0) return '';
  const units = ['B', 'KB', 'MB', 'GB'];
  let size = bytes;
  let unitIndex = 0;
  while (size >= 1024 && unitIndex < units.length - 1) {
    size /= 1024;
    unitIndex++;
  }
  return `${size.toFixed(1)} ${units[unitIndex]}`;
}

export function getInitials(name: string): string {
  if (!name) return '?';
  const parts = name.trim().split(/\s+/);
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[1][0]).toUpperCase();
}

export function isValidUserId(id: string): boolean {
  return id.trim().length >= 2;
}

export function getRiskColor(risk?: string): string {
  switch ((risk || '').toUpperCase()) {
    case 'LOW': return 'text-emerald-400';
    case 'MEDIUM': return 'text-amber-400';
    case 'HIGH': return 'text-orange-400';
    case 'CRITICAL': return 'text-red-400';
    default: return 'text-gray-400';
  }
}

export function getRiskBgColor(risk?: string): string {
  switch ((risk || '').toUpperCase()) {
    case 'LOW': return 'bg-emerald-500/10 border-emerald-500/30';
    case 'MEDIUM': return 'bg-amber-500/10 border-amber-500/30';
    case 'HIGH': return 'bg-orange-500/10 border-orange-500/30';
    case 'CRITICAL': return 'bg-red-500/10 border-red-500/30';
    default: return 'bg-gray-500/10 border-gray-500/30';
  }
}

export function isThreatCategory(category?: string): boolean {
  if (!category) return false;
  const normalized = category.trim().toLowerCase();
  const safe = ['no threat detected', 'safe', 'benign', 'none'];
  const unavailable = [
    'unknown',
    'unavailable',
    'not available',
    'not analyzed',
    'not assessed',
    'analysis failed',
    'analysis incomplete',
    'error',
  ];
  return Boolean(normalized) && !safe.includes(normalized) && !unavailable.includes(normalized);
}
