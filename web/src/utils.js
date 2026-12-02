export function formatBytes(bytes, decimals = 2) {
  const n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(k)), sizes.length - 1);
  return `${parseFloat((n / Math.pow(k, i)).toFixed(decimals))} ${sizes[i]}`;
}

export function formatSpeed(bytesPerSec) {
  return `${formatBytes(bytesPerSec, 1)}/s`;
}

const DURATION_UNITS = {
  zh: ['天', '小时', '分', '秒'],
  'zh-TW': ['天', '小時', '分', '秒'],
  ja: ['日', '時間', '分', '秒'],
  ko: ['일', '시간', '분', '초'],
  ru: ['д', 'ч', 'м', 'с'],
  fa: ['روز', 'ساعت', 'دقیقه', 'ثانیه'],
  tr: ['g', 'sa', 'dk', 'sn'],
  vi: ['ng', 'g', 'p', 's'],
  es: ['d', 'h', 'm', 's'],
  en: ['d', 'h', 'm', 's'],
};

export function formatDuration(totalSecs, localeOrIsZh = 'en') {
  const s = Math.max(0, Math.floor(Number(totalSecs || 0)));
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  const code =
    typeof localeOrIsZh === 'boolean'
      ? localeOrIsZh
        ? 'zh'
        : 'en'
      : String(localeOrIsZh || 'en');
  const [uD, uH, uM, uS] = DURATION_UNITS[code] || DURATION_UNITS.en;
  if (days > 0) return `${days}${uD} ${hours}${uH} ${mins}${uM}`;
  if (hours > 0) return `${hours}${uH} ${mins}${uM} ${secs}${uS}`;
  return `${mins}${uM} ${secs}${uS}`;
}

export function buildPanelRedirectUrl(info) {
  const scheme = info?.target_scheme || window.location.protocol.replace(':', '');
  const rawPort = info?.target_port != null && info?.target_port !== ''
    ? String(info.target_port)
    : window.location.port;
  const isDefaultPort =
    !rawPort ||
    (scheme === 'http' && rawPort === '80') ||
    (scheme === 'https' && rawPort === '443');
  const portPart = isDefaultPort ? '' : `:${rawPort}`;
  const bp = info?.target_base_path || window.__SHOES_BASE__ || '/';
  const suffix = bp === '/' ? '/' : `${bp.replace(/\/+$/, '')}/`;
  const host = window.location.hostname;
  const hostFmt = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  return `${scheme}://${hostFmt}${portPart}${suffix}`;
}

export function downloadTextFile(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  document.execCommand('copy');
  document.body.removeChild(ta);
}

export const PROTOCOL_COLORS = {
  vless: 'purple',
  vmess: 'geekblue',
  trojan: 'magenta',
  shadowsocks: 'cyan',
  hysteria2: 'volcano',
  tuic: 'gold',
  anytls: 'green',
  naiveproxy: 'lime',
  snell: 'orange',
  socks: 'blue',
  http: 'default',
  mixed: 'processing',
  portforward: 'geekblue',
  wireguard: 'orange',
};
