/**
 * Cloudflare / Edge 兼容版 SSRF 校验工具
 * 保留协议、黑名单主机名、字面量 IPv4/IPv6（含 IPv4-mapped）校验；
 * 移除 Node 专属的 net.BlockList / node:dns / undici 连接器，避免 ALPNProtocols 报错。
 */

export type UpstreamVerdict = { ok: true } | { ok: false; reason: string };

export interface SSRFProtectionContext {
  active: boolean;
  allowPrivate?: boolean;
}

function stripBrackets(host: string): string {
  return host.trim().replace(/^\[+|\]+$/g, '');
}

function parseIPv4(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => {
    if (!/^\d{1,3}$/.test(p)) return NaN;
    const n = Number(p);
    return n >= 0 && n <= 255 ? n : NaN;
  });
  return nums.some(Number.isNaN) ? null : nums;
}

function ipv4ToInt(parts: number[]): number {
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function matchIPv4Cidr(ipInt: number, cidrBase: string, prefix: number): boolean {
  const baseParts = parseIPv4(cidrBase);
  if (!baseParts) return false;
  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  return (ipInt & mask) === (ipv4ToInt(baseParts) & mask);
}

function toIPv4FromMappedIPv6(ip: string): string | null {
  const v = ip.replace(/^0:0:0:0:0:/i, '::');
  const dotted = /^::(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(v);
  if (dotted) return dotted[1];
  const hex = /^::(?:ffff:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(v);
  if (!hex) return null;
  const n = (((parseInt(hex[1], 16) << 16) | parseInt(hex[2], 16)) >>> 0);
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

function isBlockedIPv4(ip: string): boolean {
  const parts = parseIPv4(ip);
  if (!parts) return false;
  const ipInt = ipv4ToInt(parts);
  const cidrs: Array<[string, number]> = [
    ['0.0.0.0', 8],
    ['10.0.0.0', 8],
    ['100.64.0.0', 10],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['172.16.0.0', 12],
    ['192.0.0.0', 24],
    ['192.168.0.0', 16],
    ['198.18.0.0', 15],
    ['224.0.0.0', 4],
    ['240.0.0.0', 4],
  ];
  return cidrs.some(([base, prefix]) => matchIPv4Cidr(ipInt, base, prefix));
}

function isBlockedIPv6(ip: string): boolean {
  let normalized = ip.toLowerCase();
  try {
    normalized = stripBrackets(new URL(`http://[${ip}]/`).hostname).toLowerCase();
  } catch {
    // 保持原字符串兜底判断
  }
  const mapped = toIPv4FromMappedIPv6(normalized);
  if (mapped) return isBlockedIPv4(mapped);

  if (normalized === '::' || normalized === '::1') return true;
  if (/^f[cd][0-9a-f]{2}:/.test(normalized)) return true; // fc00::/7
  if (/^fe[89ab][0-9a-f]:/.test(normalized)) return true; // fe80::/10
  if (/^ff[0-9a-f]{2}:/.test(normalized)) return true; // ff00::/8
  return false;
}

export function isPrivateIP(ip: string): boolean {
  const clean = stripBrackets(ip.trim());
  if (clean.includes(':')) return isBlockedIPv6(clean);
  return isBlockedIPv4(clean);
}

const BLOCKED_HOSTNAMES = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1']);

export function isValidProxyUrl(urlString: string): boolean {
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const host = stripBrackets(parsed.hostname).toLowerCase();
    if (BLOCKED_HOSTNAMES.has(host)) return false;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
      if (isPrivateIP(host)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

export async function isBlockedByDNS(urlString: string): Promise<boolean> {
  try {
    const hostname = stripBrackets(new URL(urlString).hostname);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
      return isPrivateIP(hostname);
    }
    return false;
  } catch {
    return false;
  }
}

export async function checkUpstreamAllowed(urlString: string): Promise<UpstreamVerdict> {
  if (!isValidProxyUrl(urlString)) {
    return { ok: false, reason: '目标地址不在允许范围内（仅支持公网 http/https）' };
  }
  if (await isBlockedByDNS(urlString)) {
    return { ok: false, reason: '目标地址解析到私有/保留网络' };
  }
  return { ok: true };
}

export function allowLivePrivate(): boolean {
  try {
    return globalThis.process?.env?.LIVE_ALLOW_PRIVATE === '1';
  } catch {
    return false;
  }
}

export async function checkLiveUrlAllowed(urlString: string): Promise<UpstreamVerdict> {
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, reason: '直播地址仅支持 http/https 协议' };
    }
  } catch {
    return { ok: false, reason: '无效的直播地址' };
  }
  if (allowLivePrivate()) return { ok: true };
  return checkUpstreamAllowed(urlString);
}

export function installFetchSSRFProtection(): void {
  // Edge 运行时直接使用原生 fetch，不再用 undici 覆写 globalThis.fetch
}

export const installConnectionSSRFProtection = installFetchSSRFProtection;

export function runWithSSRFProtection<T>(
  _options: { allowPrivate?: boolean } = {},
  fn: () => Promise<T>
): Promise<T> {
  return fn();
}
