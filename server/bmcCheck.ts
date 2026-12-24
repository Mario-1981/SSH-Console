import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';

export interface BmcCheckResult {
  bmcIpAddress: string;
  url: string;
  port: number;
  reachable: boolean;
  httpStatus: number | null;
  tlsProtocol: string | null;
  latencyMs: number | null;
  checkedAt: string;
  error?: string;
}

function parseIpv6Segments(raw: string): number[] | null {
  let s = raw.trim().toLowerCase();
  const zoneIdx = s.indexOf('%');
  if (zoneIdx !== -1) s = s.slice(0, zoneIdx);
  const lastColon = s.lastIndexOf(':');
  if (lastColon !== -1 && s.slice(lastColon + 1).includes('.')) {
    const v4 = s.slice(lastColon + 1);
    if (!net.isIPv4(v4)) return null;
    const octets = v4.split('.').map(Number);
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const parts = [...left, ...new Array<string>(missing).fill('0'), ...right];
  if (parts.length !== 8) return null;
  const segs: number[] = [];
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
    segs.push(parseInt(p, 16));
  }
  return segs;
}

export function isBlockedBmcIp(rawIp: string): string | null {
  const clean = rawIp.trim().replace(/^\[|\]$/g, '').toLowerCase();
  const ver = net.isIP(clean);
  if (ver === 0) {
    return 'Ungültige BMC-IP-Adresse.';
  }
  if (ver === 4) {
    const parts = clean.split('.').map((n) => Number(n));
    const [a, b] = parts;
    if (a === 0 || a === 127) {
      return 'Loopback- und nicht spezifizierte Adressen sind für BMC-Prüfungen nicht zulässig.';
    }
    if (a === 169 && b === 254) {
      return 'Link-Local- und Metadaten-Adressen (169.254.0.0/16) sind für BMC-Prüfungen nicht zulässig.';
    }
    if (a === 100 && b === 100 && parts[2] === 100 && parts[3] === 200) {
      return 'Cloud-Metadaten-Adressen sind für BMC-Prüfungen nicht zulässig.';
    }
    return null;
  }
  // IPv6
  const segs = parseIpv6Segments(clean);
  if (!segs) {
    return 'Ungültige IPv6-BMC-Adresse.';
  }
  if (
    segs[0] === 0 &&
    segs[1] === 0 &&
    segs[2] === 0 &&
    segs[3] === 0 &&
    segs[4] === 0 &&
    segs[5] === 0xffff
  ) {
    const mapped = `${(segs[6] >> 8) & 0xff}.${segs[6] & 0xff}.${(segs[7] >> 8) & 0xff}.${segs[7] & 0xff}`;
    return isBlockedBmcIp(mapped);
  }
  if (
    segs[0] === 0 &&
    segs[1] === 0 &&
    segs[2] === 0 &&
    segs[3] === 0 &&
    segs[4] === 0 &&
    segs[5] === 0 &&
    segs[6] === 0 &&
    (segs[7] === 0 || segs[7] === 1)
  ) {
    return 'Loopback- und nicht spezifizierte IPv6-Adressen sind für BMC-Prüfungen nicht zulässig.';
  }
  if ((segs[0] & 0xffc0) === 0xfe80) {
    return 'IPv6 Link-Local-Adressen (fe80::/10) sind für BMC-Prüfungen nicht zulässig.';
  }
  if (
    segs[0] === 0xfd00 &&
    segs[1] === 0x0ec2 &&
    segs[2] === 0 &&
    segs[3] === 0 &&
    segs[4] === 0 &&
    segs[5] === 0 &&
    segs[6] === 0 &&
    segs[7] === 0x0254
  ) {
    return 'Cloud-Metadaten-Adressen sind für BMC-Prüfungen nicht zulässig.';
  }
  return null;
}

export function formatBmcHttpsUrl(ipAddress: string): string {
  const trimmed = ipAddress.trim();
  const host = trimmed.includes(':') ? `[${trimmed}]` : trimmed;
  return `https://${host}`;
}

function formatNetworkError(err: NodeJS.ErrnoException): string {
  switch (err.code) {
    case 'ECONNREFUSED':
      return 'Verbindung auf Port 443 abgelehnt';
    case 'ETIMEDOUT':
      return 'Zeitüberschreitung auf Port 443';
    case 'EHOSTUNREACH':
      return 'BMC-Host nicht erreichbar';
    case 'ENETUNREACH':
      return 'Netzwerk zum BMC nicht erreichbar';
    case 'ECONNRESET':
      return 'Verbindung von Port 443 zurückgesetzt';
    default:
      return err.message || 'HTTPS-Prüfung auf Port 443 fehlgeschlagen';
  }
}

export async function checkBmcHttps(bmcIpAddress: string, timeoutMs = 4000): Promise<BmcCheckResult> {
  const cleanIp = bmcIpAddress.trim();
  const url = formatBmcHttpsUrl(cleanIp);
  const checkedAt = new Date().toISOString();
  const blockedReason = isBlockedBmcIp(cleanIp);
  if (blockedReason) {
    return {
      bmcIpAddress: cleanIp,
      url,
      port: 443,
      reachable: false,
      httpStatus: null,
      tlsProtocol: null,
      latencyMs: null,
      checkedAt,
      error: blockedReason,
    };
  }
  const started = Date.now();

  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: BmcCheckResult) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const req = https.request(
      {
        host: cleanIp,
        port: 443,
        method: 'HEAD',
        path: '/',
        timeout: timeoutMs,
        rejectUnauthorized: false,
        headers: {
          Host: cleanIp.includes(':') ? `[${cleanIp}]` : cleanIp,
          'User-Agent': 'SSH-Console-BMC-Check/1.0',
          Connection: 'close',
        },
      },
      (res) => {
        const latencyMs = Math.max(1, Date.now() - started);
        const tlsSocket = res.socket as tls.TLSSocket | undefined;
        const tlsProtocol =
          tlsSocket && typeof tlsSocket.getProtocol === 'function'
            ? tlsSocket.getProtocol()
            : null;
        res.resume();
        finish({
          bmcIpAddress: cleanIp,
          url,
          port: 443,
          reachable: true,
          httpStatus: res.statusCode ?? null,
          tlsProtocol,
          latencyMs,
          checkedAt,
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(Object.assign(new Error('Zeitüberschreitung auf Port 443'), { code: 'ETIMEDOUT' }));
    });

    req.on('error', (err: NodeJS.ErrnoException) => {
      finish({
        bmcIpAddress: cleanIp,
        url,
        port: 443,
        reachable: false,
        httpStatus: null,
        tlsProtocol: null,
        latencyMs: null,
        checkedAt,
        error: formatNetworkError(err),
      });
    });

    req.end();
  });
}
