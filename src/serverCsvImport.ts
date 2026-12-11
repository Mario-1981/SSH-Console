export interface ParsedServerImportRow {
  lineNumber: number;
  rawLine: string;
  ipAddress: string;
  bmcIpAddress: string;
  label: string;
  port: number;
  sshUser: string;
  notes: string;
}

export interface ServerImportParseError {
  lineNumber: number;
  rawLine: string;
  reason: string;
}

export interface ServerImportParseResult {
  rows: ParsedServerImportRow[];
  errors: ServerImportParseError[];
  skippedHeader: boolean;
  totalNonEmptyLines: number;
}

const SSH_USER_RE = /^[a-z_][a-z0-9_.-]{0,31}$/i;
const HEADER_COL1_RE = /^(ip|ip[-_\s]?adresse?|server[-_\s]?ip|host(name)?)$/i;

function isValidIpv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function isValidIpv6(value: string): boolean {
  if (!value.includes(':') || value.length < 2 || value.length > 45) return false;
  if (!/^[0-9a-fA-F:.]+$/.test(value)) return false;
  if (value.includes(':::')) return false;
  const doubleColons = value.split('::');
  if (doubleColons.length > 2) return false;

  const parseGroups = (segment: string): number => {
    if (!segment) return 0;
    const parts = segment.split(':');
    let count = 0;
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (i === parts.length - 1 && p.includes('.')) {
        if (!isValidIpv4(p)) return -1;
        count += 2;
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return -1;
        count += 1;
      }
    }
    return count;
  };

  if (doubleColons.length === 2) {
    const left = parseGroups(doubleColons[0]);
    const right = parseGroups(doubleColons[1]);
    if (left < 0 || right < 0) return false;
    return left + right < 8;
  }
  return parseGroups(value) === 8;
}

export function isValidIpAddress(value: string): boolean {
  const clean = value.trim();
  if (!clean) return false;
  return isValidIpv4(clean) || isValidIpv6(clean);
}

/**
 * Parses a single RFC-4180 CSV line using the given delimiter.
 */
function splitCsvLine(line: string, delimiter: ',' | ';'): string[] {
  const fields: string[] = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < line.length && line[i + 1] === '"') {
          current += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        current += ch;
      }
    } else if (ch === '"' && current.trim().length === 0) {
      current = '';
      inQuotes = true;
    } else if (ch === delimiter) {
      fields.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  fields.push(current.trim());
  return fields;
}

/**
 * Parses server import text (.csv / .txt) in the format:
 *   IP,BMC-IP,Bezeichnung,Port,User,Notiz(optional)
 * One entry per line. Supports UTF-8 BOM, comments (#), optional header row,
 * RFC-4180 quotes, and semicolon-separated German CSV exports when no comma is present.
 */
export function parseServerImportText(
  rawText: string,
  options?: {
    defaultSshUser?: string;
    maxLines?: number;
    validateIp?: (ip: string) => boolean;
  }
): ServerImportParseResult {
  const defaultSshUser =
    options?.defaultSshUser && SSH_USER_RE.test(options.defaultSshUser.trim())
      ? options.defaultSshUser.trim()
      : 'root';
  const maxLines = options?.maxLines ?? 2000;
  const checkIp = options?.validateIp ?? isValidIpAddress;

  const cleaned = rawText.replace(/^\uFEFF/, '');
  const rawLines = cleaned.split(/\r?\n/);

  const rows: ParsedServerImportRow[] = [];
  const errors: ServerImportParseError[] = [];
  let skippedHeader = false;
  let totalNonEmptyLines = 0;
  let seenFirstDataCandidate = false;

  for (let idx = 0; idx < rawLines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = rawLines[idx];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) {
      continue;
    }

    totalNonEmptyLines += 1;
    if (totalNonEmptyLines > maxLines) {
      errors.push({
        lineNumber,
        rawLine: trimmed.slice(0, 120),
        reason: `Maximale Anzahl von ${maxLines} Zeilen pro Import überschritten.`,
      });
      break;
    }

    const delimiter: ',' | ';' =
      trimmed.includes(',') ? ',' : trimmed.includes(';') ? ';' : ',';
    const fields = splitCsvLine(trimmed, delimiter);

    const colIp = (fields[0] ?? '').trim();

    // Auto-skip a header row if it's the very first non-empty line
    if (!seenFirstDataCandidate && HEADER_COL1_RE.test(colIp)) {
      seenFirstDataCandidate = true;
      skippedHeader = true;
      continue;
    }
    seenFirstDataCandidate = true;

    const colBmcIp = (fields[1] ?? '').trim();
    const colLabel = (fields[2] ?? '').trim();
    const colPort = (fields[3] ?? '').trim();
    const colUser = (fields[4] ?? '').trim();
    const colNotes = fields.length > 6 ? fields.slice(5).join(', ').trim() : (fields[5] ?? '').trim();

    if (!colIp || !checkIp(colIp)) {
      errors.push({
        lineNumber,
        rawLine: trimmed.slice(0, 140),
        reason: `Ungültige Server-IP „${colIp || '(leer)'}“.`,
      });
      continue;
    }

    if (colBmcIp && !checkIp(colBmcIp)) {
      errors.push({
        lineNumber,
        rawLine: trimmed.slice(0, 140),
        reason: `Ungültige BMC-IP „${colBmcIp}“.`,
      });
      continue;
    }

    let portNum = 22;
    if (colPort) {
      if (!/^\d{1,5}$/.test(colPort)) {
        errors.push({
          lineNumber,
          rawLine: trimmed.slice(0, 140),
          reason: `Ungültiger Port „${colPort}“ (1–65535 erwartet).`,
        });
        continue;
      }
      const parsedPort = Number(colPort);
      if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
        errors.push({
          lineNumber,
          rawLine: trimmed.slice(0, 140),
          reason: `Port „${colPort}“ muss zwischen 1 und 65535 liegen.`,
        });
        continue;
      }
      portNum = parsedPort;
    }

    const sshUser = colUser || defaultSshUser;
    if (!SSH_USER_RE.test(sshUser)) {
      errors.push({
        lineNumber,
        rawLine: trimmed.slice(0, 140),
        reason: `Ungültiger SSH-Benutzer „${sshUser}“ (erlaubt: a-z, 0-9, ., _, -).`,
      });
      continue;
    }

    rows.push({
      lineNumber,
      rawLine: trimmed,
      ipAddress: colIp,
      bmcIpAddress: colBmcIp,
      label: (colLabel || colIp).replace(/[\r\n\0]/g, '').slice(0, 120),
      port: portNum,
      sshUser,
      notes: colNotes.replace(/[\r\n\0]/g, ' ').slice(0, 1000),
    });
  }

  return {
    rows,
    errors,
    skippedHeader,
    totalNonEmptyLines,
  };
}
