// Direct DNS history from two independent sources. Do not infer domains
// from connection addresses or claim a core DNS route without log evidence.
export interface DirectDnsEvent {
  id: string;
  domain: string;
  source?: string;
  network: string;
  system: boolean;
  started: number;
  ended: number;
  durationMs?: number;
  durationResolutionMs?: number;
  upload?: number;
  download?: number;
  qtype?: number;
  ipmatch?: boolean;
  ips?: string[];
  rule?: string;
  outcome?: 'checking' | 'direct' | 'fallback' | 'error';
  reason?: string;
  resolve_ms?: number;
  match_us?: number;
  resolution_attempted?: boolean;
}

export interface NativeDirectFlow {
  id: string;
  sourceIP: string;
  destinationIP: string;
  sourcePort: string;
  destinationPort: string;
  network: 'tcp' | 'udp';
  upload?: number;
  download?: number;
}

export interface DirectDnsSnapshot {
  nativeDirect?: {
    ipv4?: NativeDirectFlow[] | null;
    ipv6?: NativeDirectFlow[] | null;
  };
  events?: DirectDnsEvent[];
  active?: DirectDnsEvent[];
  coreLogs?: string[];
  coreLogTimezone?: string;
}

interface PendingQuery {
  domain: string;
  qtype: string;
  started: number;
  elapsed?: LogElapsed;
  line: string;
  direct: boolean;
  ambiguous: boolean;
}

interface LogElapsed {
  ms: number;
  resolution: number;
}

// sing-box's context clock is elapsed since the same context ID was created.
// Its formatter emits integer ms, unpadded hundredths of seconds, or m/s.
function parseLogElapsed(value: string): LogElapsed | undefined {
  const ms = value.match(/^(\d+)ms$/);
  if (ms) {
    return { ms: Number(ms[1]), resolution: 1 };
  }
  const seconds = value.match(/^(\d+)\.(\d{1,2})s$/);
  if (seconds) {
    return {
      ms: Number(seconds[1]) * 1000 + Number(seconds[2]) * 10,
      resolution: 10,
    };
  }
  const minutes = value.match(/^(\d+)m(\d+)s$/);
  if (minutes) {
    return {
      ms: (Number(minutes[1]) * 60 + Number(minutes[2])) * 1000,
      resolution: 1000,
    };
  }
  return undefined;
}

function domainName(value: string) {
  return value.toLowerCase().replace(/\.$/, '');
}

function coreDnsEvents(lines: string[], timezone?: string): DirectDnsEvent[] {
  const events: DirectDnsEvent[] = [];
  const pending = new Map<string, PendingQuery>();
  const sources = new Map<
    string,
    { source?: string; system: boolean; network: 'tcp' | 'udp' }
  >();
  for (const line of lines) {
    const match = line.match(
      /sing-box\[(\d+)\]:.*?\[(\d+)\s+([^\]]+)\]\s+(.+)$/,
    );
    if (!match) {
      continue;
    }
    const key = match[1] + ':' + match[2];
    const message = match[4];
    const elapsed = parseLogElapsed(match[3]);
    // The router and the browser need not use the same local timezone.
    const timestamp = line.slice(0, 24).trim();
    const time = Date.parse(
      /^[+-]\d{4}$/.test(timezone ?? '')
        ? timestamp + ' GMT' + timezone
        : timestamp,
    );
    if (!Number.isFinite(time)) {
      continue;
    }
    const inbound = message.match(
      /^inbound\/direct\[([^\]]+)\]: inbound (packet )?connection from (\S+)/,
    );
    if (inbound) {
      const endpoint = inbound[3];
      const source = endpoint.startsWith('[')
        ? endpoint.slice(1, endpoint.indexOf(']'))
        : endpoint.slice(0, endpoint.lastIndexOf(':'));
      sources.set(key, {
        source: source || undefined,
        system: inbound[1] === 'system-dns-in',
        network: inbound[2] ? 'udp' : 'tcp',
      });
      continue;
    }
    const query = message.match(/^dns: exchange (\S+) IN (\S+)$/);
    if (query) {
      pending.set(key, {
        domain: domainName(query[1]),
        qtype: query[2],
        started: time,
        elapsed,
        line,
        direct: false,
        ambiguous: pending.has(key),
      });
      continue;
    }
    const active = pending.get(key);
    if (!active) {
      continue;
    }
    if (/^dns: match\[/.test(message)) {
      active.direct = /=> route\(dnsmasq-server(?:,|\))/.test(message);
      continue;
    }
    if (/^dns: (?:exchange failed|response rejected)/.test(message)) {
      pending.delete(key);
      continue;
    }
    const done = message.match(
      /^dns: (?:exchanged|cached|optimistic) (\S+) [A-Z][A-Z0-9]*(?: \d+)?$/,
    );
    if (!done) {
      continue;
    }
    if (domainName(done[1]) !== active.domain) {
      active.ambiguous = true;
      continue;
    }
    pending.delete(key);
    if (
      !active.direct ||
      active.ambiguous ||
      active.domain === 'nexroute-relay-health.invalid'
    ) {
      continue;
    }
    const source = sources.get(key);
    const measured =
      elapsed && active.elapsed && elapsed.ms >= active.elapsed.ms
        ? {
            durationMs: elapsed.ms - active.elapsed.ms,
            durationResolutionMs: Math.max(
              elapsed.resolution,
              active.elapsed.resolution,
            ),
          }
        : { durationResolutionMs: 1000 };
    const protocol = source?.network ? source.network + '/' : '';
    events.push({
      id: 'core:' + active.line + ':' + line,
      domain: active.domain,
      source: source?.source,
      system: source?.system ?? false,
      network: 'dns/' + protocol + active.qtype.toLowerCase() + ' · sing-box',
      started: active.started,
      ended: Math.max(active.started, time),
      ...measured,
    });
  }
  return events;
}

// Fallbacks are hand-offs to the core, not completed Direct DNS exchanges.
function isMonitoredDnsEvent(event: DirectDnsEvent): boolean {
  return (
    !event.ipmatch ||
    event.outcome === 'direct' ||
    event.outcome === 'checking' ||
    event.outcome === 'error'
  );
}

export function directDnsEvents(
  snapshot?: DirectDnsSnapshot,
): DirectDnsEvent[] {
  const native = Array.isArray(snapshot?.events) ? snapshot.events : [];
  const logs = Array.isArray(snapshot?.coreLogs) ? snapshot.coreLogs : [];
  return [
    ...native
      .filter(
        (event) =>
          event &&
          isMonitoredDnsEvent(event) &&
          typeof event.id === 'string' &&
          typeof event.domain === 'string' &&
          event.domain &&
          ['tcp', 'udp'].includes(event.network) &&
          Number.isFinite(event.started) &&
          Number.isFinite(event.ended) &&
          event.started <= event.ended &&
          Math.abs(event.started) <= 8640000000000000 &&
          Math.abs(event.ended) <= 8640000000000000,
      )
      .map((event) => ({
        ...event,
        id: 'relay:' + event.id,
        network:
          'dns/' +
          event.network +
          (event.ipmatch ? ' · direct_ipmatch' : ' · nexroute-direct-dns'),
      })),
    ...coreDnsEvents(logs, snapshot?.coreLogTimezone),
  ].sort((a, b) => a.ended - b.ended);
}

// Only the relay's live-worker snapshot can establish an in-flight Direct
// query. Never manufacture active entries from completed DNS history.
export function directDnsActiveEvents(
  snapshot?: DirectDnsSnapshot,
): DirectDnsEvent[] {
  const active = Array.isArray(snapshot?.active) ? snapshot.active : [];
  return active
    .filter(
      (event) =>
        event &&
        isMonitoredDnsEvent(event) &&
        typeof event.id === 'string' &&
        typeof event.domain === 'string' &&
        event.domain &&
        ['tcp', 'udp'].includes(event.network) &&
        Number.isFinite(event.started) &&
        Math.abs(event.started) <= 8640000000000000 &&
        event.ended === 0,
    )
    .map((event) => ({
      ...event,
      id: 'relay:' + event.id,
      network:
        'dns/' +
        event.network +
        (event.ipmatch ? ' · direct_ipmatch' : ' · nexroute-direct-dns'),
    }));
}
