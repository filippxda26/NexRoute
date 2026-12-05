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
  upload?: number;
  download?: number;
}

export interface DirectDnsSnapshot {
  events?: DirectDnsEvent[];
  active?: DirectDnsEvent[];
  coreLogs?: string[];
}

interface PendingQuery {
  domain: string;
  qtype: string;
  started: number;
  line: string;
  direct: boolean;
  ambiguous: boolean;
}

function domainName(value: string) {
  return value.toLowerCase().replace(/\.$/, '');
}

function coreDnsEvents(lines: string[]): DirectDnsEvent[] {
  const events: DirectDnsEvent[] = [];
  const pending = new Map<string, PendingQuery>();
  const sources = new Map<string, { source?: string; system: boolean }>();
  for (const line of lines) {
    const match = line.match(/sing-box\[(\d+)\]:.*?\[(\d+)\s+[^\]]+\]\s+(.+)$/);
    if (!match) {
      continue;
    }
    const key = match[1] + ':' + match[2];
    const message = match[3];
    // logread prefixes the local syslog timestamp, with second precision.
    const time = Date.parse(line.slice(0, 24));
    if (!Number.isFinite(time)) {
      continue;
    }
    const inbound = message.match(
      /^inbound\/direct\[([^\]]+)\]: inbound (?:packet )?connection from (\S+)/,
    );
    if (inbound) {
      const endpoint = inbound[2];
      const source = endpoint.startsWith('[')
        ? endpoint.slice(1, endpoint.indexOf(']'))
        : endpoint.slice(0, endpoint.lastIndexOf(':'));
      sources.set(key, {
        source: source || undefined,
        system: inbound[1] === 'system-dns-in',
      });
      continue;
    }
    const query = message.match(/^dns: exchange (\S+) IN (\S+)$/);
    if (query) {
      pending.set(key, {
        domain: domainName(query[1]),
        qtype: query[2],
        started: time,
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
    events.push({
      id: 'core:' + active.line + ':' + line,
      domain: active.domain,
      source: source?.source,
      system: source?.system ?? false,
      network: 'dns/' + active.qtype.toLowerCase() + ' · sing-box',
      started: active.started,
      ended: Math.max(active.started, time),
    });
  }
  return events;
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
        network: 'dns/' + event.network + ' · nexroute-direct-dns',
      })),
    ...coreDnsEvents(logs),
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
      network: 'dns/' + event.network + ' · nexroute-direct-dns',
    }));
}
