import { describe, expect, it } from 'vitest';
import { directDnsActiveEvents, directDnsEvents } from '../directDnsHistory';

function line(message: string, context = '123', elapsed = '0ms') {
  return (
    'Fri Dec  4 22:00:00 2026 daemon.info sing-box[456]: DEBUG [' +
    context +
    ' ' +
    elapsed +
    '] ' +
    message
  );
}

describe('Direct DNS log evidence', () => {
  it('correlates an actual Direct core query and completed answer', () => {
    const events = directDnsEvents({
      coreLogs: [
        line(
          'inbound/direct[source-dns-in]: inbound packet connection from 192.168.1.5:12345',
        ),
        line('dns: exchange ozon.ru. IN A', '123', '5ms'),
        line('dns: match[0] domain_suffix=ru => route(dnsmasq-server)'),
        line('dns: exchanged ozon.ru NOERROR 60', '123', '23ms'),
      ],
    });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      domain: 'ozon.ru',
      source: '192.168.1.5',
      network: 'dns/udp/a · sing-box',
      durationMs: 18,
      durationResolutionMs: 1,
    });
  });

  it('recognizes TCP and uses the router timezone and context clock', () => {
    const events = directDnsEvents({
      coreLogTimezone: '+0300',
      coreLogs: [
        line(
          'inbound/direct[source-dns-in]: inbound connection from 192.168.1.5:12345',
        ),
        line('dns: exchange example.ru. IN AAAA', '123', '1.5s'),
        line('dns: match[0] => route(dnsmasq-server)'),
        line('dns: exchanged example.ru NOERROR 60', '123', '1.25s'),
      ],
    });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      network: 'dns/tcp/aaaa · sing-box',
      started: Date.parse('2026-12-04T19:00:00Z'),
      durationMs: 200,
      durationResolutionMs: 10,
    });
  });

  it('does not invent a transport or millisecond timing without evidence', () => {
    const events = directDnsEvents({
      coreLogs: [
        line('dns: exchange example.ru. IN A', '123', 'unknown'),
        line('dns: match[0] => route(dnsmasq-server)'),
        line('dns: exchanged example.ru NOERROR 60', '123', 'unknown'),
      ],
    });
    expect(events[0]).toMatchObject({
      network: 'dns/a · sing-box',
      durationResolutionMs: 1000,
    });
    expect(events[0].durationMs).toBeUndefined();
  });

  it('does not label proxy DNS, incomplete or overlapping queries as Direct', () => {
    expect(
      directDnsEvents({
        coreLogs: [
          line('dns: exchange other.com. IN A'),
          line('dns: match[0] => route(dns-server)'),
          line('dns: exchanged other.com NOERROR 60'),
          line('dns: exchange first.ru. IN A'),
          line('dns: exchange second.ru. IN A'),
          line('dns: match[0] => route(dnsmasq-server)'),
          line('dns: exchanged second.ru NOERROR 60'),
          line('dns: exchange pending.ru. IN A'),
          line('dns: match[0] => route(dnsmasq-server)'),
        ],
      }),
    ).toEqual([]);
  });
});

describe('Native Direct DNS active snapshots', () => {
  it('only exposes unfinished native queries and preserves their completion identity', () => {
    const event = {
      id: 'query',
      domain: 'example.com',
      network: 'udp',
      system: false,
      started: 1000,
      ended: 0,
    };
    const completed = { ...event, ended: 1001 };
    const active = directDnsActiveEvents({
      active: [event, completed],
      events: [completed],
    });
    expect(active).toHaveLength(1);
    expect(active[0]).toMatchObject({
      id: 'relay:query',
      ended: 0,
      network: 'dns/udp · nexroute-direct-dns',
    });
    expect(directDnsEvents({ events: [completed] })[0].id).toBe(active[0].id);
    expect(directDnsActiveEvents({ events: [completed] })).toEqual([]);
  });
});

describe('IPMatch history', () => {
  it('excludes fallback events and preserves other IP match outcomes', () => {
    const event = {
      id: 'ip-1',
      domain: 'example.test',
      network: 'udp',
      system: false,
      started: 100,
      ended: 110,
      qtype: 28,
      ipmatch: true,
      ips: ['2001:db8::1', '2001:db8::2'],
      rule: 'direct/geoip',
      outcome: 'fallback' as const,
      reason: 'mixed_sections',
      resolve_ms: 8,
      match_us: 42,
    };
    const direct = { ...event, id: 'direct', outcome: 'direct' as const };
    const error = { ...event, id: 'error', outcome: 'error' as const };
    expect(directDnsEvents({ events: [event, direct, error] })).toEqual([
      { ...direct, id: 'relay:direct', network: 'dns/udp · direct_ipmatch' },
      { ...error, id: 'relay:error', network: 'dns/udp · direct_ipmatch' },
    ]);
    expect(
      directDnsActiveEvents({ active: [{ ...event, ended: 0 }] }),
    ).toEqual([]);
    expect(
      directDnsActiveEvents({
        active: [{ ...event, ended: 0, outcome: 'checking' }],
      })[0],
    ).toMatchObject({
      ipmatch: true,
      outcome: 'checking',
      qtype: 28,
      network: 'dns/udp · direct_ipmatch',
    });
  });
});
