import { describe, expect, it } from 'vitest';
import { directDnsEvents } from '../directDnsHistory';

function line(message: string, context = '123') {
  return (
    'Fri Dec  4 22:00:00 2026 daemon.info sing-box[456]: DEBUG [' +
    context +
    ' 0ms] ' +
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
        line('dns: exchange ozon.ru. IN A'),
        line('dns: match[0] domain_suffix=ru => route(dnsmasq-server)'),
        line('dns: exchanged ozon.ru NOERROR 60'),
      ],
    });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      domain: 'ozon.ru',
      source: '192.168.1.5',
      network: 'dns/a · sing-box',
    });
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
