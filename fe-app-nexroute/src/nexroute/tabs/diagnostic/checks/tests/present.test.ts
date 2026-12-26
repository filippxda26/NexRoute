import { describe, expect, it } from 'vitest';

import { summarize } from '../present';
import { presentService } from '../service';
import { presentDns } from '../dns';
import {
  presentDualStackTraffic,
  presentFakeIpDns,
  presentTraffic,
} from '../traffic';
import { presentServers } from '../servers';
import type { NexRoute } from '../../../../types';

function service(
  overrides: Partial<NexRoute.ServiceCheckResult> = {},
): NexRoute.ServiceCheckResult {
  return {
    running: true,
    uptime: 8100,
    last_error: '',
    core: {
      name: 'sing-box-NexRoute',
      installed: true,
      binary: '1.14.4-r1',
      version: '1.14.4-r1',
      variant: 'base',
      outdated: false,
      required: '1.14.4-r1',
      problem: '',
    },
    foreign_sing_box: [],
    conflicts: [],
    memory: { total_kb: 239540, available_kb: 45476 },
    router_uptime: 1902323,
    ...overrides,
  };
}

describe('a group summary', () => {
  it('takes the state of its worst finding and says only how bad that is', () => {
    const passed = { state: 'success' as const, key: 'A', value: '1' };
    const warned = { state: 'warning' as const, key: 'Memory', value: 'low' };
    const failed = { state: 'error' as const, key: 'DNS', value: 'silent' };

    expect(summarize([passed])).toEqual({
      state: 'success',
      description: 'Checks passed',
    });
    expect(summarize([passed, warned])).toEqual({
      state: 'warning',
      description: 'Issues detected',
    });
    expect(summarize([warned, passed, failed])).toEqual({
      state: 'error',
      description: 'Checks failed',
    });
  });
});

describe('the service check', () => {
  it('passes a running NexRoute with nothing in its way, one line per question', () => {
    expect(presentService(service())).toEqual([
      { state: 'success', key: 'NexRoute', value: 'running for 2 h 15 min' },
      {
        state: 'success',
        key: 'Core',
        value: 'sing-box-NexRoute 1.14.4-r1 (base)',
      },
      { state: 'success', key: 'Conflicts', value: 'none found' },
      { state: 'success', key: 'Memory', value: '44 MB of 234 MB free' },
    ]);
  });

  it('gives the error that kept NexRoute from running, if one did', () => {
    expect(
      presentService(
        service({
          running: false,
          uptime: -1,
          last_error: 'Port 9090 is busy',
        }),
      )[0],
    ).toEqual({
      state: 'error',
      key: 'NexRoute',
      value: 'not running: Port 9090 is busy',
    });
    expect(
      presentService(service({ running: false, uptime: -1 }))[0].value,
    ).toBe('not running');
  });

  it('fails a core that is not sing-box-NexRoute, an old one, or one NexRoute cannot run on', () => {
    const core = (value: Partial<NexRoute.ServiceCheckResult['core']>) =>
      presentService(service({ core: { ...service().core, ...value } })).find(
        (item) => item.key === 'Core',
      );
    expect(
      core({ installed: false, name: '', binary: '', version: '' }),
    ).toEqual({
      state: 'error',
      key: 'Core',
      value: 'sing-box is not installed',
    });
    expect(
      core({
        binary: '',
        version: '',
        problem:
          "Failed to read the tags sing-box was built with from 'sing-box version'. Reinstall sing-box-NexRoute",
      })?.value,
    ).toBe(
      "Failed to read the tags sing-box was built with from 'sing-box version'. Reinstall sing-box-NexRoute",
    );
    expect(core({ binary: '1.12.22', version: '', variant: '' })).toEqual({
      state: 'error',
      key: 'Core',
      value: 'sing-box 1.12.22 is not a NexRoute core',
    });
    expect(
      core({
        binary: '1.13.18-extended-2.6.5-f165',
        version: '1.13.18-extended-2.6.5-f165',
        variant: '',
        outdated: true,
      }),
    ).toEqual({
      state: 'error',
      key: 'Core',
      value:
        'sing-box-NexRoute 1.13.18-extended-2.6.5-f165 is outdated: 1.14.4-r1 or newer is needed',
    });
    expect(
      core({
        variant: 'custom',
        problem:
          'sing-box was built with with_wireguard but without with_gvisor',
      }),
    ).toEqual({
      state: 'error',
      key: 'Core',
      value: 'sing-box was built with with_wireguard but without with_gvisor',
    });
    expect(
      core({ binary: '1.14.4-r1+2', version: '1.14.4-r1+2', variant: '' })
        ?.value,
    ).toBe('sing-box-NexRoute 1.14.4-r1+2');
    expect(core({})).toEqual({
      state: 'success',
      key: 'Core',
      value: 'sing-box-NexRoute 1.14.4-r1 (base)',
    });
  });

  it('shows legacy package names and neutral fallback without guessing', () => {
    for (const [name, expected] of [
      ['sing-box-forkop', 'sing-box-forkop'],
      [undefined, 'sing-box'],
    ] as const) {
      expect(
        presentService(service({ core: { ...service().core, name } }))[1].value,
      ).toBe(`${expected} 1.14.4-r1 (base)`);
    }
  });

  it('names every program that intercepts what NexRoute does', () => {
    const items = presentService(
      service({
        conflicts: [
          { table: 'inet PodkopTable', kind: 'tproxy' },
          { table: 'ip adguard', kind: 'dns' },
        ],
        foreign_sing_box: [812, 990],
      }),
    ).filter((item) => item.key === 'Conflicts');
    expect(items.map((item) => [item.state, item.value])).toEqual([
      ['error', 'inet PodkopTable intercepts traffic'],
      ['error', 'ip adguard takes DNS queries before NexRoute'],
      ['error', 'another sing-box is running (PID 812, 990)'],
    ]);
  });

  it('warns about memory only while it is nearly gone', () => {
    const memory = (overrides: Partial<NexRoute.ServiceCheckResult>) =>
      presentService(service(overrides)).find((item) => item.key === 'Memory');
    expect(memory({})).toMatchObject({
      state: 'success',
      value: '44 MB of 234 MB free',
    });
    expect(
      memory({ memory: { total_kb: 131072, available_kb: 10240 } }),
    ).toMatchObject({ state: 'warning', value: '10 MB of 128 MB free' });
  });
});

function dns(
  overrides: Partial<NexRoute.DnsCheckResult> = {},
): NexRoute.DnsCheckResult {
  return {
    main: { servers: '77.88.8.8', answered: true, status: 'NOERROR', ms: 12 },
    bootstrap: null,
    local: { answered: true, status: 'NOERROR', ms: 0 },
    ...overrides,
  };
}

describe('the DNS check', () => {
  it('shows each resolver the core uses with how fast it answered', () => {
    expect(
      presentDns(
        dns({
          bootstrap: {
            servers: '1.1.1.1',
            host: 'dns.example',
            answered: true,
            ms: 30,
          },
        }),
      ),
    ).toEqual([
      { state: 'success', key: 'Main DNS', value: '77.88.8.8 · 12 ms' },
      { state: 'success', key: 'Bootstrap DNS', value: '1.1.1.1 · 30 ms' },
      { state: 'success', key: 'Local DNS', value: 'dnsmasq · 0 ms' },
    ]);
  });

  it('tells a server that is silent from one that fails', () => {
    expect(
      presentDns(
        dns({
          main: { servers: '1.1.1.1', answered: false, status: '', ms: -1 },
        }),
      )[0].value,
    ).toBe('1.1.1.1 does not answer');
    expect(
      presentDns(
        dns({
          main: {
            servers: '1.1.1.1',
            answered: false,
            status: 'SERVFAIL',
            ms: 3,
          },
        }),
      )[0].value,
    ).toBe('1.1.1.1 answers with SERVFAIL');
  });

  it('says when dnsmasq is gone', () => {
    const local = { answered: false, status: '', ms: -1 };
    expect(presentDns(dns({ local }))[1]).toEqual({
      state: 'error',
      key: 'Local DNS',
      value: 'dnsmasq does not answer',
    });
  });
});

function traffic(
  overrides: Partial<NexRoute.TrafficCheckResult> = {},
): NexRoute.TrafficCheckResult {
  return {
    router: {
      excluded: false,
      dns_fakeip: true,
      answered: true,
      fakeip: true,
      ip: '46.138.78.196',
    },
    exit: { section: 'Main', answered: true, ip: '38.107.233.96' },
    ...overrides,
  };
}

describe('the traffic check', () => {
  it('shows the actual FakeIP DNS addresses independently of each family', () => {
    expect(
      presentFakeIpDns(
        traffic({
          fakeip_dns: {
            ipv4: { address: '198.18.0.7', fakeip: true },
            ipv6: { address: '2001:2::7', fakeip: true },
          },
        }),
      ),
    ).toEqual([
      {
        state: 'success',
        key: 'FakeIP (IPv4)',
        value: 'Works',
        detail: '198.18.0.7',
        layout: 'fakeip-dns',
      },
      {
        state: 'success',
        key: 'FakeIP (IPv6)',
        value: 'Works',
        detail: '2001:2::7',
        layout: 'fakeip-dns',
      },
    ]);
    expect(
      presentFakeIpDns(
        traffic({
          fakeip_dns: {
            ipv4: { address: '203.0.113.7', fakeip: false },
            ipv6: { address: '', fakeip: false },
          },
        }),
      ),
    ).toEqual([
      {
        state: 'warning',
        key: 'FakeIP (IPv4)',
        value: 'Not working',
        detail: '203.0.113.7',
        layout: 'fakeip-dns',
      },
      {
        state: 'warning',
        key: 'FakeIP (IPv6)',
        value: 'not checked: no answer',
        layout: 'fakeip-dns',
      },
    ]);
    expect(presentFakeIpDns(traffic())).toEqual([]);
  });

  it('shows only the router and device before the dual-stack checks', () => {
    expect(presentTraffic(traffic(), { fakeip: true })).toEqual([
      {
        state: 'success',
        key: 'Router',
        value: 'goes through NexRoute',
        layout: 'traffic-summary',
      },
      {
        state: 'success',
        key: 'This device',
        value: 'goes through NexRoute',
        layout: 'traffic-summary',
      },
    ]);
  });

  it('summarizes observed public-IP routes, not the internal FakeIP route', () => {
    const vpn = {
      section: 'Vanya_FULL_VPN',
      result: {
        outbound: 'Vanya_FULL_VPN',
        ipv4: { address: '198.51.100.30' },
        ipv6: { address: '2001:db8::30' },
      },
    };
    const dual = {
      direct: {
        outbound: 'direct-out',
        ipv4: { address: '203.0.113.10' },
        ipv6: { address: '2001:db8::10' },
      },
      exits: [vpn, { ...vpn, section: 'Germany' }],
      sectionsComplete: true,
      browser: { ipv4: '198.51.100.30', ipv6: '2001:db8::30' },
      routes: {
        fakeip: 'direct-out',
        ipv4: 'Vanya_FULL_VPN',
        ipv6: 'Vanya_FULL_VPN',
      },
    };
    expect(presentTraffic(traffic(), { fakeip: true }, dual)[1].value).toBe(
      'goes through section "Vanya_FULL_VPN"',
    );
    expect(
      presentTraffic(
        traffic(),
        { fakeip: true },
        {
          ...dual,
          routes: { ...dual.routes, ipv6: 'direct-out' },
        },
      )[1].value,
    ).toBe('goes through section "Vanya_FULL_VPN" (IPv4)');
    expect(
      presentTraffic(
        traffic(),
        { fakeip: true },
        {
          ...dual,
          routes: { fakeip: 'direct-out' },
        },
      )[1].value,
    ).toBe('goes through NexRoute');
    expect(
      presentTraffic(
        traffic(),
        { fakeip: true },
        {
          ...dual,
          routes: { ...dual.routes, ipv6: 'Germany' },
        },
      )[1].value,
    ).toBe(
      'goes through section "Vanya_FULL_VPN" (IPv4); goes through section "Germany" (IPv6)',
    );
  });

  it('does not infer an IPv6 bypass from a different address', () => {
    const items = presentDualStackTraffic({
      direct: {
        outbound: 'direct-out',
        ipv4: { address: '203.0.113.10' },
        ipv6: { address: '2001:db8::10' },
      },
      exits: [
        {
          section: 'Main',
          result: {
            outbound: 'Main',
            ipv4: { address: '198.51.100.20' },
            ipv6: { address: '2001:db8::20' },
          },
        },
      ],
      sectionsComplete: true,
      browser: { ipv4: '198.51.100.20', ipv6: '2001:db8::99' },
    });

    expect(
      items.find((item) => item.key === 'This device (IPv4)'),
    ).toMatchObject({
      state: 'warning',
    });
    expect(
      items.find((item) => item.key === 'This device (IPv6)'),
    ).toMatchObject({
      state: 'warning',
      value: '2001:db8::99, route not verified',
      layout: 'device-exit',
    });
  });

  it('uses the observed IPv6 section even if its exit address differs', () => {
    const dual = {
      direct: {
        outbound: 'direct-out',
        ipv4: { address: '203.0.113.10' },
        ipv6: { address: '2001:db8::10' },
      },
      exits: [
        {
          section: 'Germany',
          result: {
            outbound: 'Germany',
            ipv4: { address: '198.51.100.20' },
            ipv6: { address: '2001:db8::20' },
          },
        },
      ],
      sectionsComplete: true,
      browser: { ipv4: '198.51.100.20', ipv6: '2001:db8::99' },
      routes: { ipv4: 'Germany', ipv6: 'Germany' },
    };
    const check = (ipv6: string) =>
      presentDualStackTraffic({
        ...dual,
        routes: { ...dual.routes, ipv6 },
      }).find((item) => item.key === 'This device (IPv6)');
    expect(check('Germany')).toMatchObject({
      state: 'success',
      value: '2001:db8::99, goes through section "Germany"',
    });
    expect(check('direct-out')).toMatchObject({
      state: 'warning',
      value: '2001:db8::99, possible IPv6 bypass',
    });
    expect(presentTraffic(traffic(), { fakeip: true }, dual)[1].value).toBe(
      'goes through section "Germany"',
    );
  });

  it('does not call an unanswered IPv6 probe a leak or success', () => {
    const items = presentDualStackTraffic({
      direct: null,
      exits: [],
      sectionsComplete: false,
      browser: { ipv4: '', ipv6: '' },
    });

    expect(
      items.find((item) => item.key === 'This device (IPv6)'),
    ).toMatchObject({
      state: 'warning',
      value: 'IPv6 unavailable or the check did not answer',
    });
  });

  it('recognizes a second section independently for each family', () => {
    const items = presentDualStackTraffic({
      direct: {
        outbound: 'direct-out',
        ipv4: { address: '203.0.113.10' },
        ipv6: { address: '2001:db8::10' },
      },
      exits: [
        {
          section: 'YouTube',
          result: {
            outbound: 'YouTube',
            ipv4: { address: '198.51.100.20' },
            ipv6: { address: '2001:db8::20' },
          },
        },
        {
          section: 'Full VPN',
          result: {
            outbound: 'Full VPN',
            ipv4: { address: '198.51.100.30' },
            ipv6: { address: '2001:db8::30' },
          },
        },
      ],
      displaySection: 'YouTube',
      sectionsComplete: true,
      browser: { ipv4: '198.51.100.30', ipv6: '2001:0db8:0:0:0:0:0:20' },
      routes: { ipv4: 'Full VPN', ipv6: 'YouTube' },
    });
    expect(items.map((item) => item.key)).toEqual([
      'Direct exit (IPv4)',
      'Direct exit (IPv6)',
      'Exit via "YouTube" (IPv4)',
      'Exit via "YouTube" (IPv6)',
      'This device (IPv4)',
      'This device (IPv6)',
    ]);
    expect(items.slice(0, 2)).toEqual([
      {
        state: 'success',
        key: 'Direct exit (IPv4)',
        value: '203.0.113.10',
        layout: 'direct-exit',
      },
      {
        state: 'success',
        key: 'Direct exit (IPv6)',
        value: '2001:db8::10',
        layout: 'direct-exit',
      },
    ]);
    expect(items.slice(2, 4)).toEqual([
      {
        state: 'success',
        key: 'Exit via "YouTube" (IPv4)',
        value: '198.51.100.20',
        layout: 'section-exit',
      },
      {
        state: 'success',
        key: 'Exit via "YouTube" (IPv6)',
        value: '2001:db8::20',
        layout: 'section-exit',
      },
    ]);
    expect(items.find((item) => item.key === 'This device (IPv4)')).toEqual({
      state: 'success',
      key: 'This device (IPv4)',
      value: '198.51.100.30, matches exit of Full VPN',
      layout: 'device-exit',
    });
    expect(items.find((item) => item.key === 'This device (IPv6)')).toEqual({
      state: 'success',
      key: 'This device (IPv6)',
      value: '2001:db8::20, matches exit of YouTube',
      layout: 'device-exit',
    });
  });

  it('does not confirm shared exits or incomplete probes', () => {
    const direct = {
      outbound: 'direct-out',
      ipv4: { address: '203.0.113.10' },
      ipv6: { address: '2001:db8::10' },
    };
    const exits = [
      {
        section: 'Main',
        result: {
          outbound: 'Main',
          ipv4: { address: '198.51.100.20' },
          ipv6: { address: '2001:db8::10' },
        },
      },
      { section: 'Other', result: null },
    ];
    const check = (ipv6: string) =>
      presentDualStackTraffic({
        direct,
        exits,
        sectionsComplete: true,
        browser: { ipv4: '198.51.100.20', ipv6 },
      }).find((item) => item.key === 'This device (IPv6)');
    expect(check('2001:db8::10')?.value).toBe(
      '2001:db8::10, route not verified',
    );
    expect(check('2001:db8::99')?.value).toBe(
      '2001:db8::99, route not verified',
    );
  });

  it('hides unanswered reference families without hiding device warnings', () => {
    const reference = (ipv4: string, ipv6: string) =>
      presentDualStackTraffic({
        direct: {
          outbound: 'direct-out',
          ipv4: { address: '203.0.113.10' },
          ipv6: { address: '2001:db8::10' },
        },
        exits: [
          {
            section: 'Main',
            result: {
              outbound: 'Main',
              ipv4: { address: ipv4 },
              ipv6: { address: ipv6 },
            },
          },
        ],
        displaySection: 'Main',
        sectionsComplete: true,
        browser: { ipv4: '198.51.100.20', ipv6: '' },
      });
    const sectionRows = (ipv4: string, ipv6: string) =>
      reference(ipv4, ipv6).filter((item) => item.layout === 'section-exit');
    expect(sectionRows('198.51.100.20', '')).toEqual([
      {
        state: 'success',
        key: 'Exit via "Main" (IPv4)',
        value: '198.51.100.20',
        layout: 'section-exit',
      },
    ]);
    expect(sectionRows('', '2001:db8::20')).toEqual([
      {
        state: 'success',
        key: 'Exit via "Main" (IPv6)',
        value: '2001:db8::20',
        layout: 'section-exit',
      },
    ]);
    expect(sectionRows('', '')).toEqual([
      {
        state: 'warning',
        key: 'Exit via "Main"',
        value: 'not checked: no answer',
        layout: 'section-exit',
      },
    ]);
    expect(
      reference('198.51.100.20', '').find(
        (item) => item.key === 'This device (IPv6)',
      ),
    ).toMatchObject({ state: 'warning' });
  });

  it('warns when a family uses the same exit as direct', () => {
    const items = presentDualStackTraffic({
      direct: {
        outbound: 'direct-out',
        ipv4: { address: '203.0.113.10' },
        ipv6: { error: 'timeout' },
      },
      exits: [
        {
          section: 'Main',
          result: {
            outbound: 'Main',
            ipv4: { address: '203.0.113.10' },
            ipv6: { error: 'timeout' },
          },
        },
      ],
      displaySection: 'Main',
      sectionsComplete: true,
      browser: { ipv4: '203.0.113.10', ipv6: '' },
    });
    expect(items.slice(0, 2)).toEqual([
      {
        state: 'success',
        key: 'Direct exit (IPv4)',
        value: '203.0.113.10',
        layout: 'direct-exit',
      },
      {
        state: 'warning',
        key: 'Direct exit (IPv6)',
        value: 'not checked: no answer',
        layout: 'direct-exit',
      },
    ]);
    expect(
      items.find((item) => item.key === 'Exit via "Main" (IPv4)'),
    ).toMatchObject({
      state: 'warning',
      value: '203.0.113.10, the same as direct',
    });
  });

  it('tells a device that bypasses the router DNS from one that could not be checked', () => {
    expect(presentTraffic(traffic(), { fakeip: false })[1]).toMatchObject({
      state: 'warning',
      value: "does not use the router's DNS",
    });
    expect(presentTraffic(traffic(), null)[1]).toMatchObject({
      state: 'warning',
      value: 'not checked: no answer',
    });
  });

  it('finds where the router itself leaves NexRoute out', () => {
    const router = (value: Partial<NexRoute.TrafficCheckResult['router']>) =>
      presentTraffic(
        traffic({ router: { ...traffic().router, ...value }, exit: null }),
        { fakeip: true },
      )[0];
    expect(router({ dns_fakeip: false, fakeip: false }).value).toBe(
      'resolves past NexRoute',
    );
    expect(router({ fakeip: false })).toMatchObject({
      state: 'error',
      value: 'goes past NexRoute',
    });
    expect(router({ answered: false, fakeip: false }).value).toBe(
      'not checked: the check service did not answer',
    );
  });

  it('says the router is excluded instead of judging a path it deliberately skips', () => {
    expect(
      presentTraffic(
        traffic({
          router: {
            excluded: true,
            dns_fakeip: false,
            answered: false,
            fakeip: false,
            ip: '',
          },
          exit: null,
        }),
        { fakeip: true },
      ).slice(0, 2),
    ).toEqual([
      {
        state: 'success',
        key: 'Router',
        value: 'excluded from routing',
        layout: 'traffic-summary',
      },
      {
        state: 'success',
        key: 'This device',
        value: 'goes through NexRoute',
        layout: 'traffic-summary',
      },
    ]);
  });
});

function server(
  overrides: Partial<NexRoute.ServerCheckItem> = {},
): NexRoute.ServerCheckItem {
  return {
    label: 'Main',
    protocol: 'vless',
    port: 443,
    transports: 'tcp',
    runtime: true,
    listening: true,
    owners: '',
    exposed: true,
    open_firewall: true,
    firewall_open: true,
    public_host: 'vpn.example',
    public_ips: '2a00:1450::7',
    resolved: 1,
    public: 1,
    matches_wan: 1,
    ...overrides,
  };
}

describe('the server check', () => {
  const present = (overrides: Partial<NexRoute.ServerCheckItem>) =>
    presentServers({
      wan: '100.64.1.2 2a00:1450::7',
      behind_cgnat: false,
      items: [server(overrides)],
    });

  it('is one line for a server that works', () => {
    expect(present({})).toEqual([
      { state: 'success', key: 'Main', value: '443/tcp · vpn.example' },
    ]);
    expect(
      present({ transports: 'tcp udp', protocol: 'shadowsocks' })[0].value,
    ).toBe('443/tcp+udp · vpn.example');
  });

  it('says why a server does not listen', () => {
    expect(present({ listening: false, owners: '812/nginx' })[0].value).toBe(
      'port 443/tcp is taken by 812/nginx',
    );
    expect(
      present({ listening: true, runtime: false, owners: '1203/dropbear' })[0]
        .value,
    ).toBe('port 443/tcp is taken by 1203/dropbear');
    expect(present({ listening: false, runtime: false })[0].value).toBe(
      'not in the running configuration',
    );
    expect(present({ listening: false })[0].value).toBe(
      'does not listen on 443/tcp',
    );
  });

  it('says when the firewall keeps the port closed', () => {
    expect(present({ firewall_open: false })).toEqual([
      {
        state: 'error',
        key: 'Main',
        value: '443/tcp is closed in the firewall',
      },
    ]);
  });

  it('checks that the public address leads to this router', () => {
    expect(
      present({
        public_host: 'vpn.example',
        public_ips: '46.138.78.196',
        matches_wan: 0,
      })[0].value,
    ).toBe(
      'vpn.example leads to 46.138.78.196, the router has 100.64.1.2 2a00:1450::7',
    );
    expect(
      present({
        public_host: '100.64.1.2',
        public_ips: '100.64.1.2',
        public: 0,
      })[0].value,
    ).toBe('100.64.1.2 is not a public address');
    expect(present({ resolved: 0 })[0].value).toBe(
      'vpn.example does not resolve',
    );
    expect(
      present({ protocol: 'json_inbound', public_host: '', exposed: false }),
    ).toEqual([{ state: 'success', key: 'Main', value: '443/tcp' }]);
  });

  it('asks nothing about the internet of a server kept to the LAN', () => {
    const lan = [{ state: 'success', key: 'Main', value: '443/tcp' }];
    expect(
      present({ open_firewall: false, firewall_open: false, public_host: '' }),
    ).toEqual(lan);
    expect(present({ exposed: false, public_host: '' })).toEqual(lan);
    expect(
      present({ open_firewall: false, firewall_open: true, resolved: 0 }),
    ).toEqual([
      {
        state: 'warning',
        key: 'Main',
        value: 'vpn.example does not resolve',
      },
    ]);
  });

  it("says once that the router is behind the provider's NAT", () => {
    const behind = (items: NexRoute.ServerCheckItem[]) =>
      presentServers({ wan: '100.116.152.154', behind_cgnat: true, items });
    const reached = server({
      public_host: 'vpn.example',
      public_ips: '46.138.78.196',
      matches_wan: -1,
    });

    expect(behind([reached, server({ label: 'Second' })])).toEqual([
      {
        state: 'warning',
        key: 'Router',
        value:
          "behind the provider's NAT (100.116.152.154), unreachable from the internet",
      },
      { state: 'success', key: 'Main', value: '443/tcp · vpn.example' },
      { state: 'success', key: 'Second', value: '443/tcp · vpn.example' },
    ]);
    expect(
      behind([server({ open_firewall: false, firewall_open: false })]),
    ).toEqual([
      { state: 'success', key: 'Main', value: '443/tcp · vpn.example' },
    ]);
  });
});

describe('the Tailscale server check', () => {
  const present = (
    overrides: Partial<NexRoute.TailscaleServerCheckItem> = {},
    behind_cgnat = false,
  ) =>
    presentServers({
      wan: '100.116.152.154',
      behind_cgnat,
      items: [
        {
          label: 'Tail',
          protocol: 'tailscale',
          runtime: true,
          state: 'Running',
          connected: true,
          name: 'nexroute-3',
          exit_node_pending: false,
          pending_routes: '',
          key_expired: false,
          ...overrides,
        },
      ],
    });

  it('names the device the tailnet knows once it is online', () => {
    expect(present()).toEqual([
      { state: 'success', key: 'Tail', value: 'online · nexroute-3' },
    ]);
  });

  it('fails a server that is not in the tailnet', () => {
    expect(present({ runtime: false, state: '' })[0]).toEqual({
      state: 'error',
      key: 'Tail',
      value: 'not in the running configuration',
    });
    expect(present({ state: 'NeedsLogin' })[0].value).toBe(
      'waiting for sign-in',
    );
    expect(present({ connected: false })[0].value).toBe(
      'no connection to the coordination server',
    );
    expect(present({ key_expired: true })[0].value).toBe('node key expired');
  });

  it('warns of what waits for approval in the console', () => {
    expect(
      present({ exit_node_pending: true, pending_routes: '192.168.1.1/32' }),
    ).toEqual([
      {
        state: 'warning',
        key: 'Tail',
        value: 'exit node waiting for approval in the console',
      },
      {
        state: 'warning',
        key: 'Tail',
        value: '192.168.1.1/32 waiting for approval in the console',
      },
    ]);
  });

  it('needs no open port, so the provider NAT is no concern of it', () => {
    expect(present({}, true)).toEqual([
      { state: 'success', key: 'Tail', value: 'online · nexroute-3' },
    ]);
  });
});
