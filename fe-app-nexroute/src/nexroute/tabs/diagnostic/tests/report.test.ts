import { describe, expect, it } from 'vitest';

import { checksText, reportText } from '../report';
import { presentService } from '../checks/service';
import type { IDiagnosticsChecksStoreItem, StoreType } from '../../../services';

const checks: IDiagnosticsChecksStoreItem[] = [
  {
    order: 2,
    code: 'TRAFFIC',
    title: 'Traffic',
    description: 'Issues detected',
    state: 'warning',
    items: [
      { state: 'success', key: 'Router', value: 'goes through NexRoute' },
      {
        state: 'warning',
        key: 'This device',
        value: "does not use the router's DNS",
      },
    ],
  },
  {
    order: 0,
    code: 'SERVICE',
    title: 'Service',
    description: 'Checks passed',
    state: 'success',
    items: [{ state: 'success', key: 'NexRoute', value: 'running for 2 h' }],
  },
  {
    order: 3,
    code: 'SECTIONS',
    title: 'Sections',
    description: 'Skipped: NexRoute is not running',
    state: 'skipped',
    items: [],
  },
];

describe('the diagnostic report', () => {
  it('writes the checks as the page shows them, in their order', () => {
    expect(checksText(checks)).toBe(
      [
        '✓ Service — Checks passed',
        '    ✓ NexRoute: running for 2 h',
        '! Traffic — Issues detected',
        '    ✓ Router: goes through NexRoute',
        "    ! This device: does not use the router's DNS",
        '– Sections — Skipped: NexRoute is not running',
        '',
      ].join('\n'),
    );
  });

  it('includes the FakeIP address together with its status', () => {
    const traffic = {
      ...checks[0],
      items: [
        {
          state: 'success' as const,
          key: 'FakeIP (IPv6)',
          value: 'Works',
          detail: '2001:2::7',
        },
      ],
    };
    expect(checksText([traffic])).toContain('FakeIP (IPv6): Works — 2001:2::7');
  });

  it('uses the installed core package name in the system line', () => {
    const text = reportText(
      {
        generatedAt: new Date(2026, 11, 12, 10, 0),
        systemInfo: {
          nexroute_version: '2.2.1',
          sing_box_version: '1.14.4-r2',
          sing_box_variant: 'full',
          sing_box_name: 'sing-box-NexRoute',
          openwrt_version: 'OpenWrt 25.12.5',
          device_model: 'QEMU Standard PC',
        } as StoreType['diagnosticsSystemInfo'],
        luciVersion: '2.2.1',
      },
      {
        checks: '',
        log: '',
        nexroute_config: '',
        nftables: '',
        ip_rules: '',
      },
    );

    expect(text).toContain(
      'NexRoute 2.2.1 · sing-box-NexRoute 1.14.4-r2 (full)',
    );
  });

  it('uses the same detected package in the system and service sections', () => {
    for (const name of ['sing-box-NexRoute', 'sing-box-forkop', '']) {
      const expected = name || 'sing-box';
      const service = {
        running: true,
        uptime: 60,
        last_error: '',
        core: {
          name,
          installed: true,
          binary: '1.14.4-r2',
          version: '1.14.4-r2',
          variant: 'full',
          outdated: false,
          required: '1.14.4-r2',
          problem: '',
        },
        foreign_sing_box: [],
        conflicts: [],
        memory: { total_kb: 239540, available_kb: 45476 },
        router_uptime: 1902323,
      };
      const text = reportText(
        {
          generatedAt: new Date(2026, 11, 13, 0, 48),
          systemInfo: {
            nexroute_version: '2.2.3',
            sing_box_version: '1.14.4-r2',
            sing_box_variant: 'full',
            sing_box_name: name,
            openwrt_version: 'OpenWrt 25.12.5',
            device_model: 'QEMU Standard PC',
          } as StoreType['diagnosticsSystemInfo'],
          luciVersion: '2.2.3',
          service,
        },
        {
          checks: checksText([
            { ...checks[1], items: presentService(service) },
          ]),
          log: '',
          nexroute_config: '',
          nftables: '',
          ip_rules: '',
        },
      );
      expect(text).toContain(`NexRoute 2.2.3 · ${expected} 1.14.4-r2 (full)`);
      expect(text).toContain(`Core: ${expected} 1.14.4-r2 (full)`);
    }
  });

  it('puts the system first and every attachment under a heading of its own', () => {
    const text = reportText(
      {
        generatedAt: new Date(2026, 9, 19, 17, 5),
        systemInfo: {
          nexroute_version: '1.0.6',
          sing_box_version: '1.14.4-r1',
          sing_box_variant: 'base',
          openwrt_version: 'OpenWrt 25.12.5 r33051-f5dae5ece4',
          device_model: 'Xiaomi Mi Router AX3000T',
        } as StoreType['diagnosticsSystemInfo'],
        luciVersion: '1.0.6',
        service: {
          running: true,
          uptime: 60,
          last_error: '',
          core: {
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
        },
      },
      {
        checks: '✓ Service — OK\n',
        log: 'nexroute: [info] NexRoute started\n',
        nexroute_config: "config settings 'settings'\n",
        nftables: '',
        ip_rules: '105: from all fwmark 0x4000000/0x4000000 lookup nexroute\n',
      },
    );

    expect(text.split('\n').slice(0, 6)).toEqual([
      'NexRoute diagnostic report · 2026-10-19 17:05',
      '',
      '== System ==',
      'NexRoute 1.0.6 · sing-box 1.14.4-r1 (base)',
      'OpenWrt 25.12.5 r33051-f5dae5ece4 · Xiaomi Mi Router AX3000T',
      'Router up for 22 d · Memory: 44 MB of 234 MB free',
    ]);
    for (const heading of [
      '== Checks ==\n✓ Service — OK\n',
      '== Log ==\nnexroute: [info] NexRoute started\n',
      '== NexRoute configuration ==',
      '== nftables ==\nempty\n',
      '== Routing rules ==',
    ]) {
      expect(text).toContain(heading);
    }
    expect(text).not.toContain('sing-box configuration');
  });
});
