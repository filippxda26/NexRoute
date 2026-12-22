import fs from 'fs';

import { beforeEach, describe, expect, it } from 'vitest';

import { ROOT } from '../lib/paths.js';
import { createHarness } from '../lib/luciForm.js';

let harness;

beforeEach(() => {
  harness = createHarness();
});

const SAMPLE_VALUE = {
  subscription_url: 'https://example.com/sub',
  section_interface: 'lan1',
  urltest: 'group1',
  fallback_group: 'fallback1',
  fallback_level: 'level1',
  tunnel: 'tunnel1',
  tunnel_peer: 'peer1',
  server_client: 'client1',
};
const TYPE_BY_OPTION = { peer_ids: 'tunnel_peer' };

async function parseEveryOption(section, sid) {
  for (const option of section.children) {
    await Promise.resolve()
      .then(() => option.parse(sid))
      .catch(() => {});
  }
}

let probeCounter = 0;

function createItem(ownerId, option, typeName) {
  probeCounter += 1;
  const itemId = `${typeName}_probe_${probeCounter}`;
  const value = SAMPLE_VALUE[typeName] || 'probe';
  harness.uci.add('nexroute', typeName, itemId);
  harness.uci.set('nexroute', itemId, option.ownerOption || 'section', ownerId);
  if (option.childValueOption) {
    harness.uci.set('nexroute', itemId, option.childValueOption, value);
  }
  Object.entries(option.childDefaults || {}).forEach(([key, raw]) => {
    const resolved =
      typeof raw === 'function' ? raw(value, ownerId, itemId) : raw;
    if (resolved === undefined || resolved === null || resolved === '') return;
    harness.uci.set(
      'nexroute',
      itemId,
      key,
      Array.isArray(resolved)
        ? resolved.map((item) => `${item || ''}`).filter(Boolean)
        : `${resolved}`,
    );
  });
  return itemId;
}

async function checkDialog(problems, ownerId, option) {
  const typeName = option.childType || TYPE_BY_OPTION[option.option];
  if (!typeName || typeof option.renderItemSettingsModal !== 'function') return;

  const itemId = createItem(ownerId, option, typeName);
  const stored = JSON.stringify(harness.uci.get('nexroute', itemId));
  harness.operations.length = 0;

  let dialog;
  try {
    dialog = await harness.openDialog(option, ownerId, itemId);
  } catch (error) {
    problems.push(`${option.option}: ${error.message}`);
    return;
  }
  try {
    await dialog.save();
  } catch (error) {
    problems.push(
      `${option.option}: saving the dialog threw: ${error && error.message}`,
    );
    return;
  }

  if (harness.operations.length) {
    problems.push(
      `saving the ${typeName} dialog without a change rewrote the section: ` +
        `${harness.operations.join(', ')} (stored ${stored})`,
    );
  }
  harness.operations.length = 0;

  for (const child of dialog.map.children.flatMap(
    (section) => section.children,
  )) {
    if (
      typeof child.renderItemSettingsModal === 'function' &&
      (child.childType || TYPE_BY_OPTION[child.option])
    ) {
      await checkDialog(problems, itemId, child);
    }
  }
}

describe('a child item dialog', () => {
  it('writes nothing when it is saved unchanged', async () => {
    const view = harness.bundle;

    harness.uci.add('nexroute', 'section', 'section_probe');
    harness.uci.set('nexroute', 'section_probe', 'action', 'connection');
    harness.uci.set('nexroute', 'section_probe', 'enabled', '1');
    harness.uci.set('nexroute', 'section_probe', 'label', 'Section #1');
    harness.uci.add('nexroute', 'server', 'server_probe');
    harness.uci.set('nexroute', 'server_probe', 'protocol', 'vless');
    harness.uci.set('nexroute', 'server_probe', 'name', 'srv1');

    const map = new harness.form.Map('nexroute');
    const connection = map.section(harness.form.GridSection, 'section');
    view.createSectionContent(connection);

    const serverMap = new harness.form.Map('nexroute');
    const server = serverMap.section(harness.form.GridSection, 'server');
    view.createServerContent(server);

    const found = [...connection.children, ...server.children]
      .filter(
        (option) =>
          typeof option.renderItemSettingsModal === 'function' &&
          (option.childType || TYPE_BY_OPTION[option.option]),
      )
      .map((option) => option.option);
    for (const expected of [
      'subscription_url',
      'interfaces',
      'urltest',
      'clients',
    ]) {
      expect(found, `the ${expected} dialog was not found`).toContain(expected);
    }

    const problems = [];
    for (const option of connection.children) {
      await checkDialog(problems, 'section_probe', option);
    }
    for (const option of server.children) {
      await checkDialog(problems, 'server_probe', option);
    }

    expect(problems.join('\n')).toBe('');
  });
});

function probeFormValue(option) {
  const cls = option.__name__ || '';
  const choices = (option.keylist || []).filter((key) => `${key ?? ''}` !== '');
  const other = choices.filter((key) => `${key}` !== `${option.default}`);
  const pick = other.length
    ? `${other[0]}`
    : choices.length
      ? `${choices[0]}`
      : '';
  if (cls === 'CBI.FlagValue') return `${option.default}` === '1' ? '0' : '1';
  if (cls === 'CBI.DynamicList' || cls === 'CBI.MultiValue') {
    return [pick || 'probe-value'];
  }
  if (pick) return pick;
  if (/port/.test(`${option.datatype ?? ''}`) || /_port$/.test(option.option)) {
    return '18080';
  }
  if (/range|uinteger/.test(`${option.datatype ?? ''}`)) return '1280';
  return 'probe-value';
}

function buildSection(action) {
  const view = harness.bundle;
  harness.uci.add('nexroute', 'section', 'probe');
  Object.assign(harness.store.get('probe'), {
    action,
    enabled: '1',
    label: 'Probe',
  });
  const map = new harness.form.Map('nexroute');
  const grid = map.section(harness.form.GridSection, 'section');
  view.configureSectionSection(grid);
  delete grid.load;
  view.createSectionContent(grid);
  return { section: grid, sid: 'probe' };
}

function buildServer(protocol) {
  const view = harness.bundle;
  harness.uci.add('nexroute', 'server', 'probe');
  Object.assign(harness.store.get('probe'), {
    protocol,
    enabled: '1',
    label: 'Probe',
  });
  harness.uci.add('nexroute', 'server_client', 'client_probe');
  Object.assign(harness.store.get('client_probe'), {
    server: 'probe',
    name: 'client-1',
    password: 'secret',
    uuid: '3d0f9c1a-9c1a-4d0f-8c1a-9c1a3d0f9c1a',
  });
  const map = new harness.form.Map('nexroute');
  const grid = map.section(harness.form.GridSection, 'server');
  view.createServerContent(grid);
  return { section: grid, sid: 'probe' };
}

function buildSettings() {
  const view = harness.bundle;
  harness.uci.add('nexroute', 'settings', 'settings');
  harness.uci.add('nexroute', 'section', 'live');
  Object.assign(harness.store.get('live'), {
    action: 'connection',
    enabled: '1',
    label: 'Live',
  });
  const map = new harness.form.Map('nexroute');
  const settings = map.section(harness.form.NamedSection, 'settings');
  view.createSettingsContent(settings);
  return { section: settings, sid: 'settings' };
}

async function roundTrip(build, state, selector) {
  const { section, sid } = build(state);
  section.cfgsections = () => [sid];
  await section.load();

  const filled = [];
  for (const option of section.children) {
    if (option.option === selector || option.option === 'enabled') continue;
    if (['CBI.DummyValue', 'CBI.ButtonValue'].includes(option.__name__)) {
      continue;
    }
    const value = probeFormValue(option);
    option.formvalue = () => value;
    filled.push(option.option);
  }
  await parseEveryOption(section, sid);
  section.children.forEach((option) => delete option.formvalue);

  await section.load();
  harness.operations.length = 0;
  await parseEveryOption(section, sid);
  return { filled, operations: harness.operations.slice() };
}

const choicesOf = async (build, seed, name) => {
  const scratch = createHarness();
  const previous = harness;
  harness = scratch;
  try {
    const { section, sid } = build(seed);
    section.cfgsections = () => [sid];
    await section.load();
    return (
      section.children.find((option) => option.option === name)?.keylist || []
    ).slice();
  } finally {
    harness = previous;
  }
};

const ACTIONS = await choicesOf(buildSection, 'connection', 'action');
const PROTOCOLS = await choicesOf(buildServer, 'mixed', 'protocol');

it('the action and protocol dropdowns offer what they used to', () => {
  expect(ACTIONS.length).toBeGreaterThanOrEqual(4);
  expect(PROTOCOLS.length).toBeGreaterThanOrEqual(10);
});

describe.each([
  ['a section', ACTIONS, 'action'],
  ['a server', PROTOCOLS, 'protocol'],
  ['the Settings page', [''], null],
])('%s', (label, states, selector) => {
  const build =
    label === 'a section'
      ? buildSection
      : label === 'a server'
        ? buildServer
        : buildSettings;

  it.each(states)(
    'writes nothing when a form it filled in itself is saved again (%s)',
    async (state) => {
      const { filled, operations } = await roundTrip(build, state, selector);

      expect(
        filled.length,
        'too few fields were filled for this to check anything',
      ).toBeGreaterThanOrEqual(3);
      expect(operations.join(', ')).toBe('');
    },
  );
});

function loadShippedConfig() {
  let current = null;
  const source = fs.readFileSync(
    `${ROOT}/nexroute/files/etc/config/nexroute`,
    'utf8',
  );
  for (const rawLine of source.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    let matched = /^config\s+(\S+)(?:\s+'([^']*)')?/.exec(line);
    if (matched) {
      current = harness.uci.add(
        'nexroute',
        matched[1],
        matched[2] || undefined,
      );
      continue;
    }
    matched = /^option\s+(\S+)\s+'([^']*)'/.exec(line);
    if (matched && current) {
      harness.store.get(current)[matched[1]] = matched[2];
      continue;
    }
    matched = /^list\s+(\S+)\s+'([^']*)'/.exec(line);
    if (matched && current) {
      const section = harness.store.get(current);
      section[matched[1]] = (section[matched[1]] || []).concat(matched[2]);
    }
  }
  expect(
    harness.uci.get('nexroute', 'settings'),
    'the shipped config has no settings section',
  ).toBeTruthy();

  const map = new harness.form.Map('nexroute');
  const section = map.section(harness.form.NamedSection, 'settings');
  harness.bundle.createSettingsContent(section);
  return section;
}

it('ECH domain exclusions validate exact names and survive disabling HTTPS', async () => {
  const { section, sid } = buildSettings();
  const flag = section.children.find(
    (option) => option.option === 'dns_https_records_enabled',
  );
  const excluded = section.children.find(
    (option) => option.option === 'dns_ech_ignore_domains',
  );
  expect(excluded.retain).toBe(true);
  expect(excluded.validate(sid, 'STATIC.YANI.TV\nexample.org # comment')).toBe(
    true,
  );
  for (const value of [
    'https://example.org',
    'example.org/path',
    '*.example.org',
    '192.0.2.1',
    'one.example two.example',
  ]) {
    expect(excluded.validate(sid, value)).not.toBe(true);
  }
  harness.uci.set('nexroute', sid, 'dns_ech_ignore_domains', 'static.yani.tv');
  flag.formvalue = () => '0';
  expect(excluded.isActive(sid)).toBe(false);
  await excluded.parse(sid);
  expect(harness.uci.get('nexroute', sid, 'dns_ech_ignore_domains')).toBe(
    'static.yani.tv',
  );
});

it('the Settings page writes nothing when the shipped config is saved', async () => {
  const section = loadShippedConfig();
  await section.load();
  harness.operations.length = 0;
  await section.parse();

  expect(harness.operations.join(', ')).toBe('');
});

it('a LuCI that drops defaults takes from the shipped config only what the backend reads the same', async () => {
  harness = createHarness('nexroute', { dropDefaults: true });
  const section = loadShippedConfig();
  await section.load();
  harness.operations.length = 0;
  await section.parse();

  const dropped = harness.operations.map((operation) =>
    operation.replace(/^del settings\./, ''),
  );
  expect(dropped.sort()).toEqual([
    'cache_path',
    'config_path',
    'dns_rewrite_ttl',
    'dns_timeout',
    'latency_test_url',
    'source_network_interfaces',
    'update_interval',
  ]);

  await section.load();
  harness.operations.length = 0;
  await section.parse();
  expect(harness.operations.join(', ')).toBe('');
});

it('defaults to Google and keeps extended quality diagnostics opt-in', () => {
  const section = loadShippedConfig();
  const option = (name) =>
    section.children.find((child) => child.option === name);
  expect(option('latency_test_url').default).toBe(
    'https://www.gstatic.com/generate_204',
  );
  expect(option('connection_quality_extended').default).toBe('0');
  expect(option('direct_dns_ipmatch')).toBeUndefined();
  expect(option('direct_ipmatch')).toBeUndefined();
  expect(
    harness.uci.get('nexroute', 'settings', 'connection_quality_extended'),
  ).toBe('0');
});

it('uses one Direct DNS switch and migrates the legacy IPMatch option', async () => {
  harness.commands.direct_dns_ipmatch_status = () =>
    Promise.resolve({
      code: 0,
      stdout: JSON.stringify({
        installed: true,
        relay: true,
        compatible: true,
      }),
    });
  const { section, sid } = buildSection('direct');
  section.cfgsections = () => [sid];
  const option = section.children.find(
    (child) => child.option === 'direct_dns_native',
  );
  expect(
    section.children.find((child) => child.option === 'direct_ipmatch'),
  ).toBeUndefined();
  expect(option.default).toBe('0');
  expect(option.rmempty).toBe(false);
  expect(option.modalonly).toBe(true);
  expect(option.tab).toBe('settings');
  expect(option.isActive(sid)).toBe(true);
  harness.uci.add('nexroute', 'settings', 'settings');
  harness.uci.set('nexroute', 'settings', 'direct_dns_ipmatch', '1');
  expect(await option.load(sid)).toBe('0');

  harness.uci.set('nexroute', sid, 'direct_dns_native', '0');
  harness.uci.set('nexroute', sid, 'direct_dns_ipmatch', '1');
  await section.load();
  expect(option.readonly).toBe(false);
  expect(option.cfgvalue(sid)).toBe('1');
  await option.parse(sid);
  expect(harness.uci.get('nexroute', sid, 'direct_dns_native')).toBe('1');
  expect(harness.uci.get('nexroute', sid, 'direct_ipmatch')).toBe('1');
  expect(harness.uci.get('nexroute', sid, 'direct_dns_ipmatch')).toBeNull();

  for (const value of ['0', '1', '0']) {
    option.formvalue = () => value;
    await option.parse(sid);
    delete option.formvalue;
    expect(harness.uci.get('nexroute', sid, 'direct_dns_native')).toBe(value);
    expect(harness.uci.get('nexroute', sid, 'direct_ipmatch')).toBe(value);

    await section.load();
    expect(option.cfgvalue(sid)).toBe(value);
    harness.operations.length = 0;
    await option.parse(sid);
    expect(harness.operations).toEqual([]);
  }

  harness.uci.set('nexroute', sid, 'direct_dns_native', '1');
  await section.load();
  expect(option.cfgvalue(sid)).toBe('1');
  await option.parse(sid);
  expect(harness.uci.get('nexroute', sid, 'direct_ipmatch')).toBe('1');

  harness.uci.set('nexroute', sid, 'action', 'bypass');
  await section.load();
  expect(option.isActive(sid)).toBe(false);
  harness.operations.length = 0;
  await option.parse(sid);
  expect(harness.operations).toEqual([]);
});

it.each([
  ['missing IP matcher', { installed: false, relay: true, compatible: false }],
  ['missing relay', { installed: true, relay: false, compatible: false }],
  ['incompatible helpers', { installed: true, relay: true, compatible: false }],
  ['failed status request', null],
])('preserves Direct DNS preferences when %s', async (_label, status) => {
  harness.commands.direct_dns_ipmatch_status = () =>
    Promise.resolve(
      status
        ? { code: 0, stdout: JSON.stringify(status) }
        : { code: 1, stderr: 'unavailable' },
    );
  const { section, sid } = buildSection('direct');
  section.cfgsections = () => [sid];
  const option = section.children.find(
    (child) => child.option === 'direct_dns_native',
  );
  harness.uci.set('nexroute', sid, 'direct_dns_native', '0');
  harness.uci.set('nexroute', sid, 'direct_dns_ipmatch', '1');
  await section.load();
  expect(option.readonly).toBe(true);
  expect(option.cfgvalue(sid)).toBe('1');
  harness.operations.length = 0;
  await option.parse(sid);
  expect(harness.operations).toEqual([]);
  expect(harness.uci.get('nexroute', sid, 'direct_dns_native')).toBe('0');
  expect(harness.uci.get('nexroute', sid, 'direct_ipmatch')).toBeNull();
  expect(harness.uci.get('nexroute', sid, 'direct_dns_ipmatch')).toBe('1');
});

it('shows native Direct DNS only in the section editor and preserves old settings', async () => {
  const settings = loadShippedConfig();
  expect(
    settings.children.find((option) => option.option === 'direct_dns_native'),
  ).toBeUndefined();
  harness.uci.set('nexroute', 'settings', 'direct_dns_native', '1');
  harness.uci.add('nexroute', 'section', 'direct_probe');
  harness.uci.set('nexroute', 'direct_probe', 'action', 'direct');

  const map = new harness.form.Map('nexroute');
  const section = map.section(harness.form.GridSection, 'section');
  harness.bundle.createSectionContent(section);
  const option = section.children.find(
    (child) => child.option === 'direct_dns_native',
  );
  expect(await option.load('direct_probe')).toBe('1');
  harness.uci.set('nexroute', 'direct_probe', 'direct_dns_native', '0');
  expect(await option.load('direct_probe')).toBe('0');
  harness.uci.set('nexroute', 'direct_probe', 'direct_dns_native', 'inherit');
  expect(await option.load('direct_probe')).toBe('1');
});

describe('a subscription tag', () => {
  let list;
  const findOption = (dialog, name) =>
    dialog.map.children[0].children.find((option) => option.option === name);

  beforeEach(() => {
    harness.uci.add('nexroute', 'section', 'section_probe');
    harness.uci.set('nexroute', 'section_probe', 'action', 'connection');

    const map = new harness.form.Map('nexroute');
    const connection = map.section(harness.form.GridSection, 'section');
    harness.bundle.createSectionContent(connection);
    list = connection.children.find(
      (option) => option.option === 'subscription_url',
    );

    ['sub_first', 'sub_second'].forEach((itemId, index) => {
      harness.uci.add('nexroute', 'subscription_url', itemId);
      harness.uci.set('nexroute', itemId, 'section', 'section_probe');
      harness.uci.set(
        'nexroute',
        itemId,
        'url',
        `https://example.com/${index}`,
      );
      harness.uci.set('nexroute', itemId, 'tag', `sub${index + 1}`);
    });
    list.cfgvalue('section_probe', ['sub_first', 'sub_second']);
  });

  it('is shown and kept by a save that does not change it', async () => {
    const dialog = await harness.openDialog(
      list,
      'section_probe',
      'sub_second',
    );
    const tag = findOption(dialog, 'tag');

    expect(tag, 'the subscription dialog has no tag field').toBeTruthy();
    expect(tag.isActive('settings'), 'the tag field is hidden').toBe(true);

    await dialog.save();

    expect(harness.uci.get('nexroute', 'sub_second', 'tag')).toBe('sub2');
  });

  it('is refused when another subscription already uses it', async () => {
    const dialog = await harness.openDialog(
      list,
      'section_probe',
      'sub_second',
    );

    expect(findOption(dialog, 'tag').validate('settings', 'sub1')).not.toBe(
      true,
    );
  });
});

describe.each(['connection', 'bypass', 'block', 'dns'])(
  'saving a %s section',
  (action) => {
    beforeEach(async () => {
      harness.uci.add('nexroute', 'section', 'section_probe');
      Object.assign(harness.store.get('section_probe'), {
        action,
        enabled: '1',
        label: 'Probe',
        rule_set: ['https://example.com/list.srs'],
        rule_set_with_subnets: ['https://example.com/list.srs'],
        community_lists: ['youtube'],
      });

      const map = new harness.form.Map('nexroute');
      const grid = map.section(harness.form.GridSection, 'section');
      harness.bundle.createSectionContent(grid);
      grid.cfgsections = () => ['section_probe'];
      await grid.load();
      await parseEveryOption(grid, 'section_probe');
    });

    it('keeps its rule sets', () => {
      expect(
        `${harness.uci.get('nexroute', 'section_probe', 'rule_set')}`,
      ).toBe('https://example.com/list.srs');
    });

    it('keeps the subnets flag of its rule set', () => {
      expect(
        `${harness.uci.get('nexroute', 'section_probe', 'rule_set_with_subnets')}`,
      ).toBe('https://example.com/list.srs');
    });

    it('keeps its built-in lists', () => {
      expect(
        `${harness.uci.get('nexroute', 'section_probe', 'community_lists')}`,
      ).toBe('youtube');
    });
  },
);

describe('a tunnel dialog', () => {
  it('writes nothing when it is saved unchanged', async () => {
    harness.uci.add('nexroute', 'section', 'section_probe');
    Object.assign(harness.store.get('section_probe'), {
      action: 'connection',
      enabled: '1',
      label: 'Probe',
    });
    harness.uci.add('nexroute', 'tunnel', 'tunnel_probe');
    Object.assign(harness.store.get('tunnel_probe'), {
      section: 'section_probe',
      order: '0',
      kind: 'wireguard',
      name: 'wg tunnel',
      address: ['10.8.1.9/32'],
      private_key: 'zz5/p+jwYqPFlg9mWcOP5ad8xXa4XfOOlrzouVD6E1w=',
      mtu: '1280',
    });
    harness.uci.add('nexroute', 'tunnel_peer', 'peer_probe');
    Object.assign(harness.store.get('peer_probe'), {
      tunnel: 'tunnel_probe',
      order: '0',
      address: 'peer.example',
      port: '47132',
      public_key: 'AKR8dq2b9o7/cO8d5mAzxvuxRhhw4DXi1pfUC3IPGWo=',
      allowed_ips: ['0.0.0.0/0'],
    });

    const map = new harness.form.Map('nexroute');
    const grid = map.section(harness.form.GridSection, 'section');
    harness.bundle.createSectionContent(grid);
    const tunnels = grid.children.find((option) => option.option === 'tunnels');
    harness.operations.length = 0;
    const dialog = await harness.openDialog(
      tunnels,
      'section_probe',
      'tunnel_probe',
    );
    await dialog.save();

    expect(harness.operations.join(', ')).toBe('');
    expect(harness.uci.get('nexroute', 'tunnel_probe', 'name')).toBe(
      'wg tunnel',
    );
  });
});

describe('a value behind a switch that is off', () => {
  it('survives a save of the Settings page', async () => {
    harness.uci.add('nexroute', 'settings', 'settings');
    Object.assign(harness.store.get('settings'), {
      config_version: '2.0.0',
      enable_yacd: '1',
      enable_yacd_wan_access: '0',
      yacd_secret_key: 'yacd-secret',
      enable_native_api: '0',
      native_api_secret: 'api-secret',
      list_update_enabled: '0',
      update_interval: '6h',
    });
    const map = new harness.form.Map('nexroute');
    const section = map.section(harness.form.NamedSection, 'settings');
    harness.bundle.createSettingsContent(section);
    section.cfgsections = () => ['settings'];
    await section.load();
    await parseEveryOption(section, 'settings');

    for (const [name, value] of [
      ['yacd_secret_key', 'yacd-secret'],
      ['native_api_secret', 'api-secret'],
      ['update_interval', '6h'],
      // Without it the next install or start takes the configuration for a foreign one.
      ['config_version', '2.0.0'],
    ])
      expect(harness.uci.get('nexroute', 'settings', name), name).toBe(value);
  });
});

describe('a number the backend reads as digits only', () => {
  function settingsOption(name) {
    harness.uci.add('nexroute', 'settings', 'settings');
    const map = new harness.form.Map('nexroute');
    const section = map.section(harness.form.NamedSection, 'settings');
    harness.bundle.createSettingsContent(section);
    return section.children.find((option) => option.option === name);
  }

  it.each([
    ['dns_rewrite_ttl', '30s'],
    ['badwan_reload_delay', '2s'],
  ])('%s refuses %s', (name, value) => {
    const option = settingsOption(name);

    expect(option.validate('settings', value)).not.toBe(true);
    expect(option.validate('settings', '300')).toBe(true);
  });
});

describe('the Clash API key', () => {
  async function keyOption(values) {
    harness.uci.add('nexroute', 'settings', 'settings');
    Object.assign(harness.store.get('settings'), values);
    const map = new harness.form.Map('nexroute');
    const section = map.section(harness.form.NamedSection, 'settings');
    harness.bundle.createSettingsContent(section);
    section.cfgsections = () => ['settings'];
    await section.load();
    return section.children.find(
      (option) => option.option === 'yacd_secret_key',
    );
  }

  it.each([
    [{}, true],
    [{ enable_yacd: '1' }, true],
    [{ enable_yacd: '0', enable_yacd_wan_access: '1' }, true],
    [{ enable_yacd: '1', enable_yacd_wan_access: '1' }, 'Required'],
  ])('may stay empty with %o: %s', async (values, verdict) => {
    const option = await keyOption(values);

    expect(option.validate('settings', '')).toBe(verdict);
    expect(option.validate('settings', 'chosen')).toBe(true);
  });
});
