import {
  canUseDirectClashApi,
  getClashSocketUrl,
} from '../../../helpers/getClashApiUrl';
import { onMount } from '../../../helpers/onMount';
import { resetClashApiTransport } from '../../methods/custom/clashApi';
import { callBaseMethod } from '../../methods/shell/callBaseMethod';
import {
  directDnsActiveEvents,
  directDnsEvents,
  DirectDnsEvent,
  DirectDnsSnapshot,
} from './directDnsHistory';
import { pollDelayForDuration } from '../../helpers/pollDelay';
import { shouldCopyFullMonitoringValue } from './valueCopy';
import { createPollChain } from '../../helpers/pollChain';
import { isDocumentVisible } from '../../../helpers/isDocumentVisible';
import { createTabLifecycle } from '../../helpers/tabLifecycle';
import { prettyBytes } from '../../../helpers/prettyBytes';
import { showToast } from '../../../helpers/showToast';
import { renderSearchIcon24 } from '../../../icons';
import { CustomNexRouteMethods } from '../../methods';
import { getClashApiSecret } from '../../methods/custom/getClashApiSecret';
import { loadLocalDevices } from '../../cbi/localDevices';
import { logger, socket, store, StoreType } from '../../services';
import { NexRoute } from '../../types';
import { E } from '../../../helpers/element';
import {
  ConnectionListItem,
  ConnectionListSort,
  ConnectionSortColumn,
  renderConnectionList,
  renderConnectionListState,
} from './connectionList';
import { formatEndpoint } from './endpoint';
import { isIPv4, isIPv6 } from '../../../validators/validateIp';
import { closeConnections } from './closeConnections';
import {
  compareSources,
  ConnectionSource,
  describeSource,
  sourceFilterLabel,
} from './source';

type MonitoringTabId = 'active' | 'closed';
type IpFilter = 'all' | 'v4' | 'v6';
const IP_FILTERS: IpFilter[] = ['all', 'v4', 'v6'];

interface ClashConnectionMetadata {
  destinationIP?: string;
  destinationPort?: string | number;
  host?: string;
  network?: string;
  processPath?: string;
  sourceIP?: string;
  sourcePort?: string | number;
  type?: string;
  user?: string;
}

interface ClashConnection {
  chains?: string[];
  download?: number;
  id?: string;
  metadata?: ClashConnectionMetadata;
  rule?: string;
  rulePayload?: string;
  start?: string;
  upload?: number;
}

interface ClashConnectionsPayload {
  connections?: ClashConnection[];
}

interface MonitoredConnection extends ClashConnection {
  id: string;
  dnsEvent?: boolean;
  nativeDirect?: 'ipv4' | 'ipv6';
  dnsIPMatch?: DirectDnsEvent;
  dnsDurationMs?: number;
  dnsDurationResolutionMs?: number;
  closedAt?: number;
  lastSeenAt: number;
}

function normalizeConnectionsPayload(value: unknown): ClashConnectionsPayload {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return {};
  }

  return value as ClashConnectionsPayload;
}

const RENDER_INTERVAL_MS = 500;
const CONNECTIONS_RPC_POLL_INTERVAL_MS = 1500;
const CONNECTIONS_RPC_POLL_BACKOFF_MAX_MS = 30000;
// The slowest the poll may get when each answer is expensive.
const CONNECTIONS_POLL_DUTY_MAX_MS = 15000;
// A socket to a port that drops packets neither connects nor fails until the browser's own
// timeout, so after this the poll covers the wait.
const CONNECTIONS_SOCKET_GRACE_MS = 2000;
const CLOSED_CONNECTION_LIMIT = 300;
const RECENT_DNS_WINDOW_MS = 10000;
const ALL_FILTER_VALUE = '';
const DIRECT_ROUTE_TAG = 'direct-out';
const DIRECT_SYSTEM_DNS_ROUTE_TAG = 'direct-system-dns-out';

interface ConnectionRoute {
  tag: string;
  label: string;
}

let monitoringMounted = false;
let monitoringMountId = 0;
let monitoringLifecycleRegistered = false;
let monitoringControllerInitialized = false;
let renderTimer: ReturnType<typeof setInterval> | null = null;
let connectionsSocketUrl = '';
let connectionsUpdatesId = 0;
let connectionsSocketGraceTimer: ReturnType<typeof setTimeout> | null = null;
let lastConnectionsPollDurationMs = 0;
let pendingConnectionsPayload: ClashConnectionsPayload | null = null;

let activeTab: MonitoringTabId = 'active';
let selectedDeviceFilter = ALL_FILTER_VALUE;
let selectedRouteFilter = ALL_FILTER_VALUE;
let selectedIpFilter: IpFilter = 'all';
let searchQuery = '';
let connectionSort: ConnectionListSort | null = null;
let localDeviceNames: Record<string, string> = {};
let localDeviceMacs: Record<string, string> = {};
let localMacNames: Record<string, string> = {};
let lastDeviceRefresh = 0;
let routeLabels: Record<string, string> = {};
let sectionTags: string[] = [];
let sectionTagsLongestFirst: string[] = [];
let serverInboundTags = new Set<string>();
let serverClientNames: Record<string, Record<string, string>> = {};
let filterSignatures: Record<string, string> = {};
let loading = true;
let failed = false;
let closingAll = false;
let monitoringPaused = false;
let selectionHeld = false;
let monitoringPausedAt: number | null = null;
let consecutivePollFailures = 0;

const activeConnections = new Map<string, MonitoredConnection>();
const closedConnections = new Map<string, MonitoredConnection>();
const closingConnectionIds = new Set<string>();

function normalizeString(value?: string | number | null): string {
  return value == null ? '' : String(value).trim();
}

function getDisplayName(section: NexRoute.ConfigSection) {
  return normalizeString(section.label) || section['.name'];
}

// A section's display name is its tag, and the outbounds inside it are tagged under it.
function buildRouteDisplayNames(sections: NexRoute.ConfigSection[]) {
  const labels: Record<string, string> = {
    [DIRECT_ROUTE_TAG]: _('Direct'),
    [DIRECT_SYSTEM_DNS_ROUTE_TAG]: _('Direct (system DNS)'),
  };
  const serverTags = new Set<string>();
  const openVPNServerTags: Record<string, string> = {};
  const wireGuardServerTags: Record<string, string> = {};
  const clientNames: Record<string, Record<string, string>> = {};
  const routeSectionTags: string[] = [];
  sections
    .filter((section) => section['.type'] === 'section')
    .filter((section) => section.enabled !== '0')
    .forEach((section) => {
      const sectionName = section['.name'];
      const displayName = getDisplayName(section);

      if (!sectionName || !displayName) {
        return;
      }

      routeSectionTags.push(displayName);
      labels[displayName] = displayName;
    });

  sections
    .filter((section) => section['.type'] === 'server')
    .filter((section) => section.enabled !== '0')
    .forEach((section) => {
      const sectionName = section['.name'];
      const displayName = getDisplayName(section);

      if (!sectionName || !displayName) {
        return;
      }

      serverTags.add(displayName);
      if (section.protocol === 'openvpn') {
        openVPNServerTags[sectionName] = displayName;
      }
      if (
        section.protocol === 'wireguard' ||
        section.protocol === 'amneziawg'
      ) {
        wireGuardServerTags[sectionName] = displayName;
      }
    });

  // The core reports an OpenVPN client by its certificate, named after the client's section, and
  // no user for a WireGuard client, which its tunnel addresses identify.
  sections
    .filter((section) => section['.type'] === 'server_client')
    .forEach((section) => {
      const owner = normalizeString(section.server);
      const name = normalizeString(section.name);
      const openVPNTag = openVPNServerTags[owner];
      const wireGuardTag = wireGuardServerTags[owner];

      if (!name) {
        return;
      }

      if (openVPNTag) {
        clientNames[openVPNTag] = {
          ...clientNames[openVPNTag],
          [section['.name']]: name,
        };
      }
      if (wireGuardTag) {
        const addresses = (
          Array.isArray(section.wireguard_address)
            ? section.wireguard_address
            : [section.wireguard_address]
        )
          .map((address) => normalizeString(address).split('/')[0])
          .filter(Boolean);
        clientNames[wireGuardTag] = {
          ...clientNames[wireGuardTag],
          ...Object.fromEntries(addresses.map((address) => [address, name])),
        };
      }
    });

  routeLabels = labels;
  serverInboundTags = serverTags;
  serverClientNames = clientNames;
  sectionTags = routeSectionTags;
  sectionTagsLongestFirst = [...routeSectionTags].sort(
    (a, b) => b.length - a.length,
  );
}

function getKnownRouteTag(tag: string): string {
  if (!tag || routeLabels[tag]) {
    return tag;
  }

  return (
    sectionTagsLongestFirst.find((sectionTag) =>
      tag.startsWith(`${sectionTag}/`),
    ) || ''
  );
}

function getRouteTagFromRule(rule?: string): string {
  const match = normalizeString(rule).match(/=>\s*route\(([^)]+)\)/);
  return normalizeString(match?.[1]).replace(/^['"]|['"]$/g, '');
}

function parseStartedAt(connection: MonitoredConnection): number {
  const startedAt = Date.parse(connection.start || '');
  return Number.isFinite(startedAt) ? startedAt : connection.lastSeenAt;
}

function formatDuration(ms: number): string {
  const totalSeconds = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  const pad = (value: number) => String(value).padStart(2, '0');

  if (hours > 0) {
    return `${hours}:${pad(minutes)}:${pad(seconds)}`;
  }

  return `${minutes}:${pad(seconds)}`;
}

function getConnectionDuration(
  connection: MonitoredConnection,
  now: number,
): number {
  if (connection.dnsDurationMs !== undefined) {
    return connection.dnsDurationMs;
  }
  const finishedAt = connection.closedAt || monitoringPausedAt || now;

  return finishedAt - parseStartedAt(connection);
}

function formatConnectionDuration(connection: MonitoredConnection): string {
  const duration = Math.max(0, getConnectionDuration(connection, Date.now()));
  if (!connection.dnsEvent) {
    return formatDuration(duration);
  }

  const resolution = connection.dnsDurationResolutionMs ?? 1;
  if (duration === 0) {
    return resolution >= 1000
      ? '<1 ' + _('s')
      : '<' + resolution + ' ' + _('ms');
  }
  const prefix = resolution > 1 ? '≈' : '';
  if (duration < 1000 && resolution < 1000) {
    return prefix + Math.round(duration) + ' ' + _('ms');
  }
  if (duration < 60000) {
    return prefix + Number((duration / 1000).toFixed(3)) + ' ' + _('s');
  }
  return prefix + formatDuration(duration);
}

function formatBytes(value?: number): string {
  return prettyBytes(Number.isFinite(value) ? Number(value) : 0);
}

function getSource(connection: ClashConnection): ConnectionSource {
  return describeSource(connection, {
    devices: localDeviceNames,
    macs: localDeviceMacs,
    macNames: localMacNames,
    servers: serverInboundTags,
    clients: serverClientNames,
  });
}

function getTargetCellParts(connection: MonitoredConnection): {
  primary: string;
  searchValue: string;
} {
  const metadata = connection.metadata || {};
  const host = normalizeString(metadata.host);
  const destinationIp = normalizeString(metadata.destinationIP);
  const port = metadata.destinationPort;
  const primaryTarget = host || destinationIp;
  const primary = primaryTarget ? formatEndpoint(primaryTarget, port) : '-';

  return {
    primary,
    searchValue: [primary, host, destinationIp].filter(Boolean).join(' '),
  };
}

// The core lists the chain from the outbound that dialed back to the rule's, so the rule's
// outermost known outbound names the route.
function getRoute(connection: MonitoredConnection): ConnectionRoute | null {
  if (connection.dnsIPMatch && connection.dnsIPMatch.outcome !== 'direct') {
    const outcome = connection.dnsIPMatch.outcome;
    if (outcome === 'checking') {
      return { tag: '@ipmatch-checking', label: _('IP match checking') };
    }
    if (outcome === 'error') {
      return { tag: '@ipmatch-error', label: _('IP match error') };
    }
    return null;
  }
  if (connection.dnsEvent || connection.nativeDirect) {
    return { tag: DIRECT_ROUTE_TAG, label: _('Direct') };
  }
  const chains = Array.isArray(connection.chains) ? connection.chains : [];
  const ruleTag = getRouteTagFromRule(connection.rule);
  const tag =
    [...chains].reverse().map(getKnownRouteTag).find(Boolean) ||
    getKnownRouteTag(ruleTag) ||
    ruleTag;

  return tag ? { tag, label: routeLabels[tag] || tag } : null;
}

function getRouteFilterTag(tag?: string): string | undefined {
  return tag === DIRECT_SYSTEM_DNS_ROUTE_TAG ? DIRECT_ROUTE_TAG : tag;
}

function getNetwork(connection: MonitoredConnection): string {
  return normalizeString(connection.metadata?.network).toLowerCase() || '-';
}

function sortConnections(
  connections: MonitoredConnection[],
  tab: MonitoringTabId,
): MonitoredConnection[] {
  return [...connections].sort((a, b) => {
    if (tab === 'closed') {
      return (b.closedAt || 0) - (a.closedAt || 0);
    }

    return parseStartedAt(b) - parseStartedAt(a);
  });
}

// The active list's own order is the time column's, shortest first; the closed list's is when
// each closed, which no column shows.
function getShownSort(): ConnectionListSort | null {
  return (
    connectionSort ??
    (activeTab === 'active' ? { column: 'time', descending: false } : null)
  );
}

function getSortValue(
  connection: MonitoredConnection,
  column: ConnectionSortColumn,
  now: number,
): number {
  if (column === 'time') {
    return getConnectionDuration(connection, now);
  }

  return Number(connection[column]) || 0;
}

// The sort is stable, so equal values keep the list's own order.
function getConnectionsForActiveTab(): MonitoredConnection[] {
  const source =
    activeTab === 'active'
      ? Array.from(activeConnections.values())
      : Array.from(closedConnections.values());
  const connections = sortConnections(source, activeTab);

  if (!connectionSort) {
    return connections;
  }

  const { column, descending } = connectionSort;
  const now = Date.now();
  const direction = descending ? -1 : 1;

  return connections.sort(
    (a, b) =>
      direction * (getSortValue(a, column, now) - getSortValue(b, column, now)),
  );
}

// A column sorts first the way it is read most: the shortest time, the most traffic.
function sortBy(column: ConnectionSortColumn) {
  const shown = getShownSort();
  connectionSort =
    shown?.column === column
      ? { column, descending: !shown.descending }
      : { column, descending: column !== 'time' };
  redrawForAction();
}

function normalizeSearchValue(value: string): string {
  return value.toLowerCase().replace(/\s+/g, ' ').trim();
}

function getSearchValues(connection: MonitoredConnection): string[] {
  const target = getTargetCellParts(connection);

  return [
    connection.id,
    target.primary,
    dnsIPMatchDetail(connection),
    getNetwork(connection),
    getRoute(connection)?.label || '',
    formatConnectionDuration(connection),
    formatBytes(connection.download),
    formatBytes(connection.upload),
    getSource(connection).search,
  ].filter(Boolean);
}

// The destination reported by the core is not necessarily the proxy's outbound address.
// A domain without a known IP remains visible in the unfiltered view.
function getDestinationIpFamily(connection: MonitoredConnection): IpFilter {
  if (connection.dnsIPMatch?.qtype === 1) return 'v4';
  if (connection.dnsIPMatch?.qtype === 28) return 'v6';
  const metadata = connection.metadata;
  const addresses = connection.dnsEvent
    ? [metadata?.sourceIP]
    : [metadata?.destinationIP, metadata?.host];
  for (const address of addresses) {
    const ip = normalizeString(address);
    if (isIPv4(ip)) {
      return 'v4';
    }
    if (isIPv6(ip)) {
      return 'v6';
    }
  }
  return 'all';
}

function matchesConnectionFilters(
  connection: MonitoredConnection,
  normalizedSearch: string,
): boolean {
  if (
    selectedDeviceFilter !== ALL_FILTER_VALUE &&
    getSource(connection).key !== selectedDeviceFilter
  ) {
    return false;
  }

  // A core Direct outbound also serves generic/default direct routing.
  // Only an observed native rule match proves an opted-in destination match.
  // Keep the existing Direct DNS history and the unfiltered Clash view.
  if (
    selectedRouteFilter === DIRECT_ROUTE_TAG &&
    !connection.dnsEvent &&
    !connection.nativeDirect
  ) {
    return false;
  }

  if (
    selectedRouteFilter !== ALL_FILTER_VALUE &&
    getRouteFilterTag(getRoute(connection)?.tag) !== selectedRouteFilter
  ) {
    return false;
  }

  if (
    selectedIpFilter !== 'all' &&
    getDestinationIpFamily(connection) !== selectedIpFilter
  ) {
    return false;
  }

  if (!normalizedSearch) {
    return true;
  }

  return getSearchValues(connection).some((value) =>
    normalizeSearchValue(value).includes(normalizedSearch),
  );
}

function getVisibleConnections(): MonitoredConnection[] {
  const normalizedSearch = normalizeSearchValue(searchQuery);

  return getConnectionsForActiveTab().filter((connection) =>
    matchesConnectionFilters(connection, normalizedSearch),
  );
}

function filterConnections(
  connections: Map<string, MonitoredConnection>,
): MonitoredConnection[] {
  const normalizedSearch = normalizeSearchValue(searchQuery);

  return Array.from(connections.values()).filter((connection) =>
    matchesConnectionFilters(connection, normalizedSearch),
  );
}

function hasConnectionFilters(): boolean {
  return (
    selectedDeviceFilter !== ALL_FILTER_VALUE ||
    selectedRouteFilter !== ALL_FILTER_VALUE ||
    selectedIpFilter !== 'all' ||
    normalizeSearchValue(searchQuery) !== ''
  );
}

function moveConnectionToClosed(connection: MonitoredConnection, now: number) {
  closedConnections.set(connection.id, {
    ...connection,
    closedAt: now,
    lastSeenAt: now,
  });
}

function trimClosedConnections() {
  const sorted = sortConnections(
    Array.from(closedConnections.values()),
    'closed',
  );

  sorted.slice(CLOSED_CONNECTION_LIMIT).forEach((connection) => {
    closedConnections.delete(connection.id);
  });
}

function isMonitoringPaused() {
  return monitoringPaused || selectionHeld;
}

function isClashConnection(connection: MonitoredConnection): boolean {
  return !connection.dnsEvent && !connection.nativeDirect;
}

function applyConnectionsPayload(payload: ClashConnectionsPayload) {
  if (isMonitoringPaused()) {
    pendingConnectionsPayload = payload;
    return;
  }

  const mountId = monitoringMountId;
  const now = Date.now();
  const incomingIds = new Set<string>();
  const rawConnections = Array.isArray(payload.connections)
    ? payload.connections
    : [];

  rawConnections.forEach((rawConnection) => {
    const id = normalizeString(rawConnection.id);
    if (!id) {
      return;
    }

    incomingIds.add(id);
    closedConnections.delete(id);
    activeConnections.set(id, {
      ...rawConnection,
      id,
      lastSeenAt: now,
    });
  });

  Array.from(activeConnections.entries()).forEach(([id, connection]) => {
    if (isClashConnection(connection) && !incomingIds.has(id)) {
      activeConnections.delete(id);
      moveConnectionToClosed(connection, now);
    }
  });

  trimClosedConnections();
  loading = false;
  failed = false;

  if (monitoringMounted && mountId === monitoringMountId) {
    renderControls();
    renderConnections();
  }
}

function setTab(tab: MonitoringTabId) {
  if (activeTab === tab) {
    return;
  }

  activeTab = tab;
  redrawForAction();
}

function getKnownSources(): ConnectionSource[] {
  const sources = new Map<string, ConnectionSource>();

  [activeConnections, closedConnections].forEach((connections) =>
    connections.forEach((connection) => {
      const source = getSource(connection);
      if (source.key && !sources.has(source.key)) {
        sources.set(source.key, source);
      }
    }),
  );

  return Array.from(sources.values()).sort(compareSources);
}

// Direct first, then the sections in the order the Sections tab lists them, then the rest.
function compareRoutes(a: ConnectionRoute, b: ConnectionRoute) {
  const rank = ({ tag }: ConnectionRoute) => {
    if (tag === DIRECT_ROUTE_TAG) {
      return -2;
    }

    const index = sectionTags.indexOf(tag);
    return index < 0 ? sectionTags.length : index;
  };

  return (
    rank(a) - rank(b) ||
    a.label.localeCompare(b.label, undefined, { numeric: true })
  );
}

function getKnownRoutes(): ConnectionRoute[] {
  // Direct remains selectable even when the core has no direct connections.
  const routes = new Map<string, ConnectionRoute>([
    [DIRECT_ROUTE_TAG, { tag: DIRECT_ROUTE_TAG, label: _('Direct') }],
  ]);

  [activeConnections, closedConnections].forEach((connections) =>
    connections.forEach((connection) => {
      const route = getRoute(connection);
      if (route && getRouteFilterTag(route.tag) !== DIRECT_ROUTE_TAG) {
        routes.set(route.tag, route);
      }
    }),
  );

  return Array.from(routes.values()).sort(compareRoutes);
}

// A filter left on a value no connection has any more goes back to all.
function renderFilterOptions(
  id: string,
  allLabel: string,
  options: Array<{ value: string; label: string }>,
  selected: string,
): string {
  const value = options.some((option) => option.value === selected)
    ? selected
    : ALL_FILTER_VALUE;
  const select = document.getElementById(id) as HTMLSelectElement | null;

  if (!select) {
    return value;
  }

  const signature = JSON.stringify(options);
  if (signature !== filterSignatures[id]) {
    filterSignatures[id] = signature;
    select.replaceChildren(
      E('option', { value: ALL_FILTER_VALUE }, allLabel),
      ...options.map((option) =>
        E('option', { value: option.value }, option.label),
      ),
    );
  }

  select.value = value;
  return value;
}

function renderFilters() {
  selectedDeviceFilter = renderFilterOptions(
    'monitoring-device-filter',
    _('All devices'),
    getKnownSources().map((source) => ({
      value: source.key,
      label: sourceFilterLabel(source),
    })),
    selectedDeviceFilter,
  );
  selectedRouteFilter = renderFilterOptions(
    'monitoring-route-filter',
    _('All routes'),
    getKnownRoutes().map(({ tag, label }) => ({ value: tag, label })),
    selectedRouteFilter,
  );
}

function renderTab(
  tab: HTMLElement | null,
  label: string,
  count: number,
  active: boolean,
) {
  if (!tab) {
    return;
  }

  tab.className = active ? 'cbi-tab' : 'cbi-tab-disabled';
  tab.replaceChildren(
    E('a', { href: '#' }, [
      label,
      ' ',
      E('span', { class: 'fkp_monitoring-page__tab-count' }, String(count)),
    ]),
  );
}

// Count and render the same filtered set of recently completed Direct DNS
// exchanges, regardless of whether native forwarding is enabled.
function getRecentDns(): MonitoredConnection[] {
  if (selectedRouteFilter !== DIRECT_ROUTE_TAG) {
    return [];
  }
  const now = monitoringPausedAt ?? Date.now();
  return sortConnections(
    filterConnections(closedConnections).filter(
      (row) =>
        row.dnsEvent &&
        row.closedAt !== undefined &&
        now - row.closedAt >= 0 &&
        now - row.closedAt < RECENT_DNS_WINDOW_MS,
    ),
    'closed',
  );
}

function renderActiveTabCount() {
  renderTab(
    document.getElementById('monitoring-tab-active'),
    selectedRouteFilter === DIRECT_ROUTE_TAG
      ? _('Active + DNS (10 s)')
      : _('Active'),
    filterConnections(activeConnections).length + getRecentDns().length,
    activeTab === 'active',
  );
}

function renderControls() {
  const closeAllButton = document.getElementById(
    'monitoring-close-all',
  ) as HTMLButtonElement | null;
  const autoRefreshInput = document.getElementById(
    'monitoring-auto-refresh',
  ) as HTMLInputElement | null;

  renderFilters();
  IP_FILTERS.forEach((family) => {
    const tab = document.getElementById(`monitoring-ip-${family}`);
    if (tab) {
      tab.className =
        selectedIpFilter === family ? 'cbi-tab' : 'cbi-tab-disabled';
    }
  });

  const filteredActive = filterConnections(activeConnections);

  renderActiveTabCount();
  renderTab(
    document.getElementById('monitoring-tab-closed'),
    _('Closed'),
    filterConnections(closedConnections).length,
    activeTab === 'closed',
  );

  // Only live Clash connections can be closed, not DNS activity rows.
  if (closeAllButton) {
    const filtered = hasConnectionFilters();
    closeAllButton.textContent = filtered
      ? _('Close matching')
      : _('Close all');
    closeAllButton.title = filtered
      ? _('Close the connections that match the filters')
      : _('Close all connections');
    closeAllButton.disabled =
      closingAll || !filteredActive.some(isClashConnection);
  }

  if (autoRefreshInput) {
    autoRefreshInput.checked = !monitoringPaused;
  }

  // The switch speaks for itself when it is off.
  const pauseNote = document.getElementById('monitoring-pause-note');
  if (pauseNote) {
    pauseNote.hidden = !selectionHeld || monitoringPaused;
  }

  const searchIcon = document.querySelector(
    '.fkp_monitoring-page__search-icon',
  );
  if (searchIcon && searchIcon.childNodes.length === 0) {
    searchIcon.replaceChildren(renderSearchIcon24());
  }
}

function dnsIPMatchDetail(connection: MonitoredConnection): string {
  const event = connection.dnsIPMatch;
  if (!event) return '';
  const reasons: Record<string, string> = {
    all_addresses_match: _('All addresses match Direct'),
    no_match: _('No matching IP rule'),
    unknown_rule: _('Unsupported or unavailable rule'),
    higher_priority_rule: _('Higher priority section matched'),
    section_route_rule: _('Higher priority section matched'),
    section_dns_rule: _('Explicit DNS rule matched'),
    reserved_or_static_dns: _('Reserved or static DNS record'),
    local_zone: _('Local DNS zone'),
    no_ip_candidate: _('No eligible IP rule'),
    unsupported_dns_response: _('Unsupported DNS response'),
    unsupported_question: _('Unsupported DNS question'),
    mixed_sections: _('Mixed Direct sections'),
    generation_changed: _('Rule set generation changed'),
    ipmatch_unavailable: _('IP matcher unavailable'),
    resolver_failed: _('Real DNS resolver failed'),
    fakeip_answer: _('FakeIP answer'),
    transport_bypass_unavailable: _('Native transport bypass unavailable'),
  };
  return [
    event.qtype === 1 ? 'A' : event.qtype === 28 ? 'AAAA' : '',
    event.ips?.length
      ? _('IP match addresses') + ': ' + event.ips.join(', ')
      : '',
    event.rule ? _('IP match rule') + ': ' + event.rule : '',
    event.resolution_attempted
      ? _('DNS resolution time') + ': ' + (event.resolve_ms ?? 0) + ' ms'
      : '',
    event.match_us !== undefined
      ? _('IP check time') + ': ' + event.match_us / 1000 + ' ms'
      : '',
    event.reason
      ? _('IP match reason') + ': ' + (reasons[event.reason] || event.reason)
      : '',
  ]
    .filter(Boolean)
    .join(' · ');
}

function toListItem(connection: MonitoredConnection): ConnectionListItem {
  const source = getSource(connection);
  const route = getRoute(connection);

  return {
    id: connection.id,
    host: getTargetCellParts(connection).primary,
    dnsDetail: dnsIPMatchDetail(connection),
    sourceName: source.name,
    sourceDetail: source.detail,
    system: source.kind === 'system',
    route: route?.label || '',
    direct: route?.tag === DIRECT_ROUTE_TAG,
    network: getNetwork(connection),
    time: formatConnectionDuration(connection),
    download:
      (connection.dnsEvent || connection.nativeDirect) &&
      connection.download === undefined
        ? '—'
        : formatBytes(connection.download),
    upload:
      (connection.dnsEvent || connection.nativeDirect) &&
      connection.upload === undefined
        ? '—'
        : formatBytes(connection.upload),
    closing: closingConnectionIds.has(connection.id),
    nonClosable: !isClashConnection(connection),
  };
}

function isTextSelectionInsideList(): boolean {
  const list = document.getElementById('monitoring-connections');
  const selection = window.getSelection?.();
  if (!list || !selection || selection.isCollapsed) {
    return false;
  }

  return (
    list.contains(selection.anchorNode) || list.contains(selection.focusNode)
  );
}

// A redraw takes a selection away, so one the user did not ask for waits until it is gone.
function renderConnections(options: { force?: boolean } = {}) {
  const container = document.getElementById('monitoring-connections');
  if (!container) {
    return;
  }

  if (!options.force && isTextSelectionInsideList()) {
    return;
  }

  const closable = activeTab === 'active';
  const sort = getShownSort();
  const recentDns = closable ? getRecentDns() : [];
  const dnsVisible =
    recentDns.length > 0 ||
    getVisibleConnections().some((row) => !isClashConnection(row));

  if (loading && !dnsVisible) {
    container.replaceChildren(
      renderConnectionListState(_('Loading connections...'), {
        closable,
        sort,
        className: 'fkp_monitoring-page__state--loading',
      }),
    );
    return;
  }

  if (failed && !dnsVisible) {
    container.replaceChildren(
      renderConnectionListState(_('Connections are unavailable'), {
        closable,
        sort,
        className: 'fkp_monitoring-page__state--error',
      }),
    );
    return;
  }

  const visibleConnections = getVisibleConnections().filter(
    (row) => !failed || !isClashConnection(row),
  );

  const primary =
    visibleConnections.length === 0
      ? renderConnectionListState(
          closable ? _('No active connections') : _('No closed connections'),
          { closable, sort },
        )
      : renderConnectionList(visibleConnections.map(toListItem), {
          closable,
          sort,
        });

  if (recentDns.length > 0) {
    container.replaceChildren(
      primary,
      E('h4', {}, _('Recently completed DNS requests (10 seconds)')),
      renderConnectionList(recentDns.map(toListItem), { closable: false }),
    );
  } else {
    container.replaceChildren(primary);
  }
}

// The Auto refresh switch and a text selection pause the whole tab, counters and durations
// included, so it shows one moment.
function updatePause(change: { user?: boolean; selection?: boolean }) {
  const user = change.user ?? monitoringPaused;
  const selection = change.selection ?? selectionHeld;
  if (user === monitoringPaused && selection === selectionHeld) {
    return;
  }

  const wasPaused = isMonitoringPaused();
  monitoringPaused = user;
  selectionHeld = selection;
  renderControls();

  const paused = isMonitoringPaused();
  if (paused === wasPaused) {
    return;
  }

  monitoringPausedAt = paused ? Date.now() : null;

  if (!paused) {
    const payload = pendingConnectionsPayload;
    pendingConnectionsPayload = null;

    if (payload) {
      applyConnectionsPayload(payload);
      return;
    }

    if (connectionsPoll.active) {
      connectionsPoll.now();
    }
  }

  renderConnections();
}

function holdForSelection() {
  updatePause({ selection: isTextSelectionInsideList() });
}

// Switching tab, device, search or sort replaces the list, so it is drawn at once.
function redrawForAction() {
  renderControls();
  renderConnections({ force: true });
  holdForSelection();
}

function getSelectionValueElements(selection: Selection): HTMLElement[] {
  const root = document.getElementById('monitoring-status');
  if (!root) {
    return [];
  }

  return Array.from(
    root.querySelectorAll<HTMLElement>(
      '.fkp_monitoring-page__value[data-copy-value]',
    ),
  ).filter((element) => {
    for (let index = 0; index < selection.rangeCount; index += 1) {
      try {
        if (selection.getRangeAt(index).intersectsNode(element)) {
          return true;
        }
      } catch (_error) {
        return false;
      }
    }

    return false;
  });
}

function handleMonitoringValueCopy(event: ClipboardEvent) {
  const selection = window.getSelection?.();
  if (!selection || selection.isCollapsed) {
    return;
  }

  const valueElements = getSelectionValueElements(selection);
  if (valueElements.length !== 1) {
    return;
  }

  const valueElement = valueElements[0];
  const fullText =
    valueElement.getAttribute('data-copy-value') ||
    valueElement.textContent ||
    '';
  const selectedText = selection.toString();

  if (!shouldCopyFullMonitoringValue(valueElement, selectedText, fullText)) {
    return;
  }

  event.clipboardData?.setData('text/plain', fullText);
  event.preventDefault();
}

async function closeConnection(connectionId: string) {
  const active = activeConnections.get(connectionId);
  if (
    !connectionId ||
    closingConnectionIds.has(connectionId) ||
    !active ||
    !isClashConnection(active)
  ) {
    return;
  }

  closingConnectionIds.add(connectionId);
  renderConnections();

  try {
    const response =
      await CustomNexRouteMethods.closeClashApiConnection(connectionId);

    if (!response.success) {
      showToast(_('Failed to close connection'), 'error');
      return;
    }

    const now = Date.now();
    const connection = activeConnections.get(connectionId);
    if (connection) {
      activeConnections.delete(connectionId);
      moveConnectionToClosed(connection, now);
      trimClosedConnections();
      pendingConnectionsPayload = null;
      renderControls();
    }
  } catch (error) {
    logger.error('[MONITORING]', 'closeConnection: failed', error);
    showToast(_('Failed to close connection'), 'error');
  } finally {
    closingConnectionIds.delete(connectionId);
    renderConnections();
  }
}

async function closeAllConnections() {
  if (
    closingAll ||
    !Array.from(activeConnections.values()).some(isClashConnection)
  ) {
    return;
  }

  if (hasConnectionFilters()) {
    await closeMatchingConnections();
    return;
  }

  closingAll = true;
  renderControls();

  try {
    const response = await CustomNexRouteMethods.closeAllClashApiConnections();

    if (!response.success) {
      showToast(_('Failed to close connections'), 'error');
      return;
    }

    const now = Date.now();
    activeConnections.forEach((connection, id) => {
      if (isClashConnection(connection)) {
        moveConnectionToClosed(connection, now);
        activeConnections.delete(id);
      }
    });
    pendingConnectionsPayload = null;
    trimClosedConnections();
  } catch (error) {
    logger.error('[MONITORING]', 'closeAllConnections: failed', error);
    showToast(_('Failed to close connections'), 'error');
  } finally {
    closingAll = false;
    renderControls();
    renderConnections();
  }
}

async function closeMatchingConnections() {
  const ids = filterConnections(activeConnections)
    .filter(isClashConnection)
    .map(({ id }) => id);
  if (ids.length === 0) {
    return;
  }

  closingAll = true;
  ids.forEach((id) => closingConnectionIds.add(id));
  renderControls();
  renderConnections();

  try {
    const { closed, failed } = await closeConnections(ids, (id) =>
      CustomNexRouteMethods.closeClashApiConnection(id),
    );

    const now = Date.now();
    closed.forEach((id) => {
      const connection = activeConnections.get(id);
      if (connection) {
        activeConnections.delete(id);
        moveConnectionToClosed(connection, now);
      }
    });
    if (closed.length) {
      pendingConnectionsPayload = null;
      trimClosedConnections();
    }
    if (failed.length) {
      showToast(_('Failed to close connections'), 'error');
    }
  } finally {
    ids.forEach((id) => closingConnectionIds.delete(id));
    closingAll = false;
    renderControls();
    renderConnections();
  }
}

function bindControls() {
  const activeTabItem = document.getElementById('monitoring-tab-active');
  const closedTabItem = document.getElementById('monitoring-tab-closed');
  const deviceFilter = document.getElementById(
    'monitoring-device-filter',
  ) as HTMLSelectElement | null;
  const routeFilter = document.getElementById(
    'monitoring-route-filter',
  ) as HTMLSelectElement | null;
  const searchInput = document.getElementById(
    'monitoring-search',
  ) as HTMLInputElement | null;
  const closeAllButton = document.getElementById('monitoring-close-all');
  const autoRefreshInput = document.getElementById(
    'monitoring-auto-refresh',
  ) as HTMLInputElement | null;
  const connectionsContainer = document.getElementById(
    'monitoring-connections',
  );

  // The tab is a link to nowhere, as LuCI's own are, so the page stays put.
  if (activeTabItem) {
    activeTabItem.onclick = (event) => {
      event.preventDefault();
      setTab('active');
    };
  }

  if (closedTabItem) {
    closedTabItem.onclick = (event) => {
      event.preventDefault();
      setTab('closed');
    };
  }

  IP_FILTERS.forEach((family) => {
    const tab = document.getElementById(`monitoring-ip-${family}`);
    if (tab) {
      tab.onclick = (event) => {
        event.preventDefault();
        selectedIpFilter = family;
        redrawForAction();
      };
    }
  });

  if (closeAllButton) {
    closeAllButton.onclick = () => {
      void closeAllConnections();
    };
  }

  if (autoRefreshInput) {
    autoRefreshInput.onchange = () => {
      updatePause({ user: !autoRefreshInput.checked });
    };
  }

  if (deviceFilter) {
    deviceFilter.onchange = () => {
      selectedDeviceFilter = deviceFilter.value;
      redrawForAction();
    };
  }

  if (routeFilter) {
    routeFilter.onchange = () => {
      selectedRouteFilter = routeFilter.value;
      redrawForAction();
    };
  }

  if (searchInput) {
    searchInput.oninput = () => {
      searchQuery = searchInput.value;
      redrawForAction();
    };
  }

  if (connectionsContainer) {
    connectionsContainer.onclick = (event) => {
      const target = event.target as HTMLElement | null;
      const button = target?.closest(
        '.fkp_monitoring-page__row-action',
      ) as HTMLButtonElement | null;
      const sortButton = target?.closest(
        '.fkp_monitoring-page__sort',
      ) as HTMLButtonElement | null;

      if (button?.value) {
        void closeConnection(button.value);
      } else if (sortButton?.value) {
        sortBy(sortButton.value as ConnectionSortColumn);
      }
    };
  }
}

async function loadLocalDeviceNames() {
  const mountId = monitoringMountId;
  lastDeviceRefresh = Date.now();
  try {
    const devices = await loadLocalDevices(true);
    if (mountId !== monitoringMountId) {
      return;
    }
    localDeviceNames = devices.names;
    localDeviceMacs = devices.macs;
    localMacNames = devices.macNames;
  } catch (error) {
    logger.warn('[MONITORING]', 'loadLocalDeviceNames: failed', error);
  } finally {
    if (monitoringMounted && mountId === monitoringMountId) {
      renderControls();
      renderConnections();
    }
  }
}

async function loadRouteDisplayNames() {
  try {
    buildRouteDisplayNames(await CustomNexRouteMethods.getConfigSections());
  } catch (error) {
    logger.warn('[MONITORING]', 'loadRouteDisplayNames: failed', error);
    buildRouteDisplayNames([]);
  } finally {
    renderControls();
    renderConnections();
  }
}

function reportPollFailure() {
  consecutivePollFailures += 1;
  failed = true;
  loading = false;
  renderConnections();
}

async function pollConnectionsSnapshot() {
  if (!monitoringMounted || isMonitoringPaused()) {
    return;
  }

  const mountId = monitoringMountId;
  const startedAt = Date.now();

  try {
    const response = await CustomNexRouteMethods.getClashApiConnections();

    lastConnectionsPollDurationMs = Date.now() - startedAt;

    if (
      !monitoringMounted ||
      mountId !== monitoringMountId ||
      !connectionsPoll.active
    ) {
      return;
    }

    if (!response.success) {
      reportPollFailure();
      return;
    }

    consecutivePollFailures = 0;
    applyConnectionsPayload(normalizeConnectionsPayload(response.data));
  } catch (error) {
    if (
      !monitoringMounted ||
      mountId !== monitoringMountId ||
      !connectionsPoll.active
    ) {
      return;
    }

    logger.error('[MONITORING]', 'connections polling failed', error);
    reportPollFailure();
  }
}

// A stopped core answers nothing, so the poll slows down while it keeps failing.
function connectionsPollDelay() {
  if (consecutivePollFailures > 0) {
    return Math.min(
      CONNECTIONS_RPC_POLL_INTERVAL_MS * 2 ** consecutivePollFailures,
      CONNECTIONS_RPC_POLL_BACKOFF_MAX_MS,
    );
  }

  return pollDelayForDuration(
    CONNECTIONS_RPC_POLL_INTERVAL_MS,
    lastConnectionsPollDurationMs,
    CONNECTIONS_POLL_DUTY_MAX_MS,
  );
}

const connectionsPoll = createPollChain(
  pollConnectionsSnapshot,
  connectionsPollDelay,
);

function startConnectionsPolling() {
  connectionsPoll.start(0);
}

function stopConnectionsPolling() {
  connectionsPoll.stop();
  consecutivePollFailures = 0;

  if (connectionsSocketGraceTimer) {
    clearTimeout(connectionsSocketGraceTimer);
    connectionsSocketGraceTimer = null;
  }
}

async function connectToConnectionsSocket(updatesId: number) {
  const mountId = monitoringMountId;
  // Without the secret the socket is refused, and the poll covers for it.
  const clashApiSecret = await getClashApiSecret().catch(() => '');

  if (
    !monitoringMounted ||
    mountId !== monitoringMountId ||
    updatesId !== connectionsUpdatesId
  ) {
    return;
  }

  connectionsSocketUrl = getClashSocketUrl('/connections', clashApiSecret);

  socket.subscribe(
    connectionsSocketUrl,
    (msg) => {
      if (updatesId !== connectionsUpdatesId) {
        return;
      }

      // The socket is delivering again, so the poll that covered for it stops.
      stopConnectionsPolling();

      try {
        applyConnectionsPayload(JSON.parse(msg) as ClashConnectionsPayload);
      } catch (error) {
        logger.error('[MONITORING]', 'connections socket parse failed', error);
      }
    },
    (_err) => {
      if (
        !monitoringMounted ||
        mountId !== monitoringMountId ||
        updatesId !== connectionsUpdatesId
      ) {
        return;
      }

      // The socket manager retries with a growing delay, so the poll only covers the gap; what the
      // table shows stays.
      startConnectionsPolling();
    },
  );
}

function startConnectionsUpdates() {
  if (canUseDirectClashApi()) {
    const updatesId = ++connectionsUpdatesId;
    void connectToConnectionsSocket(updatesId);
    connectionsSocketGraceTimer = setTimeout(() => {
      connectionsSocketGraceTimer = null;
      startConnectionsPolling();
    }, CONNECTIONS_SOCKET_GRACE_MS);
    return;
  }

  startConnectionsPolling();
}

function stopConnectionsUpdates() {
  connectionsUpdatesId += 1;
  stopConnectionsPolling();

  if (connectionsSocketUrl) {
    socket.disconnect(connectionsSocketUrl);
    connectionsSocketUrl = '';
  }
}

function resetMonitoringState() {
  activeTab = 'active';
  selectedDeviceFilter = ALL_FILTER_VALUE;
  selectedRouteFilter = ALL_FILTER_VALUE;
  selectedIpFilter = 'all';
  searchQuery = '';
  connectionSort = null;
  filterSignatures = {};
  loading = true;
  failed = false;
  closingAll = false;
  monitoringPaused = false;
  selectionHeld = false;
  monitoringPausedAt = null;
  consecutivePollFailures = 0;
  lastConnectionsPollDurationMs = 0;
  pendingConnectionsPayload = null;
  activeConnections.clear();
  closedConnections.clear();
  closingConnectionIds.clear();

  const searchInput = document.getElementById(
    'monitoring-search',
  ) as HTMLInputElement | null;
  if (searchInput) {
    searchInput.value = '';
  }
}

// Native DNS has its own live-worker snapshot, separate from Clash connections.
let lastDnsRefresh = 0;
let dnsRefreshPending = false;
const DNS_REFRESH_MS = 5000;
const DNS_ACTIVE_REFRESH_MS = 1000;

// Conntrack rows have their own lifecycle and must never be closed via Clash.
function applyNativeDirectSnapshot(
  snapshot?: DirectDnsSnapshot['nativeDirect'],
) {
  const now = Date.now();
  for (const family of ['ipv4', 'ipv6'] as const) {
    const flows = snapshot?.[family];
    const valid = Array.isArray(flows);
    const seen = new Set<string>();
    if (valid) {
      for (const flow of flows) {
        const id = '@native-direct:' + family + ':' + flow.id;
        seen.add(id);
        const old = activeConnections.get(id);
        closedConnections.delete(id);
        activeConnections.set(id, {
          id,
          nativeDirect: family,
          chains: [DIRECT_ROUTE_TAG],
          start: old?.start || new Date(now).toISOString(),
          lastSeenAt: now,
          metadata: {
            sourceIP: flow.sourceIP,
            destinationIP: flow.destinationIP,
            sourcePort: flow.sourcePort,
            destinationPort: flow.destinationPort,
            network: flow.network,
          },
          upload: flow.upload,
          download: flow.download,
        });
      }
    }
    activeConnections.forEach((row, id) => {
      if (row.nativeDirect !== family || seen.has(id)) return;
      activeConnections.delete(id);
      // A failed/unsupported snapshot does not prove that a flow ended.
      if (valid) moveConnectionToClosed(row, now);
    });
  }
}

function clearActiveDnsRows() {
  activeConnections.forEach((connection, id) => {
    if (!isClashConnection(connection)) activeConnections.delete(id);
  });
  renderControls();
  renderConnections();
}

async function refreshDirectDnsHistory() {
  if (
    !monitoringMounted ||
    dnsRefreshPending ||
    isMonitoringPaused() ||
    !isDocumentVisible() ||
    Date.now() - lastDnsRefresh <
      (activeTab === 'active' ? DNS_ACTIVE_REFRESH_MS : DNS_REFRESH_MS)
  ) {
    return;
  }
  lastDnsRefresh = Date.now();
  dnsRefreshPending = true;
  const mountId = monitoringMountId;
  try {
    const result = await callBaseMethod<DirectDnsSnapshot>(
      NexRoute.AvailableMethods.DIRECT_DNS_HISTORY,
      [],
      '/usr/bin/nexroute',
      { timeout: 5000 },
    );
    if (
      !monitoringMounted ||
      mountId !== monitoringMountId ||
      isMonitoringPaused()
    ) {
      return;
    }
    if (!result.success) {
      clearActiveDnsRows();
      return;
    }
    applyNativeDirectSnapshot(result.data?.nativeDirect);
    const pending = new Set<string>();
    for (const event of directDnsActiveEvents(result.data)) {
      const id = '@direct-dns:' + event.id;
      if (closedConnections.has(id)) {
        continue;
      }
      pending.add(id);
      activeConnections.set(id, {
        id,
        dnsEvent: true,
        dnsIPMatch: event.ipmatch ? event : undefined,
        start: new Date(event.started).toISOString(),
        lastSeenAt: Date.now(),
        upload: event.upload,
        metadata: {
          host: event.domain,
          sourceIP: event.source,
          network: event.network,
          type: event.system ? 'dns/system-in' : 'dns/client',
        },
      });
    }
    // A vanished or failed query is not evidence of a completed exchange.
    activeConnections.forEach((connection, id) => {
      if (connection.dnsEvent && !pending.has(id)) {
        activeConnections.delete(id);
      }
    });
    for (const event of directDnsEvents(result.data)) {
      const id = '@direct-dns:' + event.id;
      activeConnections.delete(id);
      if (closedConnections.has(id)) {
        continue;
      }
      closedConnections.set(id, {
        id,
        dnsEvent: true,
        dnsIPMatch: event.ipmatch ? event : undefined,
        dnsDurationMs: event.durationMs,
        dnsDurationResolutionMs: event.durationResolutionMs,
        start: new Date(event.started).toISOString(),
        closedAt: event.ended,
        lastSeenAt: Date.now(),
        upload: event.upload,
        download: event.download,
        metadata: {
          host: event.domain,
          sourceIP: event.source,
          network: event.network,
          type: event.system ? 'dns/system-in' : 'dns/client',
        },
      });
    }
    trimClosedConnections();
    renderControls();
    renderConnections();
  } catch (error) {
    if (
      monitoringMounted &&
      mountId === monitoringMountId &&
      !isMonitoringPaused()
    ) {
      clearActiveDnsRows();
    }
    logger.error('[MONITORING]', 'direct DNS monitoring failed', error);
  } finally {
    dnsRefreshPending = false;
  }
}

// Asks the Clash API directly: an answer is what says there is something to show.
function onPageMount() {
  onPageUnmount();

  monitoringMounted = true;
  monitoringMountId += 1;

  resetClashApiTransport();
  resetMonitoringState();
  bindControls();
  renderControls();
  renderConnections();
  startConnectionsUpdates();
  lastDnsRefresh = Date.now() - DNS_REFRESH_MS;
  void refreshDirectDnsHistory();

  void loadLocalDeviceNames();
  void loadRouteDisplayNames();

  document.addEventListener('selectionchange', holdForSelection);
  document.addEventListener('copy', handleMonitoringValueCopy);

  renderTimer = setInterval(() => {
    if (isMonitoringPaused() || !isDocumentVisible()) {
      return;
    }

    void refreshDirectDnsHistory();
    if (Date.now() - lastDeviceRefresh >= 30000) {
      void loadLocalDeviceNames();
    }
    if (selectedRouteFilter === DIRECT_ROUTE_TAG) {
      renderActiveTabCount();
    }
    renderConnections();
  }, RENDER_INTERVAL_MS);
}

function onPageUnmount() {
  monitoringMounted = false;
  monitoringMountId += 1;

  if (renderTimer) {
    clearInterval(renderTimer);
    renderTimer = null;
  }

  stopConnectionsUpdates();

  document.removeEventListener('selectionchange', holdForSelection);
  document.removeEventListener('copy', handleMonitoringValueCopy);
}

const monitoringLifecycle = createTabLifecycle({
  shown: () =>
    isDocumentVisible() && store.get().tabService.current === 'monitoring',
  start: onPageMount,
  stop: onPageUnmount,
});

function registerLifecycleListeners() {
  if (monitoringLifecycleRegistered) {
    return;
  }

  monitoringLifecycleRegistered = true;

  store.subscribe(
    (next: StoreType, prev: StoreType, diff: Partial<StoreType>) => {
      if (
        diff.tabService &&
        next.tabService.current !== prev.tabService.current
      ) {
        monitoringLifecycle.update();
      }
    },
  );
  document.addEventListener('visibilitychange', () =>
    monitoringLifecycle.update(),
  );
}

export async function initController(): Promise<void> {
  if (monitoringControllerInitialized) {
    return;
  }

  monitoringControllerInitialized = true;

  onMount('monitoring-status').then(() => {
    registerLifecycleListeners();
    monitoringLifecycle.update();
  });
}
