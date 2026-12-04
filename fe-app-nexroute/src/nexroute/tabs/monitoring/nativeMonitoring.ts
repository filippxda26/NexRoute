import { prettyBytes } from '../../../helpers/prettyBytes';
import { canonicalDeviceIp } from '../../../validators/validateIp';

export type NativeRoute = 'direct' | 'bypass' | 'native' | 'dns';

export interface NativeFlow {
  id: string;
  source: string;
  destination: string;
  sourcePort: number;
  destinationPort: number;
  network: string;
  system: boolean;
  route: Exclude<NativeRoute, 'dns'>;
  upload?: number;
  download?: number;
}

export interface NativeDNSEvent {
  id: string;
  domain: string;
  source: string;
  network: string;
  system: boolean;
  qtype: number;
  started: number;
  ended: number;
  upload: number;
  download: number;
  answers?: { address: string; expires: number }[];
}

export interface NativeMonitoring {
  routing?: { packets: number; bytes: number } | null;
  dns?: {
    direct: number;
    core: number;
    errors: number;
    events?: NativeDNSEvent[];
  } | null;
  connections?: {
    flows: NativeFlow[];
    total: number;
    complete: boolean;
    generation?: string | null;
  } | null;
}

export function formatNativeMonitoring(snapshot?: NativeMonitoring): string {
  const routing = snapshot?.routing;
  const dns = snapshot?.dns;
  const routeText = routing
    ? `${_('Native Direct / Bypass (rule hits, all devices)')}: ${routing.packets.toLocaleString()} (${prettyBytes(routing.bytes)})`
    : _('Native routing statistics unavailable');
  const dnsText = dns
    ? [
        _('Native Direct DNS (upstream responses, all devices)'),
        `${_('System DNS')}: ${dns.direct.toLocaleString()}`,
        `${_('Core DNS')}: ${dns.core.toLocaleString()}`,
        `${_('DNS forwarding errors')}: ${dns.errors.toLocaleString()}`,
      ].join(' · ')
    : _('Native Direct DNS statistics unavailable');
  const flows = snapshot?.connections;
  const flowText = flows
    ? `${_('Observed native connections')}: ${flows.flows.length}/${flows.total}${
        flows.complete ? '' : ' · ' + _('Partial snapshot')
      }`
    : _('Native connections unavailable');
  return `${routeText} | ${dnsText} | ${flowText}`;
}

// A DNS match is only a hint, not proof of the application hostname. Never
// label an IP when more than one live answer for that source matches it.
export function nativeFlowHost(
  flow: NativeFlow,
  events: NativeDNSEvent[] | undefined,
  now: number,
): string | undefined {
  const candidates = new Set<string>();
  for (const event of events || []) {
    if (
      event.system !== flow.system ||
      (!event.system &&
        canonicalDeviceIp(event.source) !== canonicalDeviceIp(flow.source))
    ) {
      continue;
    }
    if (
      event.answers?.some(
        (hint) =>
          canonicalDeviceIp(hint.address) ===
            canonicalDeviceIp(flow.destination) && hint.expires > now,
      )
    ) {
      candidates.add(event.domain);
    }
  }
  return candidates.size === 1 ? Array.from(candidates)[0] : undefined;
}
