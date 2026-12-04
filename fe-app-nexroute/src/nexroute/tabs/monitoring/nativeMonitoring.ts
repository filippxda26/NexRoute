import { prettyBytes } from '../../../helpers/prettyBytes';

export interface NativeMonitoring {
  routing?: { packets: number; bytes: number } | null;
  dns?: { direct: number; core: number; errors: number } | null;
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
  return `${routeText} | ${dnsText}`;
}
