import {
  configureDnsQueryMode,
  configureDnsServerList,
  dnsServerPrefixes,
  offerPublicResolvers,
} from '../../../cbi/dnsServers';
import {
  configureDownloadSectionOption,
  configureDownloadViaProxyFlag,
} from '../sectionChoices';
import { createStaticHostsOption } from '../staticHosts';
import { validateRequiredSingBoxDuration } from '../../../../validators/validateSingBoxDuration';
import { required } from '../../../cbi/required';
import { wholeNumberField } from '../../../../validators/fields';
import { callBaseMethod } from '../../../methods/shell/callBaseMethod';
import { NexRoute } from '../../../types';

export function addDnsOptions(section: CBISection) {
  const dnsOption = section.option(
    form.DynamicList,
    'dns_server',
    _('DNS Server'),
    _(
      'Several servers give automatic failover. The protocol is set by a prefix: %s',
    ).format(dnsServerPrefixes()),
  );
  dnsOption.default = ['77.88.8.8'];
  offerPublicResolvers(dnsOption);
  configureDnsServerList(dnsOption);

  let o = section.option(
    form.ListValue,
    'dns_main_fallback_strategy',
    _('Main DNS Query Mode'),
    _(
      'Parallel asks every server at once and is faster. Sequential asks them in turn until the first answer',
    ),
  );
  configureDnsQueryMode(o, 'dns_server');

  const bootstrapOption = section.option(
    form.DynamicList,
    'bootstrap_dns_server',
    _('Bootstrap DNS Servers'),
    _(
      'Resolve the addresses of the main DNS servers and proxies. Several servers give automatic failover. The protocol is set by a prefix: %s',
    ).format(dnsServerPrefixes()),
  );
  bootstrapOption.default = ['77.88.8.8'];
  offerPublicResolvers(bootstrapOption, { bootstrap: true });
  configureDnsServerList(bootstrapOption, { ipOnly: true });

  o = section.option(
    form.ListValue,
    'dns_bootstrap_fallback_strategy',
    _('Bootstrap DNS Query Mode'),
    _(
      'Parallel asks every server at once and is faster. Sequential asks them in turn until the first answer',
    ),
  );
  configureDnsQueryMode(o, 'bootstrap_dns_server');

  o = section.option(
    form.Value,
    'dns_rewrite_ttl',
    _('DNS Rewrite TTL'),
    _('How long DNS records are cached, in seconds'),
  );
  o.default = '60';
  o.validate = required(wholeNumberField(0));

  o = section.option(
    form.ListValue,
    'dns_strategy',
    _('DNS Strategy'),
    _('Preferred IP address type for domains'),
  );
  o.value('prefer_ipv4', _('Prefer IPv4'));
  o.value('ipv4_only', _('IPv4 only'));
  o.value('prefer_ipv6', _('Prefer IPv6'));
  o.value('ipv6_only', _('IPv6 only'));
  o.default = 'prefer_ipv4';
  o.rmempty = false;

  o = section.option(
    form.Flag,
    'dns_https_records_enabled',
    _('Allow HTTPS DNS records (ECH)'),
    _(
      'Allow type HTTPS (65) DNS answers used for ECH. May affect HTTP/3 and routing; ECH also requires browser and site support.',
    ),
  );
  o.default = '0';
  o.rmempty = false;

  o = section.option(
    form.Flag,
    'dns_detour_enabled',
    _('DNS through section'),
    _('Route main DNS requests through a section'),
  );
  configureDownloadViaProxyFlag(o, 'dns_detour_section');

  o = section.option(
    form.ListValue,
    'dns_detour_section',
    _('DNS requests through'),
  );
  o.depends('dns_detour_enabled', '1');
  configureDownloadSectionOption(o, 'dns_detour_section');

  o = section.option(
    form.Flag,
    'fakeip_fully_routed',
    _('Extended FakeIP for fully routed devices'),
    _(
      'Use FakeIP for unmatched A and AAAA queries from fully proxied devices after checking real DNS answers against IP rules.',
    ),
  );
  o.default = '0';
  o.rmempty = false;

  const ipmatchDescription = _(
    'Check real DNS answers against IP-CIDR rules and supported Direct IP rule sets before forwarding the query to sing-box. Requires the separately installed nexroute-direct-dns-ipmatch component. Unsupported rules are handled by the core.',
  );
  o = section.option(
    form.Flag,
    'direct_dns_ipmatch',
    _('Direct DNS IP rule checking'),
    ipmatchDescription,
  );
  o.default = '0';
  o.rmempty = false;
  o.load = async function (sectionId: string) {
    const result = await callBaseMethod<{
      installed: boolean;
      relay: boolean;
      compatible: boolean;
    }>(
      NexRoute.AvailableMethods.DIRECT_DNS_IPMATCH_STATUS,
      [],
      '/usr/bin/nexroute',
      { timeout: 5000 },
    );
    let status = _('Could not check IP matcher availability.');
    if (result.success && typeof result.data?.installed === 'boolean') {
      if (!result.data.installed) {
        status = _(
          'IP matcher not installed; normal Direct DNS remains available.',
        );
      } else if (!result.data.relay) {
        status = _('Native Direct DNS relay is not installed.');
      } else if (!result.data.compatible) {
        status = _('IP matcher and relay versions are incompatible.');
      } else {
        status = _('IP matcher available; apply settings to activate.');
      }
    }
    this.description = ipmatchDescription + ' ' + status;
    return (await this.super('load', [sectionId])) ?? this.default;
  };

  createStaticHostsOption(section);

  o = section.option(
    form.Value,
    'dns_timeout',
    _('DNS timeout'),
    _('Maximum time to wait for a DNS response'),
  );
  o.default = '10s';
  o.validate = (_sectionId: string, value: unknown) =>
    validateRequiredSingBoxDuration(value);

  o = section.option(
    form.ListValue,
    'unmatched_dns_mode',
    _('DNS outside the rules'),
    _('Who resolves domains no rule matched'),
  );
  o.value('forkop', 'NexRoute');
  o.value('router', _('Router'));
  o.default = 'forkop';
  o.rmempty = false;
}
