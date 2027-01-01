import { validateSubnet } from '../../../../validators/validateSubnet';
import { required } from '../../../cbi/required';
import { wholeNumberField } from '../../../../validators/fields';
import {
  createLocalDeviceDynamicListWidget,
  isMacDeviceValue,
  normalizeDeviceSelector,
  normalizeDeviceSelectors,
  SYSTEM_DEVICE_VALUE,
} from '../../../cbi/localDevices';
import { loadOutgoingDevices } from '../../../cbi/outgoingDevices';
import { getConfigListValues, writeListOption } from '../../../cbi/uci';

export function addNetworkOptions(section: CBISection) {
  const excludedDevicesOption = section.option(
    form.DynamicList,
    'routing_excluded_ips',
    _('Exclude devices from routing'),
    _(
      'NexRoute ignores these devices entirely: their traffic is not routed and their DNS is not captured',
    ),
  );
  excludedDevicesOption.placeholder = _('Device, MAC or IP');
  excludedDevicesOption.validate = function (
    _section_id: string,
    value: string,
  ) {
    const normalized = normalizeDeviceSelector(value || '');
    if (
      !normalized ||
      normalized === SYSTEM_DEVICE_VALUE ||
      isMacDeviceValue(normalized)
    ) {
      return true;
    }

    return validateSubnet(normalized);
  };
  excludedDevicesOption.load = function (section_id: string) {
    return normalizeDeviceSelectors(
      getConfigListValues(section_id, 'routing_excluded_ips'),
    );
  };
  excludedDevicesOption.write = function (section_id: string, value: unknown) {
    writeListOption(
      section_id,
      'routing_excluded_ips',
      normalizeDeviceSelectors(value),
    );
  };
  excludedDevicesOption.renderWidget = function (
    section_id,
    _option_index,
    cfgvalue,
  ) {
    return createLocalDeviceDynamicListWidget(this, section_id, cfgvalue, true);
  };

  let o = section.option(
    widgets.DeviceSelect,
    'source_network_interfaces',
    _('Source Network Interface'),
    _('The interface the traffic comes from'),
  );
  o.default = 'br-lan';
  o.noaliases = true;
  o.nobridges = false;
  o.noinactive = false;
  o.multiple = true;
  o.filter = function (section_id: string, value: string) {
    const blocked = ['wan', 'phy0-ap0', 'phy1-ap0', 'pppoe-wan'];
    if (blocked.includes(value)) {
      return false;
    }

    // DeviceSelect fills its device list before it calls filter().
    const device = this.devices!.find(
      (dev: NetworkDevice) => dev.getName() === value,
    );

    if (!device) {
      return true;
    }

    const type = device.getType();

    const isWireless =
      type === 'wifi' || type === 'wireless' || type.includes('wlan');

    return !isWireless;
  };

  o = section.option(
    form.Flag,
    'enable_output_network_interface',
    _('Enable Output Network Interface'),
    _("By default the router's routes choose it"),
  );
  o.default = '0';
  o.rmempty = false;

  o = section.option(
    widgets.DeviceSelect,
    'output_network_interface',
    _('Output Network Interface'),
    _('An OpenWrt uplink or tunnel interface'),
  );
  o.noaliases = true;
  o.multiple = false;
  o.depends('enable_output_network_interface', '1');
  o.load = function (section_id: string) {
    return Promise.all([
      widgets.DeviceSelect.prototype.load.call(this, section_id),
      network.getDevices().then(loadOutgoingDevices),
    ]).then(([value, choices]) => {
      this.outgoingDeviceNames = choices.map((choice) => choice.name);
      return value;
    });
  };
  // A device chosen before stays listed: DeviceSelect shows it as absent.
  o.filter = function (_section_id: string, value: string) {
    return (this.outgoingDeviceNames ?? []).includes(value);
  };

  o = section.option(
    form.ListValue,
    'direct_happy_eyeballs_strategy',
    _('Direct Happy Eyeballs'),
    _('IP family preference for direct domain connections'),
  );
  o.value('inherit', _('Use DNS strategy'));
  o.value('prefer_ipv4', _('IPv4 first'));
  o.value('prefer_ipv6', _('IPv6 first'));
  o.default = 'inherit';
  o.rmempty = false;

  o = section.option(
    form.Value,
    'direct_happy_eyeballs_delay',
    _('Happy Eyeballs fallback delay'),
    _('Delay before trying the other IP family, in milliseconds'),
  );
  o.depends('direct_happy_eyeballs_strategy', 'prefer_ipv4');
  o.depends('direct_happy_eyeballs_strategy', 'prefer_ipv6');
  o.default = '250';
  o.rmempty = false;
  o.retain = true;
  o.validate = required(wholeNumberField(1, 2000));

  o = section.option(
    form.Flag,
    'enable_badwan_interface_monitoring',
    _('Interface Monitoring'),
    _('Interface monitoring for Bad WAN'),
  );
  o.default = '0';
  o.rmempty = false;

  o = section.option(
    widgets.NetworkSelect,
    'badwan_monitored_interfaces',
    _('Monitored Interfaces'),
    _('Select the WAN interfaces to be monitored'),
  );
  o.depends('enable_badwan_interface_monitoring', '1');
  o.retain = true;
  o.multiple = true;
  o.filter = function (section_id: string, value: string) {
    if (['lan', 'loopback'].includes(value)) {
      return false;
    }

    if (value.startsWith('@')) {
      return false;
    }

    return true;
  };

  o = section.option(
    form.Value,
    'badwan_reload_delay',
    _('Interface Monitoring Delay'),
    _('Delay in milliseconds before reloading NexRoute after interface UP'),
  );
  o.depends('enable_badwan_interface_monitoring', '1');
  o.retain = true;
  o.default = '2000';
  o.validate = required(wholeNumberField(0));
}
