// Keep the kernel's MAC identity on captured UDP flows instead of depending on
// a second neighbor lookup in sing-box (which can miss a temporary IPv6 address).
let common = require("core.common");
let connections = require("config.connections");

const PORT_FIRST = 16200;
const PORT_COUNT = 256;

function plan(sections) {
    let seen = {};
    let macs = [];
    for (let section in sections) {
        if (!common.bool_option(section, "enabled", true) ||
            !connections.is_connections_action(common.option(section, "action", "")))
            continue;
        for (let mac in connections.device_matchers(section, "fully_routed_ips").macs)
            if (!seen[mac]) {
                seen[mac] = true;
                push(macs, mac);
            }
    }
    sort(macs);
    if (length(macs) > PORT_COUNT)
        die("Too many whole-device MAC selectors for the dedicated UDP capture");
    let result = [];
    for (let mac in macs) {
        let prefix = "nexroute-full-udp-" + join("", split(mac, ":"));
        push(result, { mac, port: PORT_FIRST + length(result), tags: [ prefix + "-4", prefix + "-6" ] });
    }
    return result;
}

function tags(entries) {
    let result = [];
    for (let entry in entries)
        push(result, ...entry.tags);
    return result;
}

return { plan, tags };
