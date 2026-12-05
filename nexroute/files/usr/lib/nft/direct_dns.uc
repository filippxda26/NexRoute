// Optional native DNS pre-router. The normal DNS redirect is always installed.
let fs = require("fs");
let common = require("core.common");
let exec = require("core.exec");
let state = require("nft.state");
let constants = require("core.constants");
let workers = require("service.worker");

const DIR = "/var/run/nexroute/direct-dns";
const BIN = "/usr/bin/nexroute-direct-dns";
const IPMATCH = "/usr/bin/nexroute-direct-dns-ipmatch";
const PENDING = DIR + "/pending.json";
const ACTIVE = DIR + "/active.json";
const PID = DIR + "/worker.pid";
const HISTORY = DIR + "/dns-history.json";
const MARK = "0x20000000";
const TABLE = constants.RT_TABLE_NAME;

function spec() {
    return { name: "nexroute-direct-dns", command: [ BIN, "integrated", "run", ACTIVE, PID ],
        pid_file: PID, env: {}, respawn: false };
}

function executable(path) {
    return ((fs.stat(path)?.mode ?? 0) & 0111) != 0;
}

function availability() {
    return { installed: executable(IPMATCH), relay: executable(BIN) };
}

function prepare(text, settings, direct_rules, ipmatch) {
    fs.unlink(PENDING);
    // The generator has already applied the per-section setting and global default.
    let ip_enabled = common.bool_option(settings, "direct_dns_ipmatch", false) &&
        executable(IPMATCH) && executable(BIN) && ipmatch?.Version == 1;
    if (length(direct_rules ?? []) == 0 && !ip_enabled)
        return text;
    let config = common.parse_json(text);
    if (ip_enabled)
        config.__native_ipmatch = ipmatch;
    let scoped = false;
    for (let i in direct_rules ?? []) {
        let rule = config.dns.rules[i];
        if (rule?.source_mac_address != null || rule?.source_ip_cidr != null ||
            (type(rule?.inbound) == "array" && length(rule.inbound) == 1 && rule.inbound[0] == "system-dns-in")) {
            rule.__native_direct = true;
            scoped = true;
        }
    }
    if (!scoped && !ip_enabled)
        return text;
    if (((fs.stat(BIN)?.mode ?? 0) & 0111) == 0)
        die("Native Direct DNS requires /usr/bin/nexroute-direct-dns for the router architecture");
    if (!exec.ok([ "sh", "-c", "command -v conntrack" ]))
        die("Native Direct DNS requires the conntrack package");
    if (!common.ensure_dir(DIR) || !fs.chmod(DIR, 0700))
        die("Cannot create the native Direct DNS runtime directory");
    let input = DIR + "/input.json";
    let output = DIR + "/core.json";
    if (!common.write_file_atomic(input, sprintf("%J\n", config)))
        die("Cannot stage the native Direct DNS input");
    let interval = common.bool_option(settings, "list_update_enabled", true)
        ? common.option(settings, "update_interval", "1d") : "off";
    let result = exec.combined([ BIN, "integrated", "prepare", input, output, PENDING, DIR + "/cache",
        interval, state.ipv6_enabled() ? "1" : "0" ]);
    fs.unlink(input);
    let generated = fs.readfile(output);
    fs.unlink(output);
    if (result.status != 0 || generated == null || fs.stat(PENDING) == null) {
        fs.unlink(PENDING);
        die("Failed to prepare native Direct DNS: " + trim(result.output ?? ""));
    }
    return generated + "\n";
}

function active() {
    return fs.stat(ACTIVE) != null || fs.stat(PID) != null;
}

function changed() {
    return fs.readfile(PENDING) != fs.readfile(ACTIVE) || (fs.stat(PENDING) != null && !workers.running(spec()));
}

function mark_present(family) {
    return family == "-4" ? state.tproxy_marking_rule4_present(TABLE, MARK) : state.tproxy_marking_rule6_present(TABLE, MARK);
}

function mark_rule(family, operation) {
    return [ state.IP_BIN, family, "rule", operation, "fwmark", MARK + "/" + MARK, "table", TABLE, "priority", "105" ];
}

function ensure_routes() {
    if (fs.stat(ACTIVE) == null)
        return true;
    for (let family in state.ipv6_enabled() ? [ "-4", "-6" ] : [ "-4" ])
        if (!mark_present(family) && !exec.ok(mark_rule(family, "add")) && !mark_present(family))
            return false;
    return true;
}

function remove_routes() {
    let ok = true;
    for (let family in [ "-4", "-6" ])
        if (mark_present(family) && !exec.ok(mark_rule(family, "del")) && mark_present(family))
            ok = false;
    return ok;
}

function disarm() {
    exec.ok([ "nft", "flush", "set", "inet", constants.NFT_TABLE_NAME, "direct_dns_active" ]);
}

function clear_connections(plan, normal) {
    let ports = normal ? [ 1603, 1605 ] : [];
    for (let profile in plan?.Profiles ?? [])
        if (type(profile.Port) == "int" && profile.Port >= 16100 && profile.Port <= 16163)
            push(ports, profile.Port);
    for (let port in ports)
        for (let family in [ "ipv4", "ipv6" ])
            for (let proto in [ "udp", "tcp" ])
                exec.ok([ "conntrack", "-D", "-f", family, "-p", proto, "--dport", "53", "--reply-port-src", "" + port ]);
}

function stop_worker(clear) {
    if (!active()) {
        if (clear) {
            fs.unlink(PENDING);
            fs.unlink(HISTORY);
        }
        return true;
    }
    disarm();
    if (!workers.stop(spec()))
        return false;
    disarm();
    clear_connections(common.read_json_file(ACTIVE), false);
    let ok = remove_routes();
    if (clear) {
        fs.unlink(ACTIVE);
        fs.unlink(PENDING);
        fs.unlink(HISTORY);
    }
    return ok;
}

function activate() {
    if (fs.stat(PENDING) == null) {
        fs.unlink(ACTIVE);
        fs.unlink(HISTORY);
        return true;
    }
    if (!common.write_file_atomic(ACTIVE, fs.readfile(PENDING)))
        return false;
    if (!ensure_routes() || !workers.start(spec())) {
        disarm();
        workers.stop(spec());
        remove_routes();
        return false;
    }
    // Do not reset ordinary DNS flows of unrelated devices. Existing flows
    // naturally pick up the scoped redirect after their conntrack entry expires.
    return true;
}

function discard_pending() { fs.unlink(PENDING); }

return { prepare, active, changed, ensure_routes, stop_worker, activate, discard_pending, availability };
