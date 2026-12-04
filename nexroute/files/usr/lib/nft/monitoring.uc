// Read-only counters for traffic outside the Clash API. Never change marks or routing.
let fs = require("fs");
let common = require("core.common");
let exec = require("core.exec");
let constants = require("core.constants");

function count_rules(data) {
    if (type(data?.nftables) != "array")
        return null;
    let result = { packets: 0, bytes: 0 };
    for (let item in data.nftables) {
        let expressions = item.rule?.expr;
        if (type(expressions) != "array")
            continue;
        // The priority chains use unmarked accept for Direct/Bypass, and
        // mark-setting accept for captures. Do not count the latter twice.
        let accept = false, mark = false, counter = null;
        for (let expr in expressions) {
            if (index(keys(expr), "accept") >= 0)
                accept = true;
            if (index(keys(expr), "mangle") >= 0)
                mark = true;
            if (type(expr.counter) == "object")
                counter = expr.counter;
        }
        if (accept && !mark && counter != null) {
            result.packets += counter.packets ?? 0;
            result.bytes += counter.bytes ?? 0;
        }
    }
    return result;
}

function read_chain(chain) {
    return count_rules(common.parse_json(exec.output([ "nft", "-j", "list", "chain", "inet", constants.NFT_TABLE_NAME, chain ])));
}

function dns_stats() {
    let dir = "/var/run/nexroute/direct-dns/";
    let stats = common.read_json_file(dir + "stats.json");
    let pid = trim(fs.readfile(dir + "worker.pid") ?? "");
    if (type(stats) != "object" || pid != common.as_string(stats.pid) || !common.pid_alive(pid))
        return null;
    let age = common.now_seconds() - (stats.updated_at ?? 0);
    if (age < 0 || age > 15)
        return null;
    return { direct: stats.direct, core: stats.core, errors: stats.errors };
}

function snapshot() {
    let client = read_chain("priority_rules");
    let router = read_chain("priority_output_rules");
    return {
        routing: client == null || router == null ? null : {
            packets: client.packets + router.packets,
            bytes: client.bytes + router.bytes
        },
        dns: dns_stats()
    };
}

return { snapshot, count_rules };
