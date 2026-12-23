let fs = require("fs");
let common = require("core.common");
let exec = require("core.exec");
let constants = require("core.constants");
let core_ip = require("core.ip");
let core_url = require("core.url");
let uci = require("core.uci");
let singbox_constants = require("singbox.constants");
let mask = require("diagnostics.mask");

const LOG_LINES = 50;

// logread's line: ctime, facility.level, then the message with its tag.
const CORE_LINE = /^.{24} [a-z]+\.[a-z]+ sing-box\[/;

let paths = {
    nexroute_config: "/etc/config/nexroute"
};

function output(argv) {
    return exec.output(argv) ?? "";
}

function log_tail() {
    let journal = require("service.journal");
    let left = { core: LOG_LINES, nexroute: LOG_LINES };
    let kept = [];
    let end = journal.size();
    let budget = journal.MAX_BYTES;
    // Scan backwards in bounded pages rather than splitting the entire journal.
    while (end > 0 && budget > 0 && (left.core > 0 || left.nexroute > 0)) {
        let page = journal.page_before(end);
        if (page == null || page.start >= end)
            break;
        let lines = filter(split(b64dec(page.chunk), "\n"), (line) => line != "");
        for (let i = length(lines) - 1; i >= 0 && (left.core > 0 || left.nexroute > 0); i--) {
            let category = match(lines[i], CORE_LINE) ? "core" : "nexroute";
            if (left[category] > 0) {
                left[category]--;
                unshift(kept, lines[i]);
            }
        }
        budget -= end - page.start;
        end = page.start;
    }
    return length(kept) == 0 ? "" : join("\n", kept) + "\n";
}

function chains(table) {
    return replace(table, /\tset [^\n]*\{\n(\t\t[^\n]*\n)*\t\}\n\n/g, "");
}

function server_hosts() {
    let result = [];
    for (let section in uci.section_objects(constants.NEXROUTE_CONFIG_NAME, "server"))
        for (let key in [ "public_host", "tls_server_name" ]) {
            let host = lc(trim(common.option(section, key, "")));
            if (host != "" && match(host, /[a-z]/) != null && index(host, ":") < 0)
                push(result, host);
        }
    return result;
}

// Public resolvers stay readable: which one the router asks matters to any DNS question.
function resolver_addresses(settings) {
    let result = [];
    for (let key in [ "dns_server", "bootstrap_dns_server" ])
        for (let server in common.list_option(settings, key)) {
            let host = core_url.host(server) || server;
            if (core_ip.valid_ip(host))
                push(result, host);
        }
    return result;
}

function report(visibility, checks) {
    let masked = visibility != "raw";
    let settings = uci.get_all(constants.NEXROUTE_CONFIG_NAME, "settings") ?? {};
    let sing_box = masked ? common.read_json_file(singbox_constants.config_path(settings)) : null;
    let hosts = masked ? sort(uniq([ ...mask.hosts(sing_box), ...server_hosts() ]), (a, b) => length(b) - length(a)) : [];
    let resolvers = resolver_addresses(settings);
    let text = (value) => masked ? mask.text(value, hosts, resolvers) : value;
    let names = (value) => masked ? mask.names(value, hosts) : value;
    let nexroute = fs.readfile(paths.nexroute_config) ?? "";

    return {
        checks: text(checks ?? ""),
        log: text(log_tail()),
        nexroute_config: names(masked ? mask.nexroute_config(nexroute) : nexroute),
        nftables: text(chains(output([ "nft", "-t", "list", "table", "inet", constants.NFT_TABLE_NAME ]))),
        ip_rules: text(output([ "ip", "-4", "rule" ]) + output([ "ip", "-6", "rule" ]))
    };
}

return { paths, report };
