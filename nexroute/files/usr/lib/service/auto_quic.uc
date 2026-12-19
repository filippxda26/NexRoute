// Conservative passive QUIC fallback. The Clash API reports bytes, not handshake
// outcomes. Only repeated unanswered UDP/443 flows with TCP evidence from the
// same source and route qualify. No external probes or payload inspection.
let fs = require("fs");
let common = require("core.common");
let exec = require("core.exec");
let uci = require("core.uci");
let clash = require("singbox.clash_api");

let paths = {
    rules: "/etc/nexroute/no-quic.json",
    state: "/var/run/nexroute/auto-quic.json"
};
const TAG = "nexroute-auto-quic";
const WINDOW = 300;
const RETRY = 3600;
const MIN_AGE = 5;
const MAX_GAP = 20;
const MAX_ACTIVE = 512;
const MAX_SCOPES = 256;
const MAX_BLOCKED = 128;

function enabled(settings) {
    return common.bool_option(settings, "auto_quic", false) &&
        !common.bool_option(settings, "disable_quic", false);
}

function domain(value) {
    let host = lc(trim(common.as_string(value)));
    if (length(host) > 253 || !match(host, /[.]/))
        return "";
    // Do not learn IP literals, local names, or malformed DNS names.
    host = replace(host, /[.]$/, "");
    let labels = split(host, ".");
    if (!match(labels[length(labels) - 1], /[a-z]/) ||
        index([ "local", "lan", "localhost", "invalid", "arpa", "internal", "home" ], labels[length(labels) - 1]) >= 0)
        return "";
    for (let label in labels)
        if (length(label) > 63 || !match(label, /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/))
            return "";
    return host;
}

function fresh() {
    return { at: 0, pending: {}, scopes: {}, good: {}, blocked: {} };
}

function prune(state, now) {
    for (let host in state.blocked)
        if (state.blocked[host] <= now || state.blocked[host] > now + RETRY)
            delete state.blocked[host];
    for (let host in state.good)
        if (now - state.good[host] > WINDOW || state.good[host] > now)
            delete state.good[host];
    for (let key in state.scopes)
        if (now - state.scopes[key].at > WINDOW || state.scopes[key].at > now)
            delete state.scopes[key];
    if (now - state.at > MAX_GAP || state.at > now)
        state.pending = {};
}

function observation(row) {
    let m = row?.metadata;
    let host = domain(m?.host);
    let source = common.as_string(m?.sourceIP);
    let id = common.as_string(row?.id);
    let network = lc(common.as_string(m?.network));
    let inbound = lc(common.as_string(m?.type));
    let chains = row?.chains;
    if (host == "" || source == "" || length(source) > 64 ||
        id == "" || length(id) > 128 || common.as_string(m?.destinationPort) != "443" ||
        index(inbound, "tproxy") < 0 || (network != "tcp" && network != "udp") ||
        type(chains) != "array" || length(chains) == 0 ||
        type(row.upload) != "int" && type(row.upload) != "double" ||
        type(row.download) != "int" && type(row.download) != "double" ||
        row.upload < 0 || row.download < 0)
        return null;
    let key = sprintf("%J", [ host, source, chains ]);
    if (length(key) > 1024)
        return null;
    return { id, host, key, network, upload: row.upload, download: row.download };
}

function scope(state, entry, now) {
    let found = state.scopes[entry.key];
    if (found == null) {
        if (length(keys(state.scopes)) >= MAX_SCOPES)
            return null;
        found = { host: entry.host, at: now, tcp: null, failures: [] };
        state.scopes[entry.key] = found;
    }
    found.at = now;
    return found;
}

function note_good(state, host, now) {
    if (state.good[host] != null || length(keys(state.good)) < MAX_SCOPES)
        state.good[host] = now;
    delete state.blocked[host];
    for (let key in state.scopes)
        if (state.scopes[key].host == host)
            state.scopes[key].failures = [];
}

// A missing or incomplete snapshot is not evidence that connections failed.
function step(state, rows, now) {
    prune(state, now);
    if (type(rows) != "array" || length(rows) > 1500) {
        state.pending = {};
        state.at = now;
        return state;
    }
    let previous = state.pending;
    let next = {};
    let seen = {};
    // First collect successes; a functioning UDP route vetoes a domain-wide block.
    for (let row in rows) {
        let entry = observation(row);
        if (entry == null)
            continue;
        seen[entry.id] = true;
        if (entry.network == "udp" && entry.download > 0) {
            note_good(state, entry.host, now);
            continue;
        }
        if (state.blocked[entry.host] != null)
            continue;
        if (entry.network == "tcp") {
            if (entry.upload > 0 && entry.download >= 1024) {
                let found = scope(state, entry, now);
                if (found != null)
                    found.tcp = now;
            }
            continue;
        }
        if (entry.upload < 1200 || length(keys(next)) >= MAX_ACTIVE)
            continue;
        let old = previous[entry.id];
        next[entry.id] = { host: entry.host, key: entry.key, first: old?.first ?? now, last: now };
    }
    for (let id in previous) {
        let old = previous[id];
        // Count only a vanished flow that was observed for at least one full poll.
        // Repeated snapshots of a single flow never count as separate failures.
        if (seen[id] || old.last - old.first < MIN_AGE || now - old.last > MAX_GAP ||
            state.good[old.host] != null || state.blocked[old.host] != null)
            continue;
        let found = scope(state, old, now);
        if (found == null)
            continue;
        found.failures = filter(found.failures, (at) => now - at <= WINDOW);
        if (length(found.failures) < 2)
            push(found.failures, now);
    }
    for (let key in state.scopes) {
        let found = state.scopes[key];
        found.failures = filter(found.failures, (at) => now - at <= WINDOW);
        if (found.tcp == null || now - found.tcp > WINDOW ||
            length(found.failures) < 2 || state.good[found.host] != null ||
            state.blocked[found.host] != null || length(keys(state.blocked)) >= MAX_BLOCKED)
            continue;
        state.blocked[found.host] = now + RETRY;
        for (let other in state.scopes)
            if (state.scopes[other].host == found.host)
                state.scopes[other].failures = [];
    }
    state.pending = next;
    state.at = now;
    return state;
}

function rules(state, now) {
    let hosts = sort(filter(keys(state.blocked), (host) =>
        domain(host) == host && state.blocked[host] > now && state.blocked[host] <= now + RETRY));
    return { version: 1, rules: length(hosts) > 0 ? [ { domain: hosts, network: "udp", port: [ 443 ] } ] : [] };
}

function load() {
    let size = fs.stat(paths.state)?.size;
    if (size == null || size > 2 * 1024 * 1024)
        return fresh();
    let state = common.read_json_file(paths.state);
    if (type(state) != "object" || type(state.at) != "int" ||
        type(state.pending) != "object" || type(state.scopes) != "object" ||
        type(state.good) != "object" || type(state.blocked) != "object")
        return fresh();
    return state;
}

function publish(state, now) {
    let text = sprintf("%J\n", rules(state, now));
    return fs.readfile(paths.rules) == text || common.write_file_atomic(paths.rules, text);
}

// Create an empty list before the first configuration check; discard old entries
// after a reboot, since the volatile evidence and its timestamps are gone.
function prepare() {
    return publish(load(), common.now_seconds());
}

function sample() {
    let settings = uci.get_all("nexroute", "settings") ?? {};
    if (!enabled(settings))
        return;
    let now = common.now_seconds();
    let rows = null;
    try {
        let response = clash.request("GET", "/connections", "");
        if (response.status == 200)
            rows = common.parse_json(response.body)?.connections;
    }
    catch (e) {}
    let state = step(load(), rows, now);
    if (!common.write_file_atomic(paths.state, sprintf("%J\n", state)) || !publish(state, now))
        exec.log("warn", "Automatic QUIC: could not save the learned rule set");
}

if (ARGV[0] == "run" && (sourcepath(1) == null || sourcepath(1) == "")) {
    sample();
    exit(0);
}

return { paths, TAG, RETRY, enabled, domain, fresh, step, rules, prepare };
