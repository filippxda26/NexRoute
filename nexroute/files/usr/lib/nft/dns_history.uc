// Read only the bounded DNS history of the existing helper and core's recent DNS log.
let fs = require("fs");
let common = require("core.common");
let exec = require("core.exec");

let paths = { dir: "/var/run/nexroute/direct-dns/" };

function native_snapshot() {
    let path = paths.dir + "dns-history.json";
    let size = fs.stat(path)?.size;
    let empty = { events: [], active: [] };
    if (size == null || size > 256 * 1024)
        return empty;
    let stats = common.read_json_file(path);
    if (type(stats) != "object")
        return empty;
    let events = common.array_or_empty(stats.events);
    let active = [];
    // Completed history survives restarts; in-flight rows must belong to
    // the current live worker and a recent publication.
    let pid = trim(fs.readfile(paths.dir + "worker.pid") ?? "");
    let age = common.now_seconds() - (stats.updated_at ?? 0);
    if (pid != "" && pid == common.as_string(stats.pid) && common.pid_alive(pid) && age >= 0 && age <= 2) {
        let pending = common.array_or_empty(stats.active);
        active = slice(pending, max(0, length(pending) - 128));
    }
    return { events: slice(events, max(0, length(events) - 128)), active };
}

function native_events() { return native_snapshot().events; }

// Do not enable verbose logging globally or send unrelated log messages to the UI.
function core_lines(text) {
    let lines = [], budget = 32000;
    let input = split(text ?? "", "\n");
    for (let i = length(input) - 1; i >= 0; i--) {
        let line = input[i];
        if (!match(line, /sing-box\[[0-9]+\]:/))
            continue;
        if (!match(line, /dns: (exchange |match\[|exchanged |cached |optimistic |response rejected|exchange failed)|inbound\/direct\[/))
            continue;
        let size = length(line) + 1;
        if (size > budget)
            break;
        budget -= size;
        unshift(lines, line);
    }
    return lines;
}

function snapshot() {
    let result = native_snapshot();
    result.coreLogs = core_lines(exec.output([ "logread", "-l", "400", "-e", "^sing-box" ]));
    result.coreLogTimezone = trim(exec.output([ "date", "+%z" ]) ?? "");
    result.nativeDirect = require("nft.direct_flows").snapshot();
    return result;
}

return { paths, native_events, native_snapshot, core_lines, snapshot };
