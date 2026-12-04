// Read only the bounded DNS history of the existing helper and core's recent DNS log.
let fs = require("fs");
let common = require("core.common");
let exec = require("core.exec");

let paths = { dir: "/var/run/nexroute/direct-dns/" };

function native_events() {
    let stats = common.read_json_file(paths.dir + "dns-history.json");
    let pid = trim(fs.readfile(paths.dir + "worker.pid") ?? "");
    if (type(stats) != "object" || pid != common.as_string(stats.pid) || !common.pid_alive(pid))
        return [];
    let age = common.now_seconds() - (stats.updated_at ?? 0);
    if (age < 0 || age > 15)
        return [];
    let events = common.array_or_empty(stats.events);
    return slice(events, max(0, length(events) - 128));
}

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
    return {
        events: native_events(),
        coreLogs: core_lines(exec.output([ "logread", "-l", "400", "-e", "^sing-box" ]))
    };
}

return { paths, native_events, core_lines, snapshot };
