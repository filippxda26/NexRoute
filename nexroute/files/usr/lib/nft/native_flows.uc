// Native monitoring uses observation-only nft sets, not packet or connection marks.
// A flow is classified only after it reaches a forward/output hook, never merely
// because it lacks a TProxy mark. The optional transaction can be rolled back.
let constants = require("core.constants");
let common = require("core.common");
let exec = require("core.exec");
let ip = require("core.ip");
let fs = require("fs");

const TABLE = constants.NFT_TABLE_NAME;
const PREFIX = "add rule inet " + TABLE + " ";
const SETS = [ "nexroute_mon_direct", "nexroute_mon_bypass", "nexroute_mon_forward", "nexroute_mon_output" ];
const MAX_ROWS = 512;
const CAPACITY = 16384;

function instrument(lines, actions) {
    let result = [ lines[0] ];
    for (let name in SETS)
        push(result, "add set inet " + TABLE + " " + name + " { typeof ct id; flags dynamic,timeout; timeout 1d; size " + CAPACITY + "; }");
    for (let i = 1; i < length(lines); i++) {
        let action = actions["" + i];
        if (action == "direct" || action == "bypass") {
            // Repeat exactly the same selector as the accepting rule. The
            // observation rule has no verdict, including when its set is full.
            let prefix = substr(lines[i], 0, length(lines[i]) - length("counter accept"));
            push(result, prefix + "ct direction original ct state { new, established, related } update @nexroute_mon_" + action + " { ct id }");
        }
        push(result, lines[i]);
    }
    let tracked = "meta l4proto { tcp, udp } ct direction original ct state { new, established, related } ct mark & 0x14000000 == 0 ct status & dnat == 0 ";
    push(result, "add chain inet " + TABLE + " native_monitor_forward { type filter hook forward priority 1; policy accept; }");
    for (let pair in [ [ "ip", constants.NFT_LOCALV4_SET_NAME ], [ "ip6", constants.NFT_LOCALV6_SET_NAME ] ])
        push(result, PREFIX + "native_monitor_forward iifname @" + constants.NFT_INTERFACE_SET_NAME + " " + pair[0] + " daddr != @" + pair[1] + " " + tracked + "update @nexroute_mon_forward { ct id }");
    push(result, "add chain inet " + TABLE + " native_monitor_output { type filter hook output priority 1; policy accept; }");
    // Only router-originated flows explicitly matched by a native rule; do not
    // attribute unrelated local daemons or sing-box's upstream sockets to it.
    for (let name in [ SETS[0], SETS[1] ])
        push(result, PREFIX + "native_monitor_output oifname != lo meta mark & 0x38000000 == 0 " + tracked + "ct id @" + name + " update @nexroute_mon_output { ct id }");
    return join("\n", result) + "\n";
}

function id_value(value) {
    if (type(value) == "int" && value >= 0 && value <= 4294967295)
        return "" + value;
    if (type(value) == "string" && match(value, /^[0-9]+$/) && int(value) <= 4294967295)
        return "" + int(value);
    if (type(value) == "string" && match(value, /^0x[0-9a-fA-F]{1,8}$/)) {
        let n = 0;
        for (let i = 2; i < length(value); i++)
            n = n * 16 + index("0123456789abcdef", lc(substr(value, i, 1)));
        return "" + n;
    }
    return null;
}

function read_ids(data, name) {
    if (type(data?.nftables) != "array")
        return null;
    let ids = {};
    let found = false;
    for (let entry in data.nftables) {
        let set = entry.set ?? entry.element;
        if (set?.name != name)
            continue;
        found = true;
        for (let item in set.elem ?? []) {
            let value = type(item) == "object" ? (item.elem?.val ?? item.val) : item;
            let id = id_value(value);
            if (id == null)
                return null;
            ids[id] = true;
        }
    }
    return found ? ids : null;
}

function parse_line(line, sets) {
    let fields = split(trim(line), /\s+/);
    if (length(fields) < 10 || index([ "ipv4", "ipv6" ], fields[0]) < 0 || index([ "tcp", "udp" ], fields[2]) < 0)
        return null;
    let tuples = [ {}, {} ];
    let part = -1, id = null, mark = 0;
    for (let field in fields) {
        let kv = match(field, /^([^=]+)=(.+)$/);
        if (!kv)
            continue;
        if (kv[1] == "id")
            id = id_value(kv[2]);
        else if (kv[1] == "mark")
            mark = int(kv[2]);
        else if (kv[1] == "src") {
            part++;
            if (part > 1)
                return null;
            tuples[part].src = kv[2];
        }
        else if (part >= 0 && index([ "dst", "sport", "dport", "bytes" ], kv[1]) >= 0)
            tuples[part][kv[1]] = kv[2];
    }
    if (id == null || part != 1 || (mark & 0x14000000) != 0)
        return null;
    let forward = sets.forward[id] == true, system = sets.output[id] == true;
    if (!forward && !system)
        return null;
    let a = tuples[0], b = tuples[1];
    let family = fields[0] == "ipv4" ? 4 : 6;
    if (ip.ip_family(a.src) != family || ip.ip_family(a.dst) != family ||
        ip.ip_family(b.src) != family || ip.ip_family(b.dst) != family)
        return null;
    for (let tuple in tuples)
        for (let key in [ "sport", "dport" ])
            if (!match(tuple[key] ?? "", /^[0-9]+$/) || int(tuple[key]) > 65535)
                return null;
    // Reject destination translations even if an old observed ID is reused.
    if (a.dst != b.src || a.dport != b.sport)
        return null;
    let direct = sets.direct[id] == true, bypass = sets.bypass[id] == true;
    let route = direct && !bypass ? "direct" : bypass && !direct ? "bypass" : "native";
    let row = {
        id: join("|", [ id, fields[0], fields[2], a.src, a.dst, a.sport, a.dport ]),
        source: a.src, destination: a.dst, sourcePort: int(a.sport), destinationPort: int(a.dport),
        network: fields[2], system: system && !forward, route
    };
    if (match(a.bytes ?? "", /^[0-9]+$/))
        row.upload = int(a.bytes);
    if (match(b.bytes ?? "", /^[0-9]+$/))
        row.download = int(b.bytes);
    return row;
}

function parse_dump(texts, sets, complete) {
    let rows = [], seen = {}, total = 0;
    for (let text in texts)
        for (let line in split(text, "\n")) {
            let row = parse_line(line, sets);
            if (row == null || seen[row.id])
                continue;
            seen[row.id] = true;
            total++;
            if (length(rows) < MAX_ROWS)
                push(rows, row);
        }
    return { flows: rows, total, complete: complete && total <= MAX_ROWS };
}

function set_handle(data, name) {
    for (let entry in data?.nftables ?? [])
        if (entry.set?.name == name)
            return entry.set.handle ?? null;
    return null;
}

function snapshot() {
    let sets = {};
    let handles = [];
    let complete = true;
    for (let i = 0; i < length(SETS); i++) {
        let raw = common.parse_json(exec.output([ "nft", "-j", "-a", "list", "set", "inet", TABLE, SETS[i] ]));
        let ids = read_ids(raw, SETS[i]);
        push(handles, set_handle(raw, SETS[i]));
        if (ids == null)
            return null;
        sets[ [ "direct", "bypass", "forward", "output" ][i] ] = ids;
        if (length(keys(ids)) >= CAPACITY)
            complete = false;
    }
    let texts = [];
    for (let family in [ "ipv4", "ipv6" ]) {
        let result = exec.capture([ "conntrack", "-L", "-f", family, "-o", "extended,id" ]);
        if (result.status == 0)
            push(texts, result.stdout);
        else if (family == "ipv4" || fs.stat("/proc/sys/net/ipv6") != null)
            complete = false;
    }
    if (length(texts) == 0)
        return null;
    let result = parse_dump(texts, sets, complete);
    // Rebuilding the table forgets observations; do not report those flows as
    // closed merely because the observer was replaced.
    result.generation = index(handles, null) < 0 ? join(":", handles) : null;
    return result;
}

return { instrument, read_ids, parse_line, parse_dump, snapshot };
