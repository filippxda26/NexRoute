// Observe only original TCP/UDP packets actually forwarded from configured client interfaces.
// No packet/connection marks, NAT, routing decisions or DNS settings are changed.
let constants = require("core.constants");
let common = require("core.common");
let exec = require("core.exec");
let ip = require("core.ip");
let fs = require("fs");
let singbox = require("singbox.constants");

const TABLE = constants.NFT_TABLE_NAME;
const SET = "nexroute_mon_forward";
const CHAIN = "native_monitor_forward";
const CAPACITY = 16384;
const MAX_ROWS = 256;
const MAX_JSON = 48000;

function observer_script() {
    let lines = [
        "add set inet " + TABLE + " " + SET + " { typeof ct id; flags dynamic,timeout; timeout 1d; size " + CAPACITY + "; }",
        "add chain inet " + TABLE + " " + CHAIN + " { type filter hook forward priority 1; policy accept; }"
    ];
    let tracked = "meta l4proto { tcp, udp } ct direction original ct state { new, established, related } ct mark & 0x14000000 == 0 ct status & dnat == 0 ";
    for (let pair in [ [ "ip", constants.NFT_LOCALV4_SET_NAME, singbox.FAKEIP_INET4_RANGE ], [ "ip6", constants.NFT_LOCALV6_SET_NAME, singbox.FAKEIP_INET6_RANGE ] ])
        push(lines, "add rule inet " + TABLE + " " + CHAIN + " iifname @" + constants.NFT_INTERFACE_SET_NAME + " " + pair[0] + " daddr != @" + pair[1] + " " + pair[0] + " daddr != " + pair[2] + " " + tracked + "update @" + SET + " { ct id }");
    return join("\n", lines) + "\n";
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

function parse_line(line, ids) {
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
    if (ids[id] != true)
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
    let row = {
        id: join("|", [ id, fields[0], fields[2], a.src, a.dst, a.sport, a.dport ]),
        source: a.src, destination: a.dst, sourcePort: int(a.sport), destinationPort: int(a.dport),
        network: fields[2]
    };
    if (match(a.bytes ?? "", /^[0-9]+$/))
        row.upload = int(a.bytes);
    if (match(b.bytes ?? "", /^[0-9]+$/))
        row.download = int(b.bytes);
    return row;
}

function parse_dump(texts, ids, complete) {
    let rows = [], seen = {}, total = 0, size = 0;
    for (let text in texts)
        for (let line in split(text, "\n")) {
            let row = parse_line(line, ids);
            if (row == null || seen[row.id])
                continue;
            seen[row.id] = true;
            total++;
            let bytes = length(sprintf("%J", row)) + 1;
            if (length(rows) < MAX_ROWS && size + bytes <= MAX_JSON) {
                push(rows, row);
                size += bytes;
            }
        }
    return { flows: rows, complete: complete && total == length(rows) };
}

function snapshot() {
    let raw = common.parse_json(exec.output([ "nft", "-j", "-a", "list", "set", "inet", TABLE, SET ]));
    let ids = read_ids(raw, SET);
    if (ids == null)
        return null;
    let generation = null;
    for (let entry in raw.nftables)
        if (entry.set?.name == SET && entry.set.handle != null)
            generation = "" + entry.set.handle;
    let complete = length(keys(ids)) < CAPACITY;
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
    let result = parse_dump(texts, ids, complete);
    result.generation = generation;
    return result;
}

return { observer_script, read_ids, parse_line, parse_dump, snapshot };
