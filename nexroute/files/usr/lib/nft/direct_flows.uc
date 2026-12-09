// Report only tracked TCP/UDP flows marked by an opted-in Direct section.
// Never infer Direct from unmarked traffic, ordinary Bypass or a DNS reply.
// No conntrack entries are changed here.
let exec = require("core.exec");
let core_ip = require("core.ip");

const MARK = "0x40000000/0x54000000";
const LIMIT = 2048;

function parse(text) {
    let rows = [];
    for (let line in split(text ?? "", "\n")) {
        // Check the same mask as the kernel query, including on malformed or
        // unexpected output. Either sing-box capture bit excludes the flow.
        let mark = match(line, /\bmark=([0-9]+)\b/);
        if (!mark || (int(mark[1]) & 0x54000000) != 0x40000000)
            continue;
        let proto = match(line, /\b(tcp|udp)\s+[0-9]+\s+[0-9]+\s/);
        if (!proto || match(line, /\b(TIME_WAIT|CLOSE)\b/))
            continue;
        let tuple = match(line, /\bsrc=([^ ]+) dst=([^ ]+) sport=([0-9]+) dport=([0-9]+)/);
        let id = match(line, /\bid=([0-9]+)\b/);
        if (!tuple || !id || !core_ip.valid_ip(tuple[1]) || !core_ip.valid_ip(tuple[2]))
            continue;
        if (int(tuple[3]) > 65535 || int(tuple[4]) > 65535 || int(tuple[4]) == 53)
            continue;
        let counters = match(line, /\bbytes=([0-9]+).*\bbytes=([0-9]+)/);
        let row = {
            id: join("|", [ id[1], proto[1], tuple[1], tuple[2], tuple[3], tuple[4] ]),
            sourceIP: tuple[1], destinationIP: tuple[2],
            sourcePort: tuple[3], destinationPort: tuple[4], network: proto[1]
        };
        if (counters) {
            row.upload = int(counters[1]);
            row.download = int(counters[2]);
        }
        push(rows, row);
        // A partial snapshot must not be interpreted as closed connections.
        if (length(rows) > LIMIT)
            return null;
    }
    return rows;
}

function family(name) {
    let result = exec.capture([ "conntrack", "-L", "-f", name, "-o", "extended,id", "--mark", MARK ]);
    return result.status == 0 ? parse(result.stdout) : null;
}

function snapshot() {
    return { ipv4: family("ipv4"), ipv6: family("ipv6") };
}

return { parse, snapshot };
