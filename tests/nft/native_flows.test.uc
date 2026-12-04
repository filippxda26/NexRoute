let t = require("t");
let flows = require("nft.native_flows");

let sets = { direct: { "11": true }, bypass: { "12": true }, forward: { "11": true, "12": true, "13": true }, output: { "14": true } };

t.test("reads numeric conntrack ids from nft JSON including timed elements", () => {
    let data = { nftables: [ { set: { name: "test", elem: [ 11, { elem: { val: 12, expires: 42 } } ] } } ] };
    t.eq(flows.read_ids(data, "test"), { "11": true, "12": true });
    t.eq(flows.read_ids(data, "missing"), null);
});

t.test("native flows require actual observation, preserve direction and byte counts", () => {
    let line = "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.5 dst=8.8.8.8 sport=12345 dport=443 packets=4 bytes=700 src=8.8.8.8 dst=203.0.113.1 sport=443 dport=12345 packets=9 bytes=1200 [ASSURED] mark=0 use=1 id=";
    let row = flows.parse_line(line + "11", sets);
    t.eq([ row.route, row.source, row.destination, row.upload, row.download, row.system ], [ "direct", "192.168.1.5", "8.8.8.8", 700, 1200, false ]);
    t.eq(flows.parse_line(line + "12", sets).route, "bypass");
    t.eq(flows.parse_line(line + "13", sets).route, "native");
    t.eq(flows.parse_line(line + "14", sets).system, true);
    t.eq(flows.parse_line(line + "99", sets), null);
    t.eq(flows.parse_line(replace(line, "mark=0", "mark=67108864") + "11", sets), null);
    t.eq(flows.parse_line(replace(line, "src=8.8.8.8", "src=192.168.1.1") + "11", sets), null);
});

t.test("IPv6 and disabled accounting do not invent byte counts", () => {
    let line = "ipv6 10 udp 17 70 src=2001:db8::1 dst=2001:db8::2 sport=15000 dport=443 src=2001:db8::2 dst=2001:db8::1 sport=443 dport=15000 mark=0 id=11";
    let row = flows.parse_line(line, sets);
    t.eq(row.network, "udp");
    t.ok(!exists(row, "upload") && !exists(row, "download"));
    t.eq(flows.parse_dump([ line + "\n" + line ], sets, true).total, 1);
    t.eq(flows.parse_dump([ line ], sets, false).complete, false);
});

t.done();
