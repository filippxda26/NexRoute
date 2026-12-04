let t = require("t");
let flows = require("nft.direct_flows");

let ids = { "11": true };

t.test("reads timed nft observation ids", () => {
    let data = { nftables: [ { set: { name: "test", elem: [ 11, { elem: { val: 12, expires: 42 } } ] } } ] };
    t.eq(flows.read_ids(data, "test"), { "11": true, "12": true });
    t.eq(flows.read_ids(data, "missing"), null);
});

t.test("only observed forwarded flows are shown, with original endpoints and accounting", () => {
    let line = "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.5 dst=8.8.8.8 sport=12345 dport=443 packets=4 bytes=700 src=8.8.8.8 dst=203.0.113.1 sport=443 dport=12345 packets=9 bytes=1200 [ASSURED] mark=0 use=1 id=";
    let row = flows.parse_line(line + "11", ids);
    t.eq([ row.source, row.destination, row.upload, row.download ], [ "192.168.1.5", "8.8.8.8", 700, 1200 ]);
    t.eq(flows.parse_line(line + "99", ids), null);
    t.eq(flows.parse_line(replace(line, "mark=0", "mark=67108864") + "11", ids), null);
    t.eq(flows.parse_line(replace(line, "src=8.8.8.8", "src=192.168.1.1") + "11", ids), null);
});

t.test("IPv6, duplicate rows and absent accounting", () => {
    let line = "ipv6 10 udp 17 70 src=2001:db8::1 dst=2001:db8::2 sport=15000 dport=443 src=2001:db8::2 dst=2001:db8::1 sport=443 dport=15000 mark=0 id=11";
    let row = flows.parse_line(line, ids);
    t.eq(row.network, "udp");
    t.ok(!exists(row, "upload") && !exists(row, "download"));
    t.eq(length(flows.parse_dump([ line + "\n" + line ], ids, true).flows), 1);
    t.eq(flows.parse_dump([ line ], ids, false).complete, false);
});

t.done();
