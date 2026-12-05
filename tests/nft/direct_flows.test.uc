let t = require("t");
let flows = require("nft.direct_flows");

t.test("direct transport snapshot retains original tuples and optional accounting", () => {
    let rows = flows.parse("ipv4 2 tcp 6 100 ESTABLISHED src=192.168.1.101 dst=85.175.96.254 sport=54321 dport=443 packets=2 bytes=100 src=85.175.96.254 dst=192.0.2.2 sport=443 dport=54321 packets=3 bytes=200 mark=1073741824 id=42\n" +
        "ipv6 10 udp 17 25 src=2001:db8::1 dst=2001:db8::2 sport=12345 dport=443 src=2001:db8::2 dst=2001:db8::1 sport=443 dport=12345 mark=1073741824 id=43\n" +
        "ipv4 2 tcp 6 2 TIME_WAIT src=192.168.1.101 dst=85.175.96.254 sport=54322 dport=443 mark=1073741824 id=44\n");
    t.eq(length(rows), 2);
    t.eq(rows[0].sourceIP, "192.168.1.101");
    t.eq(rows[0].destinationIP, "85.175.96.254");
    t.eq(rows[0].upload, 100);
    t.eq(rows[0].download, 200);
    t.eq(rows[1].network, "udp");
    t.eq(rows[1].upload, null);
});

t.done();
