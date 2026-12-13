let t = require("t");
let stub = require("stub");
let fs = require("fs");
let history = require("nft.dns_history");

t.test("DNS history excludes unrelated messages and other services", () => {
    let lines = [
        "daemon.info sing-box[123]: DEBUG [123 0ms] dns: exchange example.com. IN A",
        "daemon.info sing-box[123]: DEBUG [123 0ms] dns: match[0] => route(dnsmasq-server)",
        "daemon.info sing-box[123]: DEBUG [123 1ms] dns: exchanged example.com NOERROR 60",
        "daemon.info sing-box[123]: INFO router: ordinary connection",
        "user.notice nexroute: dns: exchange other.com. IN A"
    ];
    t.eq(history.core_lines(join("\n", lines)), slice(lines, 0, 3));
    t.eq(history.core_lines(null), []);
});

t.test("completed native DNS history remains available without a live worker", () => {
    let original = history.paths.dir;
    history.paths.dir = stub.tmpdir() + "/";
    let events = [ { id: "past", domain: "example.com" } ];
    fs.writefile(history.paths.dir + "dns-history.json", sprintf("%J", { pid: 999999, updated_at: 1, events, active: [ { id: "in-flight" } ] }));
    t.eq(history.native_events(), events);
    t.eq(history.native_snapshot().active, []);
    fs.unlink(history.paths.dir + "dns-history.json");
    t.eq(history.native_events(), []);
    history.paths.dir = original;
});

t.done();
