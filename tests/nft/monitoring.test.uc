let t = require("t");
let monitoring = require("nft.monitoring");

t.test("native monitoring counts unmarked accepts but not core captures", () => {
    let data = { nftables: [
        { metainfo: {} },
        { rule: { expr: [ { counter: { packets: 7, bytes: 700 } }, { accept: null } ] } },
        { rule: { expr: [ { mangle: {} }, { counter: { packets: 9, bytes: 900 } }, { accept: null } ] } },
        { rule: { expr: [ { counter: { packets: 3, bytes: 300 } }, { accept: null } ] } },
        { rule: { expr: [ { counter: { packets: 20, bytes: 2000 } }, { drop: null } ] } }
    ] };
    t.eq(monitoring.count_rules(data), { packets: 10, bytes: 1000 });
    t.eq(monitoring.count_rules({ nftables: [] }), { packets: 0, bytes: 0 });
    t.eq(monitoring.count_rules(null), null);
});

t.test("large native monitoring responses remain bounded and disclose partial flow data", () => {
    let events = [], flows = [];
    for (let i = 0; i < 512; i++) {
        push(events, { id: i, domain: sprintf("%0250d", i) });
        push(flows, { id: i, source: sprintf("%0250d", i) });
    }
    let result = monitoring.bound_snapshot({ dns: { events }, connections: { flows, total: 512, complete: true } });
    t.ok(length(sprintf("%J", result)) < 131072);
    t.ok(length(result.dns.events) < 512);
    t.eq(result.dns.events[length(result.dns.events) - 1].id, 511);
    t.eq(result.connections.complete, false);
    t.eq(result.connections.total, 512);
});

t.done();
