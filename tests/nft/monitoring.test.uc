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

t.done();
