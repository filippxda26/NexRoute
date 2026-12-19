let t = require("t");
let auto = require("service.auto_quic");
let route = require("singbox.route");

function flow(id, network, down, host, source, chains) {
    return {
        id, upload: 2400, download: down,
        chains: chains ?? [ "proxy" ],
        metadata: { type: "TProxy", host: host ?? "static.example.com", sourceIP: source ?? "192.168.1.2",
            network, destinationPort: "443" }
    };
}

t.test("automatic fallback is opt-in and global disable wins", () => {
    t.eq(auto.enabled({}), false);
    t.eq(auto.enabled({ auto_quic: "1", disable_quic: "1" }), false);
    let configured = route.config({ auto_quic: "1" });
    t.eq(configured.rule_set[0].path, auto.paths.rules);
    t.eq(configured.rules[length(configured.rules) - 1].protocol, "quic");
    t.eq(configured.rules[length(configured.rules) - 1].rule_set, auto.TAG);
    t.eq(length(route.config({ auto_quic: "1", disable_quic: "1" }).rule_set), 0);
});

t.test("two separate unanswered flows plus TCP on the same route learn only an exact domain", () => {
    let state = auto.fresh();
    let tcp = flow("tcp", "tcp", 2400);
    let first = flow("a", "udp", 0);
    let second = flow("b", "udp", 0);
    auto.step(state, [ tcp, first ], 100);
    auto.step(state, [ tcp, first ], 105);
    auto.step(state, [ tcp, second ], 110);
    t.eq(auto.rules(state, 110).rules, []);
    auto.step(state, [ tcp, second ], 115);
    auto.step(state, [ tcp ], 120);
    t.eq(auto.rules(state, 120), { version: 1, rules: [ {
        domain: [ "static.example.com" ], network: "udp", port: [ 443 ]
    } ] });
    t.eq(auto.rules(state, 120 + auto.RETRY).rules, []);
    auto.step(state, [ tcp ], 120 + auto.RETRY);
    t.eq(auto.rules(state, 120 + auto.RETRY).rules, []);
});

t.test("a working UDP flow, an unavailable API, or a different TCP route does not justify blocking", () => {
    for (let mode in [ "udp", "missing", "route" ]) {
        let state = auto.fresh();
        let tcp = flow("tcp", "tcp", 2400, null, null, mode == "route" ? [ "other" ] : null);
        let a = flow("a", "udp", 0);
        let b = flow("b", "udp", 0);
        auto.step(state, [ tcp, a ], 100);
        auto.step(state, [ tcp, a ], 105);
        auto.step(state, [ tcp, b ], 110);
        auto.step(state, [ tcp, b ], 115);
        auto.step(state, mode == "missing" ? null : mode == "udp" ? [ tcp, flow("c", "udp", 1200) ] : [ tcp ], 120);
        t.eq(auto.rules(state, 120).rules, []);
    }
});

t.test("non-domain values and local names are ignored", () => {
    for (let host in [ "192.168.0.1", "2001:db8::1", "router.lan", "a..com", "foo.local" ])
        t.eq(auto.domain(host), "");
    t.eq(auto.domain("STATIC.Example.COM."), "static.example.com");
});

t.done();
