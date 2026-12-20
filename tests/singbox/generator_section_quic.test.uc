let t = require("t");
let fixture = require("fixture");
let q = require("sbconfig");
let generator = require("singbox.generator");

function build(sections, settings, servers) {
    fixture.seed({ settings: fixture.settings(settings), section: sections, server: servers ?? [] });
    return generator.build({ service_address: "127.0.0.1" });
}

function connection(name, extra) {
    return { ".name": name, action: "connection", outbound_jsons: [ '{"type":"direct"}' ], ...(extra ?? {}) };
}

t.test("Connection rejects only its own QUIC before its unchanged normal route", () => {
    let config = build([
        connection("earlier", { destinations: "full:other.example" }),
        connection("chosen", { destinations: "full:static.example.com", disable_quic: "1",
            ports: [ "443" ], source_ip_cidr: [ "192.168.1.2/32" ] }),
        connection("later", { destinations: "example.com" })
    ]);
    let rejects = filter(config.route.rules, (r) => r.protocol == "quic");
    t.eq(length(rejects), 1);
    let reject = rejects[0];
    t.eq([ reject.action, reject.outbound, reject.domain, reject.port, reject.source_ip_cidr ],
        [ "reject", null, [ "static.example.com" ], [ 443 ], "192.168.1.2/32" ]);
    t.ok(q.has(reject.inbound, "tproxy-in") && q.has(reject.inbound, "tproxy6-in"));
    let at = q.route_rule_index(config, (r) => r.protocol == "quic");
    let ordinary = config.route.rules[at + 1];
    t.eq([ ordinary.action, ordinary.outbound, ordinary.protocol, ordinary.domain, ordinary.port, ordinary.source_ip_cidr ],
        [ "route", "chosen", null, reject.domain, reject.port, reject.source_ip_cidr ]);
    t.ok(q.route_rule_index(config, (r) => r.outbound == "earlier" && q.has(r.domain, "other.example")) < at);
    t.ok(q.route_rule_index(config, (r) => r.outbound == "later") > at);
    t.ok(q.dns_rule(config, (r) => q.has(r.domain, "static.example.com") && r.server == "fakeip-server") != null);
});

t.test("QUIC-only Block falls through, regular Block still rejects all protocols", () => {
    let sections = [
        { ".name": "quic", action: "block", disable_quic: "1", destinations: "full:static.example.com" },
        { ".name": "ads", action: "block", destinations: "full:ads.example.com" },
        connection("normal", { destinations: "example.com" })
    ];
    let config = build(sections);
    let rules = filter(config.route.rules, (r) => q.has(r.domain, "static.example.com"));
    t.eq(length(rules), 1);
    t.eq([ rules[0].action, rules[0].protocol ], [ "reject", "quic" ]);
    t.eq(q.route_rule(config, (r) => q.has(r.domain, "ads.example.com")).protocol, null);
    t.ok(q.route_rule_index(config, (r) => r.protocol == "quic") <
        q.route_rule_index(config, (r) => r.outbound == "normal" && q.has(r.domain_suffix, "example.com")));
});

t.test("rule-set transport and section port/device constraints remain separate AND branches", () => {
    let config = build([ connection("listed", { disable_quic: "1", rule_set: [ "https://example.com/list.srs" ],
        ports: [ "443" ], source_ip_cidr: [ "192.168.1.2/32" ] }) ]);
    let tag = q.ruleset_url(config, "https://example.com/list.srs").tag;
    let reject = q.route_rule(config, (r) => r.type == "logical" && r.action == "reject");
    t.eq([ reject.mode, length(reject.rules), reject.rules[2].protocol ], [ "and", 3, "quic" ]);
    t.ok(q.has(reject.rules[0].rule_set, tag) && q.has(reject.rules[0].inbound, "tproxy-in"));
    t.eq([ reject.rules[1].port, reject.rules[1].source_ip_cidr ], [ [ 443 ], "192.168.1.2/32" ]);
    let normal = q.route_rule(config, (r) => r.type == "logical" && r.outbound == "listed");
    t.eq(normal.rules, slice(reject.rules, 0, 2));
});

t.test("an unconstrained rule set still requires a separate QUIC match and is cloned to rules-mode servers", () => {
    let config = build([ connection("listed", { disable_quic: "1", rule_set: [ "https://example.com/list.srs" ] }) ],
        {}, [ { ".name": "srv", enabled: "1", protocol: "mixed", listen: "0.0.0.0", listen_port: "18090",
            mixed_auth_enabled: "0", routing_mode: "rules" } ]);
    let tag = q.find(config.inbounds, (r) => r.listen_port == 18090).tag;
    let rejects = filter(config.route.rules, (r) => r.type == "logical" && r.action == "reject");
    t.eq(length(rejects), 2);
    t.eq(rejects[0].rules[1], { protocol: "quic" });
    t.eq(rejects[1].rules[0].inbound, tag);
    t.eq(rejects[1].rules[1], { protocol: "quic" });
});

t.test("whole-device sections retain their source scope and inactive flags are ignored", () => {
    let config = build([
        connection("device", { disable_quic: "1", fully_routed_ips: [ "192.168.1.2/32" ] }),
        connection("off", { disable_quic: "1", enabled: "0", destinations: "off.example" }),
        { ".name": "bypass", action: "bypass", disable_quic: "1", destinations: "bypass.example" },
        { ".name": "direct", action: "direct", disable_quic: "1", destinations: "direct.example" }
    ]);
    let rejects = filter(config.route.rules, (r) => r.protocol == "quic");
    t.eq(length(rejects), 1);
    t.eq(rejects[0].source_ip_cidr, "192.168.1.2/32");
    t.eq(rejects[0].domain, null);
    t.eq(length(filter(build([ connection("normal", { destinations: "example.com" }) ]).route.rules,
        (r) => r.protocol == "quic")), 0);
});

t.test("obsolete automatic QUIC option is ignored and global disable still works", () => {
    let sections = [ connection("normal", { destinations: "example.com" }) ];
    let legacy = build(sections, { auto_quic: "1" });
    t.eq(length(filter(legacy.route.rules, (r) => r.protocol == "quic")), 0);
    t.ok(!q.find(legacy.route.rule_set ?? [], (r) => r.tag == "nexroute-auto-quic"));
    let disabled = build(sections, { disable_quic: "1" });
    let rejects = filter(disabled.route.rules, (r) => r.protocol == "quic");
    t.eq(length(rejects), 1);
    t.eq(rejects[0].action, "reject");
    t.ok(q.has(rejects[0].inbound, "tproxy-in"));
});

t.done();
