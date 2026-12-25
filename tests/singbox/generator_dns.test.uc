let t = require("t");
let fixture = require("fixture");
let q = require("sbconfig");
let generator = require("singbox.generator");

function build(data) {
    fixture.seed(data);
    return generator.build({ service_address: "192.168.1.1" });
}

t.test("a single DNS server is used directly", () => {
    let single = build({
        settings: { dns_server: [ "77.88.8.8" ], bootstrap_dns_server: [ "77.88.8.8" ] },
        section: [ { ".name": "direct", enabled: "1", action: "bypass", destinations: "example.org" } ]
    });
    t.eq(q.tags(single.dns.servers), [ "bootstrap-dns-server", "dns-server", "fakeip-server", "dnsmasq-server" ]);
    t.eq(q.dns_server_tag(single, "dns-server").server, "77.88.8.8");
    t.eq(q.dns_server_tag(single, "bootstrap-dns-server").server, "77.88.8.8");
    t.eq(length(single.inbounds), 7);
});

t.test("the router asks the bootstrap servers for its NTP servers, whatever the main DNS needs a clock for", () => {
    let ntp = (system_ntp) => filter(build({
        settings: { dns_server: [ "https://dns.google/dns-query" ] },
        section: [ { ".name": "direct", enabled: "1", action: "bypass", destinations: "example.org" } ],
        system_ntp
    }).dns.rules, (rule) => rule.server == "bootstrap-dns-server");
    t.eq(ntp({ enabled: "1", server: [ "0.openwrt.pool.ntp.org", "192.0.2.123", "time.example" ] }), [
        { inbound: "system-dns-in", action: "route", server: "bootstrap-dns-server", domain: [ "0.openwrt.pool.ntp.org", "time.example" ] }
    ], "names only: an address needs no lookup");
    t.eq(ntp({ enabled: "0", server: [ "0.openwrt.pool.ntp.org" ] }), [], "sysntpd turned off");
    t.eq(ntp({ server: [ "192.0.2.123" ] }), [], "addresses only");
    t.eq(ntp(null), [], "no NTP section");
});

t.test("several DNS servers become native fallback groups with their own query modes", () => {
    let multi = build({
        settings: {
            dns_server: [ "https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query" ],
            bootstrap_dns_server: [ "1.1.1.1", "8.8.8.8" ],
            dns_main_fallback_strategy: "sequential", dns_bootstrap_fallback_strategy: "parallel",
            dns_detour_enabled: "1", dns_detour_section: "proxy"
        },
        section: [ {
            ".name": "proxy", enabled: "1", action: "connection",
            outbound_jsons: [ "{\"type\":\"direct\",\"tag\":\"fixture\"}" ], destinations: "example.org"
        } ]
    });
    t.eq(length(multi.dns.servers), 8, "four candidates, two groups, the local resolver and FakeIP");
    t.eq(length(multi.inbounds), 7);
    let bootstrap = q.dns_server_tag(multi, "bootstrap-dns-server");
    let main = q.dns_server_tag(multi, "dns-server");
    t.eq([ bootstrap.type, bootstrap.strategy, bootstrap.servers ], [ "fallback", "parallel", [ "bootstrap-dns-server-1", "bootstrap-dns-server-2" ] ]);
    t.eq([ main.type, main.strategy, main.servers ], [ "fallback", "sequential", [ "dns-server-1", "dns-server-2" ] ]);
    for (let tag in main.servers) {
        let candidate = q.dns_server_tag(multi, tag);
        t.eq([ candidate.detour, candidate.domain_resolver ], [ "proxy", "bootstrap-dns-server" ]);
    }
    t.eq(multi.route.default_domain_resolver, "bootstrap-dns-server", "a detoured DNS resolves endpoints through the bootstrap");
});

t.test("static records answer from a hosts server after the sections and before the local resolver", () => {
    let records = build({
        settings: {
            dns_server: [ "77.88.8.8" ], bootstrap_dns_server: [ "77.88.8.8" ],
            static_hosts_text: "# pinned by hand\n130.255.77.28 ntc.party www.ntc.party\n2a03:4000::1 NTC.party\n\n198.51.100.7 example.com # trailing note\n"
        },
        section: [
            { ".name": "pinned", enabled: "1", action: "bypass", destinations: "ntc.party" },
            { ".name": "direct_rule", enabled: "1", action: "bypass", destinations: "example.org" }
        ]
    });
    let hosts = q.dns_server_tag(records, "hosts-server");
    t.eq([ hosts.type, hosts.path ], [ "hosts", null ], "only the records NexRoute was given, from no file");
    t.eq(hosts.predefined["ntc.party"], [ "130.255.77.28", "2a03:4000::1" ], "a repeated domain collects every address");
    t.eq(hosts.predefined["www.ntc.party"], [ "130.255.77.28" ]);
    t.ok(hosts.predefined["example.com"] != null, "a trailing comment keeps its record");
    t.eq(hosts.predefined["NTC.party"], null, "domains are lower-cased");

    let hosts_at = q.dns_rule_index(records, (r) => r.server == "hosts-server");
    let last_fakeip = -1;
    for (let i, rule in records.dns.rules)
        if (rule.server == "fakeip-server")
            last_fakeip = i;
    t.ok(hosts_at > last_fakeip, "sections keep their FakeIP answers");
    t.ok(hosts_at < q.dns_rule_index(records, (r) => r.server == "dnsmasq-server"), "records answer before the local resolver");
    t.eq(records.dns.rules[hosts_at].domain, [ "ntc.party", "www.ntc.party", "example.com" ]);
    t.eq(records.dns.rules[hosts_at].query_type, null, "the rule also matches the lookups sing-box makes to dial");

    let resolve_at = q.route_rule_index(records, (r) => r.action == "resolve" && r.server == "hosts-server");
    let section_at = q.route_rule_index(records, (r) => r.action == "route" && r.domain_suffix != null && r.domain_suffix[0] == "ntc.party");
    t.ok(resolve_at >= 0 && resolve_at < section_at, "records pin the address before a section routes the connection");
    for (let rule in records.route.rules)
        if (rule.action == "resolve" && rule.server != "hosts-server" && rule.domain != "ip.podkop.fyi")
            t.eq(rule.server, null, "section resolve rules follow dns.rules");
});

t.test("no records, no hosts server", () => {
    let empty = build({
        settings: { dns_server: [ "77.88.8.8" ], bootstrap_dns_server: [ "77.88.8.8" ] },
        section: [ { ".name": "pinned", enabled: "1", action: "bypass", destinations: "ntc.party" } ]
    });
    t.eq(q.dns_server_tag(empty, "hosts-server"), null);
    t.eq(q.dns_rule(empty, (r) => r.server == "hosts-server"), null);
    t.eq(q.route_rule(empty, (r) => r.server == "hosts-server"), null);
});

const DNS = { dns_server: [ "77.88.8.8" ], bootstrap_dns_server: [ "77.88.8.8" ] };
const BYPASS = [ { ".name": "direct", enabled: "1", action: "bypass", destinations: "example.org" } ];

t.test("HTTPS DNS records are rejected by default and can be enabled for ECH", () => {
    let baseline = build({ settings: DNS, section: BYPASS });
    t.eq(baseline.dns.rules[0], { action: "reject", query_type: "HTTPS" }, "the default remains unchanged");
    let disabled = build({ settings: { ...DNS, dns_https_records_enabled: "0" }, section: BYPASS });
    t.eq(disabled.dns.rules[0], baseline.dns.rules[0], "an explicit off switch also rejects HTTPS records");

    let enabled = build({ settings: { ...DNS, dns_https_records_enabled: "1" }, section: BYPASS });
    t.eq(q.dns_rule(enabled, (r) => r.action == "reject" && r.query_type == "HTTPS"), null,
        "HTTPS records are no longer globally rejected");
    t.eq(enabled.dns.rules[0], { action: "reject", domain_suffix: "use-application-dns.net" },
        "the application DNS block is not relaxed");
    t.ok(q.dns_rule(enabled, (r) => r.server == "fakeip-server" && q.has(r.query_type, "A") && q.has(r.query_type, "AAAA")) != null,
        "FakeIP still applies to address requests");
    t.ok(q.dns_rule(enabled, (r) => r.server == "dnsmasq-server" && r.domain_suffix == ".lan") != null,
        "the local DNS zone remains local");
    t.ok(q.dns_rule(enabled, (r) => r.server == "dns-server" && q.has(r.inbound, "source-dns-in") && r.query_type == null &&
        r.domain_regex == null && r.domain_suffix == null) != null,
        "unmatched client queries still reach the configured DNS server");
});

t.test("ECH exclusions reject only exact HTTPS questions and preserve address routing", () => {
    let settings = { ...DNS, dns_https_records_enabled: "1",
        dns_ech_ignore_domains: " STATIC.YANI.TV\r\n# comment\nstatic.yani.tv\nexample.org # note\n" };
    let section = [ { ".name": "proxy", action: "connection", destinations: "full:static.yani.tv",
        outbound_jsons: [ '{"type":"direct"}' ] } ];
    let config = build({ settings, section });
    t.eq(config.dns.rules[0], { action: "reject", query_type: "HTTPS", domain: [ "static.yani.tv", "example.org" ] });
    let baseline = build({ settings: { ...settings, dns_ech_ignore_domains: "" }, section });
    t.eq(slice(config.dns.rules, 1), baseline.dns.rules);
    t.eq(config.route, baseline.route);
    let off = build({ settings: { ...settings, dns_https_records_enabled: "0" }, section });
    t.eq(off.dns.rules[0], { action: "reject", query_type: "HTTPS" });
    t.eq(length(filter(off.dns.rules, (r) => r.action == "reject" && r.query_type == "HTTPS")), 1);
});

t.test("a DNS inbound refuses what is not hijacked", () => {
    let config = build({ settings: DNS, section: BYPASS });
    let hijack = q.route_rule_index(config, (r) => r.action == "hijack-dns");
    for (let tag in [ "dns-in", "source-dns-in", "system-dns-in" ]) {
        let reject = q.route_rule_index(config, (r) => r.action == "reject" && r.inbound == tag);
        t.ok(reject > hijack, tag + " refuses the rest after hijack-dns");
    }
});

t.test("the router's own lookups reach sing-box whatever the sections say, and leave the way a client's do", () => {
    let config = build({ settings: DNS, section: BYPASS });
    t.eq(q.inbound(config, "system-dns-in").listen_port, 1605);
    t.ok(q.route_rule(config, (r) => r.action == "sniff" && q.has(r.inbound, "system-dns-in")) != null);
    t.ok(q.route_rule(config, (r) => r.action == "reject" && r.inbound == "system-dns-in") != null);
    let fallback = q.dns_rule(config, (r) => r.server == "dns-server" && q.has(r.inbound, "system-dns-in") &&
        r.domain_regex == null && r.domain_suffix == null && r.query_type == null);
    t.ok(fallback != null && q.has(fallback.inbound, "source-dns-in"), "one fallback for clients and the router");
    t.ok(q.dns_rule(config, (r) => r.server == "dnsmasq-server" && q.has(r.inbound, "system-dns-in") && r.domain_regex == "^[^.]+$") != null,
        "the router's local zone stays with its resolver");

    let router = build({
        settings: { ...DNS, unmatched_dns_mode: "router" },
        section: [ { ".name": "direct", enabled: "1", action: "bypass", destinations: "example.org", source_ip_cidr: [ "@system" ] } ]
    });
    t.ok(q.dns_rule(router, (r) => r.server == "dnsmasq-server" && q.has(r.inbound, "system-dns-in") &&
        r.type == null && r.domain_regex == null && r.domain_suffix == null && r.query_type == null) != null,
        "router mode hands the router's unmatched lookups back to its resolver too");
    t.ok(q.dns_rule(router, (r) => r.server == "dns-server" && q.has(r.inbound, "system-dns-in") && q.has(r.domain_suffix, "example.org") &&
        r.query_type == null) != null, "a System bypass takes real addresses the way any bypass does");
});

function response_matchers(rule) {
    let found = [];
    for (let part in rule.type == "logical" ? rule.rules : [ rule ])
        if (part.match_response == null)
            for (let key in [ "ip_cidr", "ip_is_private", "ip_accept_any" ])
                if (part[key] != null)
                    push(found, key);
    return found;
}

t.test("no DNS rule matches the answer without asking for it, which the core refuses", () => {
    let sections = [
        { ".name": "direct_some", enabled: "1", action: "bypass", destinations: "example.org", source_ip_cidr: [ "@system", "192.168.1.10/32" ] },
        { ".name": "direct_all", enabled: "1", action: "bypass", fully_routed_ips: [ "@system", "192.168.1.20/32" ] },
        { ".name": "dns_all", enabled: "1", action: "dns", dns_server: [ "8.8.8.8" ], fully_routed_ips: [ "192.168.1.30/32" ] }
    ];
    for (let mode in [ "forkop", "router" ]) {
        let config = build({ settings: { ...DNS, unmatched_dns_mode: mode }, section: sections });
        for (let rule in config.dns.rules)
            t.eq(response_matchers(rule), [], mode + ": " + sprintf("%J", rule));
    }
});

t.test("a device whose every query goes to one server keeps the local zone with the local resolver", () => {
    let config = build({ settings: DNS, dhcp_dnsmasq: { domain: "home" }, section: [
        { ".name": "dns_all", enabled: "1", action: "dns", dns_server: [ "8.8.8.8" ], fully_routed_ips: [ "@system", "192.168.1.20/32" ] },
        { ".name": "direct_all", enabled: "1", action: "bypass", fully_routed_ips: [ "192.168.1.30/32" ] }
    ] });
    let catch_all = (server, device) => q.dns_rule_index(config, (r) => r.server == server && device(r) &&
        r.domain == null && r.domain_suffix == null && r.domain_regex == null && r.query_type == null);
    let devices = [
        [ "dns_all-dns-server", "the router", (r) => q.has(r.inbound, "system-dns-in") && r.source_ip_cidr == null ],
        [ "dns_all-dns-server", "a client", (r) => q.has(r.source_ip_cidr, "192.168.1.20/32") ],
        [ "dns-server", "a bypassed client", (r) => q.has(r.source_ip_cidr, "192.168.1.30/32") ]
    ];
    for (let entry in devices) {
        let at = catch_all(entry[0], entry[2]);
        t.ok(at >= 0, entry[1] + ": every query goes to " + entry[0]);
        for (let zone in [ (r) => r.domain_regex == "^[^.]+$", (r) => r.domain_suffix == ".home", (r) => q.has(r.query_type, "PTR") ]) {
            let local = q.dns_rule_index(config, (r) => r.server == "dnsmasq-server" && entry[2](r) && zone(r));
            t.ok(local >= 0 && local < at, entry[1] + ": the local zone is answered first");
        }
    }

    let router = build({ settings: { ...DNS, unmatched_dns_mode: "router" }, section: [
        { ".name": "direct_all", enabled: "1", action: "bypass", fully_routed_ips: [ "192.168.1.30/32" ] }
    ] });
    t.ok(q.dns_rule(router, (r) => r.server == "dnsmasq-server" && q.has(r.source_ip_cidr, "192.168.1.30/32") && r.domain_regex == null) != null,
        "router mode: a bypassed client asks the local resolver for everything");
    t.eq(q.dns_rule(router, (r) => q.has(r.source_ip_cidr, "192.168.1.30/32") && r.domain_regex != null), null, "with nothing to carve out");
});

t.test("unmatched client DNS goes to NexRoute, with the local zone left to whoever owns loopback 53", () => {
    let moved = build({ settings: DNS, dhcp_dnsmasq: { port: "5353", domain: "home" }, section: BYPASS });
    let local = q.dns_server_tag(moved, "dnsmasq-server");
    t.eq([ local.server, local.server_port ], [ "127.0.0.1", 53 ], "a moved dnsmasq port changes nothing about the fallback");
    t.ok(q.dns_rule(moved, (r) => r.server == "dns-server" && q.has(r.inbound, "source-dns-in") && r.domain_regex == null && r.domain_suffix == null && r.query_type == null) != null);
    t.ok(q.dns_rule(moved, (r) => r.server == "dnsmasq-server" && q.has(r.inbound, "source-dns-in") && r.domain_regex == "^[^.]+$") != null, "single-label names");
    t.ok(q.dns_rule(moved, (r) => r.server == "dnsmasq-server" && q.has(r.inbound, "source-dns-in") && r.domain_suffix == ".home") != null, "the DHCP domain");
    t.ok(q.dns_rule(moved, (r) => r.server == "dnsmasq-server" && q.has(r.inbound, "source-dns-in") && q.has(r.query_type, "PTR")) != null, "reverse lookups");
    let nexroute_at = q.dns_rule_index(moved, (r) => r.server == "dns-server" && q.has(r.inbound, "source-dns-in") && r.domain_regex == null);
    for (let i, rule in moved.dns.rules)
        if (rule.server == "dnsmasq-server" && q.has(rule.inbound, "source-dns-in"))
            t.ok(i < nexroute_at, "the local zone is answered before the NexRoute fallback");

    let disabled = build({ settings: DNS, dhcp_dnsmasq: { port: "0" }, section: BYPASS });
    t.eq(q.dns_server_tag(disabled, "dnsmasq-server").server_port, 53, "a disabled dnsmasq port changes nothing either");
});

t.test("router mode hands every unmatched client query back to the local resolver", () => {
    let config = build({ settings: { ...DNS, unmatched_dns_mode: "router" }, dhcp_dnsmasq: { port: "5353", domain: "home" }, section: BYPASS });
    t.ok(q.dns_rule(config, (r) => r.server == "dnsmasq-server" && q.has(r.inbound, "source-dns-in") && r.domain_regex == null && r.domain_suffix == null && r.query_type == null) != null);
    t.eq(q.dns_rule(config, (r) => r.server == "dns-server" && q.has(r.inbound, "source-dns-in") && r.domain == null && r.domain_suffix == null && r.rule_set == null), null);
    t.eq(q.dns_rule(config, (r) => r.server == "dnsmasq-server" && r.domain_regex == "^[^.]+$"), null, "there is no local zone to carve out");
});

t.test("DNS timeout reaches the core as configured", () => {
    let config = build({
        settings: { dns_server: [ "1.1.1.1" ], bootstrap_dns_server: [ "1.1.1.1" ], dns_timeout: "4s" },
        section: [ { ".name": "direct", enabled: "1", action: "bypass", destinations: "example.org" } ]
    });
    t.eq(config.dns.timeout, "4s");
    t.eq(config.dns.optimistic, null);
    t.eq(config.dns.independent_cache, null);
    t.eq(config.experimental.cache_file.store_subscriptions, true);
});

t.test("MAC devices keep source constraints in DNS and route rules", () => {
    let mac = "02:00:00:00:00:11";
    let config = build({ settings: { dns_server: [ "8.8.8.8" ] }, section: [
        { ".name": "direct_mac", enabled: "1", action: "bypass", destinations: "example.org", source_ip_cidr: [ "@mac:" + mac, "192.168.1.20/32" ] },
        { ".name": "all_mac", enabled: "1", action: "bypass", fully_routed_ips: [ "@mac:02:00:00:00:00:12" ] }
    ] });
    t.ok(q.dns_rule(config, (r) => q.has(r.source_mac_address, mac) && q.has(r.domain_suffix, "example.org") && r.source_ip_cidr == null) != null);
    t.ok(q.dns_rule(config, (r) => q.has(r.source_ip_cidr, "192.168.1.20/32") && q.has(r.domain_suffix, "example.org") && r.source_mac_address == null) != null);
    t.ok(length(filter(config.route.rules, (r) => q.has(r.source_mac_address, mac) && r.source_ip_cidr == null)) > 0);
    t.ok(length(filter(config.route.rules, (r) => q.has(r.source_mac_address, "02:00:00:00:00:12"))) > 0);
    t.ok(q.dns_rule(config, (r) => q.has(r.source_mac_address, "02:00:00:00:00:12")) != null);
});

t.test("whole-device Connection routes arbitrary TCP and UDP for both client address families", () => {
    let mac = "02:00:00:00:00:ab";
    let config = build({ settings: { ...DNS }, section: [
        { ".name": "protected", enabled: "1", action: "connection",
            fully_routed_ips: [ "@mac:" + mac ],
            outbound_jsons: [ "{\"type\":\"socks\",\"server\":\"198.51.100.10\",\"server_port\":1080}" ] },
        { ".name": "lower", enabled: "1", action: "bypass", destinations: "example.org" }
    ] });
    let at = q.route_rule_index(config, (r) => r.outbound == "protected" && q.has(r.source_mac_address, mac));
    t.ok(at >= 0);
    let rule = config.route.rules[at];
    t.eq(rule.action, "route");
    t.ok(q.has(rule.inbound, "tproxy-in") && q.has(rule.inbound, "tproxy6-in"));
    for (let key in [ "protocol", "network", "port", "port_range", "domain", "domain_suffix", "ip_cidr", "ip_version" ])
        t.eq(rule[key], null, "whole-device capture is not restricted by " + key);
    let lower = q.route_rule_index(config, (r) => r.outbound == "direct-out" && q.has(r.domain_suffix, "example.org"));
    t.ok(lower > at, "the whole-device route precedes lower direct exceptions");
});

t.test("whole-device UDP routes use the kernel MAC identity even without a neighbor record", () => {
    let first = "02:00:00:00:00:ab";
    let second = "02:00:00:00:00:ac";
    let tags = (mac) => [ "nexroute-full-udp-" + join("", split(mac, ":")) + "-4",
        "nexroute-full-udp-" + join("", split(mac, ":")) + "-6" ];
    let outbound = "{\"type\":\"socks\",\"server\":\"198.51.100.10\",\"server_port\":1080}";
    let data = { settings: { ...DNS }, section: [
        { ".name": "exception", action: "bypass", destinations: "example.org", source_ip_cidr: [ "@mac:" + first ] },
        { ".name": "second", action: "connection", fully_routed_ips: [ "@mac:" + second ], outbound_jsons: [ outbound ] },
        { ".name": "first", action: "connection", fully_routed_ips: [ "@mac:" + first ], outbound_jsons: [ outbound ] }
    ] };
    let config = build(data);
    for (let entry in [ [ first, "first", 16200 ], [ second, "second", 16201 ] ]) {
        let identity = tags(entry[0]);
        for (let i in [ 0, 1 ]) {
            let inbound = q.inbound(config, identity[i]);
            t.eq([ inbound.network, inbound.listen_port, inbound.listen ],
                [ "udp", entry[2], i == 0 ? "127.0.0.1" : "::1" ]);
        }
        let route = q.route_rule_index(config, (r) => r.outbound == entry[1] &&
            q.has(r.inbound, identity[0]) && q.has(r.inbound, identity[1]) && r.source_mac_address == null);
        t.ok(route >= 0, "identity is sufficient even with no neighbor record");
        let rule = config.route.rules[route];
        t.eq([ rule.protocol, rule.port, rule.source_ip_cidr ], [ null, null, null ], "STUN/TURN and other UDP use the connection");
        let guard = q.route_rule_index(config, (r) => r.action == "reject" && q.has(r.inbound, identity[0]));
        t.ok(guard > route, "normal UDP routes before the scoped fail-closed fallback");
        t.ok(q.route_rule(config, (r) => r.action == "sniff" && q.has(r.inbound, identity[1])) != null);
    }
    let exception = q.route_rule_index(config, (r) => r.outbound == "direct-out" && q.has(r.domain_suffix, "example.org") &&
        q.has(r.inbound, tags(first)[0]) && r.source_mac_address == null);
    t.ok(exception >= 0 && exception < q.route_rule_index(config, (r) => r.outbound == "first" && q.has(r.inbound, tags(first)[0])),
        "explicit higher sections keep their priority for the same MAC");
    t.eq(q.route_rule(config, (r) => r.action == "reject" && r.protocol == "stun"), null, "no blanket STUN rejection");
    let ordinary = build({ settings: { ...DNS }, section: [
        { ".name": "ordinary", action: "connection", destinations: "example.org", outbound_jsons: [ outbound ] }
    ] });
    t.eq(q.inbound(ordinary, tags(first)[0]), null, "no extra inbound when no full MAC is selected");
});

t.test("explicit section FakeIP synthesizes AAAA only after real IPv6 is found", () => {
    let source = "192.168.1.20/32";
    let config = build({
        settings: { ...DNS, dns_strategy: "prefer_ipv6" },
        section: [
            { ".name": "proxy", enabled: "1", action: "connection",
                outbound_jsons: [ "{\"type\":\"direct\",\"tag\":\"fixture\"}" ],
                destinations: "example.org", source_ip_cidr: [ source ],
                rule_set: [ "https://example.com/domains.srs" ] },
            { ".name": "direct", enabled: "1", action: "bypass", destinations: "example.org" }
        ]
    });
    let tag = q.ruleset_url(config, "https://example.com/domains.srs").tag;
    for (let matches in [
        (r) => q.has(r.domain_suffix, "example.org"),
        (r) => q.has(r.rule_set, tag)
    ]) {
        let at = q.dns_rule_index(config, (r) => r.server == "fakeip-server" &&
            q.has(r.source_ip_cidr, source) && matches(r));
        t.ok(at >= 0);
        let a = config.dns.rules[at];
        let probe = config.dns.rules[at + 1];
        let fake6 = config.dns.rules[at + 2];
        let response = config.dns.rules[at + 3];
        t.eq(a.query_type, [ "A" ], "IPv4 FakeIP keeps the old behavior");
        t.eq([ probe.action, probe.server, probe.query_type ], [ "evaluate", "dns-server", [ "AAAA" ] ]);
        t.ok(matches(probe) && q.has(probe.source_ip_cidr, source));
        t.eq(probe.rule_set_domain_only, a.rule_set_domain_only);
        t.eq(fake6, {
            query_type: [ "AAAA" ], match_response: true, ip_cidr: [ "::/0" ],
            action: "route", server: "fakeip-server", rewrite_ttl: a.rewrite_ttl
        }, "only the evaluated response's IPv6 addresses can trigger synthesis");
        t.eq([ response.action, response.server, response.query_type ], [ "respond", null, [ "AAAA" ] ]);
        t.ok(matches(response) && q.has(response.source_ip_cidr, source),
            "empty answers cannot fall through to a lower section");
        t.eq(response.match_response, true, "respond requires a successful evaluation");
        let failure = config.dns.rules[at + 4];
        t.eq([ failure.action, failure.rcode, failure.query_type ], [ "predefined", "SERVFAIL", [ "AAAA" ] ]);
        t.eq(failure.match_response, null, "failed evaluations have no response to match");
        t.eq(failure.server, null);
        t.eq(failure.rule_set_domain_only, probe.rule_set_domain_only);
        t.ok(matches(failure) && q.has(failure.source_ip_cidr, source),
            "upstream errors terminate only the matching section and device");
    }
    t.eq(config.dns.strategy, "prefer_ipv6");
});

t.test("without extended FakeIP a whole-device connection stops lower DNS sections at its priority", () => {
    let mac = "02:00:00:00:00:21";
    let lower_regex = "(^|\\.)yummystatus\\.me$";
    let sections = [
        { ".name": "higher", action: "connection", destinations: "youtube.example",
            outbound_jsons: [ "{\"type\":\"direct\"}" ] },
        { ".name": "germany", action: "connection",
            fully_routed_ips: [ "@mac:" + mac, "192.168.1.20/32", "2001:db8::20/128", "@system" ],
            outbound_jsons: [ "{\"type\":\"direct\"}" ] },
        { ".name": "vera", action: "connection", destinations: "regex:" + lower_regex,
            outbound_jsons: [ "{\"type\":\"direct\"}" ] }
    ];
    let devices = [
        (r) => q.has(r.source_mac_address, mac),
        (r) => q.has(r.source_ip_cidr, "192.168.1.20/32") && q.has(r.source_ip_cidr, "2001:db8::20/128"),
        (r) => q.has(r.inbound, "system-dns-in") && r.source_ip_cidr == null && r.source_mac_address == null
    ];
    for (let mode in [ "forkop", "router" ]) {
        let config = build({ settings: { ...DNS, fakeip_fully_routed: "0", unmatched_dns_mode: mode }, section: sections });
        let server = mode == "router" ? "dnsmasq-server" : "dns-server";
        let higher_a = q.dns_rule_index(config, (r) => r.server == "fakeip-server" && q.has(r.domain_suffix, "youtube.example") && q.has(r.query_type, "A"));
        // AAAA uses evaluate, a response-only FakeIP rule, then scoped response/failure rules.
        let higher_aaaa = q.dns_rule_index(config, (r) => r.action == "predefined" && q.has(r.domain_suffix, "youtube.example") && q.has(r.query_type, "AAAA"));
        let lower = q.dns_rule_index(config, (r) => r.server == "fakeip-server" && q.has(r.domain_regex, lower_regex));
        t.ok(higher_a >= 0 && higher_aaaa >= 0 && lower >= 0);
        for (let device in devices) {
            let at = q.dns_rule_index(config, (r) => device(r) && r.server == server &&
                r.action == "route" && r.query_type == null && r.domain == null &&
                r.domain_suffix == null && r.domain_regex == null && r.rule_set == null);
            t.ok(at > higher_a && at > higher_aaaa && at < lower,
                "the scoped real DNS rule stops A and AAAA before the lower regex");
        }
        let scoped = q.dns_rule(config, (r) => q.has(r.source_mac_address, mac) && r.server == server &&
            r.query_type == null && r.domain_regex == null && r.domain_suffix == null);
        t.ok(scoped != null && q.has(scoped.inbound, "source-dns-in"), "the MAC rule is restricted to captured client DNS");
        t.eq(config.dns.rules[lower].source_mac_address, null, "other devices can still match the lower domain");
        let higher_route = q.route_rule_index(config, (r) => r.outbound == "higher" && q.has(r.domain_suffix, "youtube.example"));
        let germany_route = q.route_rule_index(config, (r) => r.outbound == "germany" && q.has(r.source_mac_address, mac));
        let lower_route = q.route_rule_index(config, (r) => r.outbound == "vera" && q.has(r.domain_regex, lower_regex));
        t.ok(higher_route >= 0 && germany_route > higher_route && lower_route > germany_route);
    }
});

t.test("extended FakeIP is opt-in and applies to unmatched address queries of fully routed devices", () => {
    let mac = "02:00:00:00:00:11";
    let sections = [
        { ".name": "direct", enabled: "1", action: "bypass", destinations: "example.org" },
        { ".name": "dns_all", enabled: "1", action: "dns", dns_server: [ "8.8.4.4" ], fully_routed_ips: [ "192.168.1.40/32" ] },
        { ".name": "direct_all", enabled: "1", action: "bypass", fully_routed_ips: [ "192.168.1.30/32" ] },
        { ".name": "proxy", enabled: "1", action: "connection",
            outbound_jsons: [ "{\"type\":\"direct\",\"tag\":\"fixture\"}" ],
            fully_routed_ips: [ "@system", "192.168.1.20/32", "2001:db8::20/128", "@mac:" + mac ] }
    ];
    let build_mode = (enabled) => build({
        settings: { ...DNS, fakeip_fully_routed: enabled, static_hosts_text: "192.0.2.1 pinned.example" },
        dhcp_dnsmasq: { domain: "home" },
        section: sections
    });
    let catchall = (r) => r.server == "fakeip-server" && r.domain == null &&
        r.domain_suffix == null && r.domain_regex == null && r.rule_set == null;
    t.eq(length(filter(build_mode("0").dns.rules, catchall)), 0, "disabled by default");
    let enabled = build_mode("1");
    let rules = filter(enabled.dns.rules, catchall);
    t.eq(length(rules), 3, "IP, MAC and system variants");
    let ip = (r) => q.has(r.source_ip_cidr, "192.168.1.20/32");
    let mac_match = (r) => q.has(r.source_mac_address, mac);
    let system = (r) => q.has(r.inbound, "system-dns-in");
    t.ok(q.has(q.dns_rule(enabled, (r) => catchall(r) && ip(r)).source_ip_cidr, "2001:db8::20/128"));
    for (let device in [ ip, mac_match, system ]) {
        let at = q.dns_rule_index(enabled, (r) => catchall(r) && device(r));
        t.ok(at >= 0);
        t.eq(enabled.dns.rules[at].query_type, [ "A", "AAAA" ]);
        t.ok(q.dns_rule_index(enabled, (r) => r.server == "hosts-server") < at);
        t.ok(q.dns_rule_index(enabled, (r) => r.server == "dns-server" && q.has(r.domain_suffix, "example.org")) < at);
        for (let zone in [ (r) => r.domain_regex == "^[^.]+$", (r) => r.domain_suffix == ".home", (r) => q.has(r.query_type, "PTR") ]) {
            let local = q.dns_rule_index(enabled, (r) => r.server == "dnsmasq-server" && device(r) && zone(r));
            t.ok(local >= 0 && local < at);
        }
        t.ok(at < q.dns_rule_index(enabled, (r) => r.server == "dns-server" && q.has(r.inbound, "source-dns-in") &&
            r.source_ip_cidr == null && r.source_mac_address == null && r.domain_regex == null && r.domain_suffix == null && r.query_type == null));
    }
    t.eq(q.dns_rule(enabled, (r) => catchall(r) && q.has(r.source_ip_cidr, "192.168.1.30/32")), null);
    t.eq(q.dns_rule(enabled, (r) => catchall(r) && q.has(r.source_ip_cidr, "192.168.1.40/32")), null);
});

t.test("extended FakeIP evaluates real DNS before preserving GeoIP, CIDR and private addresses", () => {
    let section = [
        { ".name": "direct", enabled: "1", action: "bypass", destinations: "192.0.2.0/24\n2001:db8:1::/48",
            rule_set: [ "https://example.com/geoip-direct.srs" ] },
        { ".name": "proxy", enabled: "1", action: "connection",
            outbound_jsons: [ "{\"type\":\"direct\",\"tag\":\"fixture\"}" ],
            community_lists: [ "cloudflare" ],
            rule_set_with_subnets: [ "https://example.com/geoip-proxy.srs" ],
            fully_routed_ips: [ "192.168.1.20/32" ] }
    ];
    let device = (r) => q.has(r.source_ip_cidr, "192.168.1.20/32");
    for (let mode in [ "forkop", "router" ]) {
        let config = build({ settings: { ...DNS, fakeip_fully_routed: "1", unmatched_dns_mode: mode }, section });
        let at = (predicate) => q.dns_rule_index(config, (r) => device(r) && predicate(r));
        let evaluate = at((r) => r.action == "evaluate");
        let fakeip = at((r) => r.server == "fakeip-server" && r.match_response == true);
        t.ok(evaluate >= 0 && fakeip > evaluate);
        t.eq(config.dns.rules[evaluate].server, mode == "router" ? "dnsmasq-server" : "dns-server");
        t.eq(config.dns.rules[evaluate].query_type, [ "A", "AAAA" ]);
        t.eq(config.dns.rules[fakeip].ip_accept_any, true);
        for (let matcher in [
            (r) => r.ip_is_private == true,
            (r) => q.has(r.ip_cidr, "192.0.2.0/24") && q.has(r.ip_cidr, "2001:db8:1::/48"),
            (r) => q.has(r.rule_set, "proxy-cloudflare-community-ruleset")
        ]) {
            let guard = at((r) => r.action == "respond" && r.match_response == true && matcher(r));
            t.ok(guard > evaluate && guard < fakeip);
        }
        let sets = config.dns.rules[at((r) => r.action == "respond" && r.rule_set != null)];
        t.eq(length(sets.rule_set), 3, "both custom IP sets and the community set");
        t.eq(sets.rule_set_domain_only, null, "the response matcher must see addresses");
        let last = at((r) => r.action == "respond" && r.match_response == true &&
            r.ip_cidr == null && r.ip_is_private == null && r.rule_set == null);
        t.ok(last > fakeip, "no-address DNS responses are returned without synthesis");
    }
    let off = build({ settings: DNS, section });
    t.eq(q.dns_rule(off, (r) => r.action == "evaluate" && device(r)), null,
        "the extended device evaluation stays opt-in");
});

t.test("Direct resolves domains and whole devices through the router resolver, unlike Bypass", () => {
    let config = build({ settings: DNS, section: [
        { ".name": "plain", action: "direct", destinations: "ozon.ru\nozone.ru" },
        { ".name": "device", action: "direct", fully_routed_ips: [ "192.168.1.44/32", "2001:db8::44/128" ] },
        { ".name": "old", action: "bypass", destinations: "example.org" }
    ] });
    t.ok(q.dns_rule(config, (r) => r.server == "dnsmasq-server" && q.has(r.domain_suffix, "ozone.ru")) != null);
    t.ok(q.dns_rule(config, (r) => r.server == "dnsmasq-server" && q.has(r.source_ip_cidr, "192.168.1.44/32")) != null);
    t.ok(q.dns_rule(config, (r) => r.server == "dnsmasq-server" && q.has(r.source_ip_cidr, "2001:db8::44/128")) != null);
    t.ok(q.dns_rule(config, (r) => r.server == "dns-server" && q.has(r.domain_suffix, "example.org")) != null);
    t.ok(q.route_rule(config, (r) => r.outbound == "direct-system-dns-out" && q.has(r.domain_suffix, "ozone.ru")) != null,
        "already intercepted connections still go direct");
    t.eq(q.outbound(config, "direct-system-dns-out").domain_resolver, "dnsmasq-server");
    t.eq(q.outbound(config, "direct-out").domain_resolver, null, "Bypass and ordinary direct traffic keep the default resolver");
    t.eq(length(filter(config.outbounds, (o) => o.tag == "direct-system-dns-out")), 1);
});

t.test("Direct rule sets and regex use the system DNS for queries and captured connections", () => {
    let mac = "02:00:00:00:00:12";
    let regex = "\\.ru$";
    let url = "https://example.com/ru.srs";
    let config = build({ settings: { ...DNS, dns_strategy: "prefer_ipv6", fakeip_fully_routed: "1", dns_https_records_enabled: "1" }, section: [
        { ".name": "ru", action: "direct", destinations: "regex:" + regex,
            source_ip_cidr: [ "@mac:" + mac ], rule_set: [ url ] },
        { ".name": "vpn", action: "connection", fully_routed_ips: [ "@mac:" + mac ],
            outbound_jsons: [ "{\"type\":\"direct\",\"tag\":\"fixture\"}" ] }
    ] });
    let tag = q.ruleset_url(config, url).tag;
    let domain = q.dns_rule(config, (r) => q.has(r.domain_regex, regex) && q.has(r.source_mac_address, mac));
    let set = q.dns_rule(config, (r) => q.has(r.rule_set, tag) && q.has(r.source_mac_address, mac) && r.rule_set_domain_only == true);
    t.ok(domain != null && set != null);
    for (let rule in [ domain, set ]) {
        t.eq([ rule.action, rule.server, rule.query_type ], [ "route", "dnsmasq-server", null ]);
    }
    let fallback = q.dns_rule_index(config, (r) => r.action == "evaluate" && q.has(r.source_mac_address, mac));
    t.ok(fallback >= 0);
    t.ok(q.dns_rule_index(config, (r) => q.has(r.domain_regex, regex)) < fallback);
    t.ok(q.dns_rule_index(config, (r) => q.has(r.rule_set, tag) && r.rule_set_domain_only == true) < fallback);
    let out = q.outbound(config, "direct-system-dns-out");
    t.eq([ out.type, out.domain_resolver, config.dns.strategy ], [ "direct", "dnsmasq-server", "prefer_ipv6" ]);
    t.ok(q.route_rule(config, (r) => r.outbound == out.tag && q.has(r.domain_regex, regex) && q.has(r.source_mac_address, mac)) != null);
    t.ok(q.route_rule(config, (r) => r.outbound == out.tag && r.type == "logical" &&
        length(filter(r.rules, (child) => q.has(child.rule_set, tag))) > 0 &&
        length(filter(r.rules, (child) => q.has(child.source_mac_address, mac))) > 0) != null);
});

t.test("native Direct DNS can inherit or override the global setting per section", () => {
    let sections = [
        { ".name": "inherit", action: "direct", destinations: "inherit.example" },
        { ".name": "explicit_inherit", action: "direct", destinations: "explicit.example", direct_dns_native: "inherit" },
        { ".name": "enabled", action: "direct", destinations: "enabled.example", direct_dns_native: "1" },
        { ".name": "disabled", action: "direct", destinations: "disabled.example", direct_dns_native: "0" },
        { ".name": "bypass", action: "bypass", destinations: "bypass.example", direct_dns_native: "1" }
    ];
    for (let global in [ "0", "1" ]) {
        fixture.seed({ settings: { ...DNS, direct_dns_native: global }, section: sections });
        let context = { service_address: "192.168.1.1", native_direct_rules: [] };
        let config = generator.build(context);
        for (let item in [
            [ "inherit.example", global == "1" ],
            [ "explicit.example", global == "1" ],
            [ "enabled.example", true ],
            [ "disabled.example", false ],
            [ "bypass.example", false ]
        ]) {
            let rule_index = q.dns_rule_index(config, (r) => q.has(r.domain_suffix, item[0]));
            t.ok(rule_index >= 0, "ordinary DNS rule remains for " + item[0]);
            t.eq(index(context.native_direct_rules, rule_index) >= 0, item[1], item[0] + " with global " + global);
        }
        for (let rule in config.dns.rules)
            t.eq(rule.__native_direct, null, "internal marker stays out of the core config");
    }
});

t.test("quality DNS probes address individual real transports only on the private diagnostic inbound", () => {
    let data = {
        settings: { dns_server: [ "https://dns.google/dns-query", "tls://1.1.1.1" ],
            bootstrap_dns_server: [ "8.8.8.8" ], connection_quality_logs: "1" },
        section: BYPASS
    };
    let config = build(data);
    let rules = filter(config.dns.rules, (r) => type(r.domain) == "string" && match(r.domain, /^nexroute-quality-/));
    t.eq(map(rules, (r) => r.server), ["bootstrap-dns-server", "dns-server-1", "dns-server-2", "dns-server"]);
    for (let rule in rules) {
        t.eq(rule.inbound, "dns-in");
        t.eq(rule.disable_cache, true);
        t.eq(rule.timeout, "3s");
    }
    t.eq(config.dns.rules[0], rules[0], "before the ordinary HTTPS rule");
    data.settings.connection_quality_logs = "0";
    t.eq(length(filter(build(data).dns.rules, (r) => type(r.domain) == "string" && match(r.domain, /^nexroute-quality-/))), 0);
});

t.test("IPMatch exports ordered sections including IP-only rules without changing core DNS", () => {
    let sections = [
        { ".name": "block", action: "block", destinations: "192.0.2.0/25" },
        { ".name": "direct", action: "direct", destinations: "192.0.2.0/24\n2001:db8:1::/48" },
        { ".name": "proxy", action: "connection", fully_routed_ips: [ "192.168.1.5/32" ],
            outbound_jsons: [ "{\"type\":\"direct\",\"tag\":\"fixture\"}" ] }
    ];
    fixture.seed({ settings: { ...DNS, direct_dns_ipmatch: "0", static_hosts_text: "192.0.2.1 pinned.example" }, section: sections });
    let off = { service_address: "127.0.0.1", native_direct_rules: [], native_ipmatch: {} };
    let baseline = generator.build(off);
    t.eq(off.native_ipmatch, {});
    // The old experimental global setting must never opt in any section.
    fixture.seed({ settings: { ...DNS, direct_dns_ipmatch: "1", static_hosts_text: "192.0.2.1 pinned.example" }, section: sections });
    let old = { service_address: "127.0.0.1", native_direct_rules: [], native_ipmatch: {} };
    t.eq(generator.build(old), baseline);
    t.eq(old.native_ipmatch, {});
    sections[1].direct_ipmatch = "1";
    sections[0].direct_ipmatch = "1";
    fixture.seed({ settings: { ...DNS, static_hosts_text: "192.0.2.1 pinned.example" }, section: sections });
    let on = { service_address: "127.0.0.1", native_direct_rules: [], native_ipmatch: {} };
    let config = generator.build(on);
    t.eq(config, baseline, "the native plan is not a new core policy");
    t.eq(on.native_ipmatch.Version, 3);
    // Legacy per-section opt-ins remain effective until the UI migrates them.
    delete sections[1].direct_ipmatch;
    sections[1].direct_dns_ipmatch = "1";
    fixture.seed({ settings: { ...DNS, static_hosts_text: "192.0.2.1 pinned.example" }, section: sections });
    let legacy = { service_address: "127.0.0.1", native_direct_rules: [], native_ipmatch: {} };
    t.eq(generator.build(legacy), baseline);
    t.eq(legacy.native_ipmatch, on.native_ipmatch);
    sections[1].direct_ipmatch = "0";
    fixture.seed({ settings: { ...DNS, static_hosts_text: "192.0.2.1 pinned.example" }, section: sections });
    let disabled = { service_address: "127.0.0.1", native_direct_rules: [], native_ipmatch: {} };
    t.eq(generator.build(disabled), baseline);
    t.eq(disabled.native_ipmatch, {});
    t.eq(map(on.native_ipmatch.Sections, (s) => s.Enabled), [ false, true, false ]);
    t.eq(map(on.native_ipmatch.Sections, (s) => s.Name), [ "block", "direct", "proxy" ]);
    t.eq(length(on.native_ipmatch.Sections[0].DNS), 0);
    t.ok(length(filter(on.native_ipmatch.Sections[0].Route, (r) => q.has(r.ip_cidr, "192.0.2.0/25"))) > 0);
    t.ok(length(filter(on.native_ipmatch.Sections[1].Route, (r) => q.has(r.ip_cidr, "2001:db8:1::/48"))) > 0);
    t.ok(length(filter(on.native_ipmatch.Guard, (r) => r.server == "hosts-server")) > 0);
});

t.done();
