let t = require("t");
let clash = require("singbox.clash_api");
let quality = require("service.connection_quality");

t.test("a probe distinguishes measured latency from a failed response", () => {
    let real = clash.request;
    clash.request = (method, path, body) => {
        t.ok(index(path, "/proxies/My%20VPN/delay?") == 0);
        return { status: 200, body: '{"delay":83}' };
    };
    t.eq(quality.probe("My VPN"), { status: "ok", delay_ms: 83 });
    clash.request = () => ({ status: 503, body: "{}" });
    t.eq(quality.probe("direct-out"), { status: "failed", http_status: 503 });
    clash.request = () => die("unavailable");
    t.eq(quality.probe("direct-out"), { status: "api_unavailable_or_timeout" });
    clash.request = real;
});

t.test("WAN ping distinguishes loss from unavailable tools and parses RTT", () => {
    let result = quality.ping_metrics("3 packets transmitted, 2 packets received, 33% packet loss\nround-trip min/avg/max = 12.1/14.5/16.9 ms");
    t.eq([result.status, result.sent, result.received, result.avg_ms], ["packet_loss", 3, 2, 14.5]);
    t.eq(quality.ping_metrics("3 packets transmitted, 0 packets received, 100% packet loss").status, "no_reply");
    t.eq(quality.ping_metrics("ping: not found"), { status: "unavailable" });
});

t.test("quality identifies WAN aliases even without a default route", () => {
    for (let name in [ "wan", "wan6", "wan_6", "wwan", "wwan6", "wwan_6" ])
        t.eq(quality.wan_candidate(name, false), true);
    t.eq(quality.wan_candidate("lan", false), false);
    t.eq(quality.wan_candidate("custom", true), true);
});

t.test("DNS endpoint family is independent of the question type", () => {
    t.eq(quality.dns_server_family("77.88.8.8"), 4);
    t.eq(quality.dns_server_family("2a02:6b8::feed:ff"), 6);
    t.eq(quality.dns_server_family("dns.example.com"), null);
    t.eq(quality.dns_server_family(""), null);
});

t.test("wire DNS supports HTTPS and reports response status and truncation", () => {
    let packet = quality.dns_packet("nexroute-quality-0.example.com", "HTTPS", 4660);
    t.eq([ord(packet, 0), ord(packet, 1), ord(packet, length(packet) - 3)], [18, 52, 65]);
    t.eq(quality.dns_result(chr(18, 52, 129, 131, 0, 1, 0, 0, 0, 0, 0, 0), 4660, 15),
        { status: "ok", rcode: "NXDOMAIN", answers: 0, delay_ms: 15 });
    t.eq(quality.dns_result(chr(18, 52, 129, 130, 0, 1, 0, 0, 0, 0, 0, 0), 4660, 25).status, "dns_error");
    t.eq(quality.dns_result(chr(18, 52, 131, 128, 0, 1, 0, 0, 0, 0, 0, 0), 4660, 25).status, "truncated");
    t.eq(quality.dns_result("", 4660, 25).status, "invalid_response");
});

t.test("extended diagnostics require explicit opt-in", () => {
    t.eq(quality.extended_quality_enabled({}), false);
    t.eq(quality.extended_quality_enabled({ connection_quality_extended: "0" }), false);
    t.eq(quality.extended_quality_enabled({ connection_quality_extended: "1" }), true);
    let real = clash.request;
    clash.request = (method, path, body) => {
        t.eq(path, "/proxies/direct-out/delay?url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204&timeout=4000");
        return { status: 200, body: '{"delay":45}' };
    };
    t.eq(quality.probe("direct-out", "https://cp.cloudflare.com/generate_204"), { status: "ok", delay_ms: 45 });
    clash.request = real;
});

t.test("curl timings report separate phases and distinguish failures", () => {
    let stdout = '{"http_code":"204","remote_ip":"192.0.2.1","dns":0.050,"connect":0.080,"tls":0.150,"first_byte":0.210,"total":0.211}';
    t.eq(quality.curl_result({ status: 0, stdout }), {
        status: "ok", http_status: 204, remote_ip: "192.0.2.1",
        dns_ms: 50, tcp_ms: 30, tls_ms: 70, first_byte_after_tls_ms: 60, total_ms: 211
    });
    t.eq(quality.curl_result({ status: 28, stdout: "" }), { status: "failed", exit_code: 28 });
    t.eq(quality.curl_result({ status: 0, stdout: "invalid" }), { status: "invalid_response" });
    t.eq(quality.curl_result({ status: 0, stdout: replace(stdout, '"204"', '"302"') }).status, "unexpected_http_status");
    t.eq(quality.curl_result({ status: 0, stdout: replace(stdout, '0.150', '0.010') }), { status: "invalid_response" });
});

t.test("router HTTP comparison pairs each provider with IPv4 and IPv6", () => {
    let plan = quality.router_http_plan();
    t.eq(length(plan), 8);
    t.eq(map(plan, (item) => [ item.provider, item.family, item.expected_status ]), [
        [ "google", 4, 204 ], [ "google", 6, 204 ],
        [ "cloudflare", 4, 204 ], [ "cloudflare", 6, 204 ],
        [ "apple", 4, 200 ], [ "apple", 6, 200 ],
        [ "yandex", 4, 204 ], [ "yandex", 6, 204 ]
    ]);
    for (let item in plan) {
        t.eq(item.argv[2], "-" + item.family);
        t.eq(item.argv[length(item.argv) - 1], item.url);
        t.ok(index(item.argv, "--max-time") >= 0);
    }
    let stdout = '{"http_code":"200","remote_ip":"2001:db8::1","dns":0.001,"connect":0.040,"tls":0.080,"first_byte":0.120,"total":0.121}';
    t.eq(quality.curl_result({ status: 0, stdout }, 200).status, "ok");
    t.eq(quality.curl_result({ status: 0, stdout }, 204).status, "unexpected_http_status");
});

t.test("configured latency test URL is used with a safe default", () => {
    let url = "https://api.browser.yandex.ru/generate_204";
    t.eq(quality.latency_url({ latency_test_url: url }), url);
    t.eq(quality.latency_url({ latency_test_url: "https://www.gstatic.com/generate_204" }), "https://www.gstatic.com/generate_204");
    t.eq(quality.latency_url({}), "https://www.gstatic.com/generate_204");
    t.eq(quality.latency_url({ latency_test_url: "" }), "https://www.gstatic.com/generate_204");
    t.eq(quality.latency_url({ latency_test_url: "file:///etc/passwd" }), "https://www.gstatic.com/generate_204");
    t.eq(quality.latency_url({ latency_test_url: "https://www.gstatic.com/generate_204" }, "direct-out"), url);
    t.eq(quality.latency_url({ latency_test_url: "https://example.com/check" }, "direct-out"), url);
    t.eq(quality.latency_url({ latency_test_url: "https://example.com/check" }, "My VPN"), "https://example.com/check");
    let real = clash.request;
    clash.request = (method, path, body) => {
        t.eq(path, "/proxies/direct-out/delay?url=https%3A%2F%2Fapi.browser.yandex.ru%2Fgenerate_204&timeout=4000");
        return { status: 200, body: '{"delay":35}' };
    };
    t.eq(quality.probe("direct-out", quality.latency_url({ latency_test_url: "https://www.gstatic.com/generate_204" }, "direct-out")), { status: "ok", delay_ms: 35 });
    clash.request = real;
});

t.test("FakeIP ranges are identified and excluded from public IPv6 route checks", () => {
    t.eq(quality.fakeip_address("198.18.0.51"), true);
    t.eq(quality.fakeip_address("2001:2::31"), true);
    t.eq(quality.fakeip_address("2001:0002:0:0:0:0:0:31"), true);
    t.eq(quality.fakeip_address("142.251.154.120"), false);
    t.eq(quality.route_target("2001:4860:4826:7800::"), true);
    t.eq(quality.route_target("2a02:6b8::1d0"), true);
    t.eq(quality.route_target("2001:2::31"), false);
    t.eq(quality.route_target("2001:db8::1"), false);
    t.eq(quality.route_target("fe80::1"), false);
    t.eq(quality.route_target("198.18.0.51"), false);
});

t.test("IPv6 route lookup reports device and gateway without source address", () => {
    t.eq(quality.route_result({ status: 0, stdout: "2001:4860::1 via fe80::1 dev pppoe-wan src 2001:db8::2 metric 1024\n" }),
        { status: "ok", device: "pppoe-wan", gateway: "fe80::1" });
    t.eq(quality.route_result({ status: 0, stdout: "2001:4860::1 dev pppoe-wan" }),
        { status: "ok", device: "pppoe-wan", gateway: null });
    t.eq(quality.route_result({ status: 2, stdout: "" }), { status: "unavailable", exit_code: 2 });
});

t.test("TCP diagnostics extract only configured endpoints without credentials", () => {
    let targets = quality.tcp_targets({ outbounds: [
        { type: "parser", tag: "v4", link: "vless://secret@179.254.148.47:443?security=reality#name" },
        { type: "parser", tag: "same", link: "vless://other@179.254.148.47:443" },
        { type: "parser", tag: "v6", link: "vless://secret@[2001:db8::1]:8443?security=tls" },
        { type: "vless", tag: "dual", server: "vpn.example.com", server_port: 443 },
        { type: "vless", tag: "detour", server: "skip.example.com", server_port: 443, detour: "v4" },
        { type: "hysteria2", tag: "udp", server: "skip.example.com", server_port: 443 },
        { type: "parser", tag: "quic", link: "vless://secret@skip.example.com:443?type=quic" },
        { type: "vless", tag: "fake", server: "198.18.0.1", server_port: 443 },
        { type: "vless", tag: "invalid", server: "bad/host", server_port: 443 }
    ] });
    t.eq(targets, [
        { host: "179.254.148.47", port: 443, tags: [ "v4", "same" ] },
        { host: "2001:db8::1", port: 8443, tags: [ "v6" ] },
        { host: "vpn.example.com", port: 443, tags: [ "dual" ] }
    ]);
    t.eq(map(quality.tcp_plan(targets, 0), (item) => [ item.host, item.family, item.port ]), [
        [ "179.254.148.47", 4, 443 ], [ "2001:db8::1", 6, 8443 ],
        [ "vpn.example.com", 4, 443 ], [ "vpn.example.com", 6, 443 ]
    ]);
    t.eq(quality.tcp_plan([], 10), []);
});

t.test("TCP probes rotate large target lists and distinguish socket failures", () => {
    let targets = [];
    for (let i = 0; i < 10; i++)
        push(targets, { host: "vpn" + i + ".example.com", port: 443, tags: [] });
    t.eq(length(quality.tcp_plan(targets, 0)), 16);
    t.eq(quality.tcp_plan(targets, 1)[0].host, "vpn8.example.com");
    t.eq(quality.tcp_address("198.18.0.1", 4), false);
    t.eq(quality.tcp_address("2001:2::1", 6), false);
    t.eq(quality.tcp_address("::ffff:192.0.2.1", 6), false);
    t.eq(quality.tcp_address("2001:db8::1", 6), true);
    t.eq(quality.tcp_failure("Connection timed out", 4000), { status: "timeout", elapsed_ms: 4000 });
    t.eq(quality.tcp_failure("Connection refused", 20).status, "refused");
    t.eq(quality.tcp_failure("Network is unreachable", 0).status, "unreachable");
});

t.done();
