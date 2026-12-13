// Periodic samples run in a child of the state service, never on its RPC loop.
let common = require("core.common");
let ip = require("core.ip");
let url = require("core.url");
let exec = require("core.exec");
let fs = require("fs");
let socket = require("socket");
let uci = require("core.uci");
let constants = require("core.constants");
let connections = require("config.connections");
let clash = require("singbox.clash_api");
let sb = require("singbox.constants");
let health = require("service.health");

const GOOGLE_URL = "https://www.gstatic.com/generate_204";
const ALTERNATIVE_URL = "https://cp.cloudflare.com/generate_204";
const APPLE_URL = "https://www.apple.com/library/test/success.html";
const DIRECT_TEST_URL = "https://api.browser.yandex.ru/generate_204";
const CURL_TIMINGS = '{"http_code":"%{http_code}","remote_ip":"%{remote_ip}","dns":%{time_namelookup},"connect":%{time_connect},"tls":%{time_appconnect},"first_byte":%{time_starttransfer},"total":%{time_total}}';
const TIMEOUT_MS = 4000;
const TCP_TARGETS_PER_SAMPLE = 8;
const TCP_TYPES = [ "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "shadowtls", "ssh" ];

function encoded(value) {
    let result = "";
    for (let i = 0; i < length(value); i++) {
        let c = substr(value, i, 1);
        result += match(c, /^[A-Za-z0-9_.~-]$/) ? c : sprintf("%%%02X", ord(c));
    }
    return result;
}

function ubus_json(object, method, args) {
    return common.parse_json(exec.output([ "ubus", "-t", "3", "call", object, method, sprintf("%J", args ?? {}) ]));
}

function number_or_null(value) {
    return type(value) == "int" || type(value) == "double" ? value : null;
}

function emit(kind, value, level) {
    exec.log(level ?? "info", "[quality] " + kind + " " + sprintf("%J", value));
}

function counter(device, name) {
    if (!match(device, /^[A-Za-z0-9_.:@-]+$/))
        return null;
    let text = trim(fs.readfile("/sys/class/net/" + device + "/statistics/" + name) ?? "");
    return match(text, /^[0-9]+$/) ? int(text) : null;
}

// ICMP is not the VPN latency check. Bind to the actual WAN device and distinguish
// a failed command from a completed ping with zero replies.
function ping_metrics(output) {
    let packets = match(output ?? "", /([0-9]+) packets transmitted, ([0-9]+) (packets )?received/);
    if (!packets || int(packets[1]) == 0)
        return { status: "unavailable" };
    let sent = int(packets[1]), received = int(packets[2]);
    if (received > sent)
        return { status: "unavailable" };
    let rtt = match(output, /(round-trip|rtt) min\/avg\/max(\/[a-z]+)? = ([0-9.]+)\/([0-9.]+)\/([0-9.]+)/);
    return {
        status: received == sent ? "ok" : received == 0 ? "no_reply" : "packet_loss",
        sent, received, loss_pct: (sent - received) * 100.0 / sent,
        min_ms: rtt ? common.parse_json(rtt[3]) : null,
        avg_ms: rtt ? common.parse_json(rtt[4]) : null,
        max_ms: rtt ? common.parse_json(rtt[5]) : null
    };
}

function wan_ping(device, family) {
    let target = family == 6 ? "2606:4700:4700::1111" : "1.1.1.1";
    if (!match(device, /^[A-Za-z0-9_.:@-]+$/))
        return;
    let result = exec.combined([ family == 6 ? "ping6" : "ping", "-I", device, "-c", "3", "-W", "1", "-w", "5", target ]);
    let metrics = ping_metrics(result.output);
    emit("wan.ping", { device, family, target, ...metrics }, metrics.status == "ok" ? "info" : "warn");
}

// Raw DNS messages allow HTTPS (type 65), which ucode's resolv module cannot query.
const DNS_TYPES = { A: 1, AAAA: 28, HTTPS: 65 };

function dns_packet(name, kind, id) {
    let qtype = DNS_TYPES[kind];
    if (qtype == null)
        return null;
    let packet = chr((id >> 8) & 255, id & 255, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0);
    for (let label in split(name, ".")) {
        if (!match(label, /^[a-z0-9-]{1,63}$/))
            return null;
        packet += chr(length(label)) + label;
    }
    return packet + chr(0, 0, qtype, 0, 1);
}

function dns_result(packet, id, elapsed) {
    if (length(packet ?? "") < 12 || ord(packet, 0) != ((id >> 8) & 255) ||
        ord(packet, 1) != (id & 255) || !(ord(packet, 2) & 128))
        return { status: "invalid_response", delay_ms: elapsed };
    let code = ord(packet, 3) & 15;
    let names = { "0": "NOERROR", "1": "FORMERR", "2": "SERVFAIL", "3": "NXDOMAIN", "4": "NOTIMP", "5": "REFUSED" };
    return {
        status: ord(packet, 2) & 2 ? "truncated" : code == 0 || code == 3 ? "ok" : "dns_error",
        rcode: names["" + code] ?? ("" + code),
        answers: ord(packet, 6) * 256 + ord(packet, 7),
        delay_ms: elapsed
    };
}

function dns_probe(name, kind) {
    let start = common.monotonic_ms();
    let id = start & 65535;
    let packet = dns_packet(name, kind, id);
    let conn = null;
    let result;
    try {
        conn = socket.connect(sb.DNS_INBOUND_ADDRESS, sb.DNS_INBOUND_PORT,
            { socktype: socket.SOCK_DGRAM }, 1000);
        if (!conn || conn.send(packet) != length(packet)) {
            result = { status: "socket_error", delay_ms: common.monotonic_ms() - start };
        }
        else {
            let ready = socket.poll(3500, conn);
            if (ready?.[0]?.[1] === 0)
                result = { status: "timeout", delay_ms: common.monotonic_ms() - start };
            else if (!ready)
                result = { status: "socket_error", delay_ms: common.monotonic_ms() - start };
            else {
                let reply = conn.recv(4096);
                result = dns_result(reply, id, common.monotonic_ms() - start);
            }
        }
    }
    catch (e) {
        result = { status: "socket_error", delay_ms: common.monotonic_ms() - start };
    }
    if (conn)
        conn.close();
    return result;
}

// The DNS record type does not identify the upstream transport family.
function dns_server_family(server) {
    return ip.valid_ipv4(server) ? 4 : ip.valid_ipv6(server) ? 6 : null;
}

function dns_quality(settings) {
    let config = common.read_json_file(sb.config_path(settings));
    let found = false;
    for (let rule in config?.dns?.rules ?? []) {
        // Read the active configuration, not the UCI order, to avoid assigning a result to the wrong server.
        if (rule.inbound != sb.DNS_INBOUND_TAG || type(rule.domain) != "string" ||
            !match(rule.domain, /^nexroute-quality-[0-9]+[.]example[.]com$/) || rule.disable_cache != true)
            continue;
        let server = filter(config.dns.servers ?? [], (item) => item.tag == rule.server)[0];
        if (!server)
            continue;
        found = true;
        for (let kind in keys(DNS_TYPES)) {
            let result = dns_probe(rule.domain, kind);
            emit("dns", { tag: server.tag, transport: server.type, server: server.server ?? null,
                port: server.server_port ?? null, configured_family: dns_server_family(server.server ?? ""),
                detour: server.detour ?? null, query_type: kind,
                name: rule.domain, ...result }, result.status == "ok" ? "info" : "warn");
        }
    }
    if (!found)
        emit("dns", { status: "probe_rules_unavailable", reason: "apply configuration" }, "warn");
}

function wan_candidate(name, default_route) {
    return default_route || match(name, /^(wan|wwan)(_?6)?$/) != null;
}

function wan() {
    let result = ubus_json("network.interface", "dump");
    if (type(result?.interface) != "array") {
        emit("wan", { status: "unavailable" }, "warn");
        return;
    }
    let found = false;
    let probes = {};
    for (let iface in result.interface) {
        let name = common.as_string(iface.interface);
        let default_ipv4 = length(filter(iface.route ?? [], (r) => r.mask == 0 && r.target == "0.0.0.0")) > 0;
        let default_ipv6 = length(filter(iface.route ?? [], (r) => r.mask == 0 && r.target == "::")) > 0;
        if (!wan_candidate(name, default_ipv4 || default_ipv6))
            continue;
        found = true;
        let device = common.as_string(iface.l3_device || iface.device);
        emit("wan", {
            interface: name, device, up: iface.up === true, pending: iface.pending === true,
            uptime_s: number_or_null(iface.uptime), default_ipv4, default_ipv6,
            rx_errors: counter(device, "rx_errors"), tx_errors: counter(device, "tx_errors"),
            rx_dropped: counter(device, "rx_dropped"), tx_dropped: counter(device, "tx_dropped")
        }, iface.up === true ? "info" : "warn");
        if (iface.up === true) {
            for (let route in iface.route ?? []) {
                let family = route.mask == 0 && route.target == "::" ? 6 :
                    route.mask == 0 && route.target == "0.0.0.0" ? 4 : 0;
                if (family)
                    probes[device + "/" + family] = { device, family };
            }
        }
    }
    for (let key, probe in probes)
        wan_ping(probe.device, probe.family);
    if (!found)
        emit("wan", { status: "no_wan_interface_detected" });
}

function latency_url(settings, tag) {
    if (tag == sb.DIRECT_OUTBOUND_TAG)
        return DIRECT_TEST_URL;
    let url = trim(common.option(settings, "latency_test_url", GOOGLE_URL));
    return length(url) <= 1000 && match(url, /^https?:\/\/[^ \t\r\n]+$/) ? url : GOOGLE_URL;
}

function fakeip_address(address) {
    return ip.prefix_contains(sb.FAKEIP_INET4_RANGE, address) ||
        ip.prefix_contains(sb.FAKEIP_INET6_RANGE, address);
}

function route_target(address) {
    return ip.valid_ipv6(address) && ip.prefix_contains("2000::/3", address) &&
        ip.valid_public_ip(address) && !fakeip_address(address);
}

function route_result(result) {
    if (result.status != 0)
        return { status: "unavailable", exit_code: result.status };
    let text = trim(result.stdout ?? "");
    let device = match(text, /(^|[ \t\r\n])dev[ \t]+([^ \t\r\n]+)/)?.[2];
    let gateway = match(text, /(^|[ \t\r\n])via[ \t]+([^ \t\r\n]+)/)?.[2];
    if (!device || !match(device, /^[A-Za-z0-9_.:@-]+$/))
        return { status: "unavailable" };
    return { status: "ok", device, gateway: ip.valid_ipv6(gateway) ? gateway : null };
}

function probe(tag, url) {
    let path = "/proxies/" + encoded(tag) + "/delay?url=" + encoded(url ?? latency_url({}, tag)) + "&timeout=" + TIMEOUT_MS;
    try {
        let response = clash.request("GET", path, "");
        let data = common.parse_json(response.body);
        let delay = number_or_null(data?.delay);
        if (response.status == 200 && delay != null && delay > 0)
            return { status: "ok", delay_ms: delay };
        return { status: "failed", http_status: response.status };
    }
    catch (e) {
        return { status: "api_unavailable_or_timeout" };
    }
}

// These timings describe curl's system route, not sing-box's outbound. The router
// can itself be covered by NexRoute rules, and its resolver may differ from the core's.
function curl_result(result, expected_status) {
    if (result.status != 0)
        return { status: "failed", exit_code: result.status };
    let data = common.parse_json(result.stdout);
    if (type(data) != "object" || !match(data.http_code ?? "", /^[1-5][0-9][0-9]$/))
        return { status: "invalid_response" };
    let previous = 0;
    for (let key in [ "dns", "connect", "tls", "first_byte", "total" ]) {
        let value = number_or_null(data[key]);
        if (value == null || value < previous)
            return { status: "invalid_response" };
        previous = value;
    }
    let ms = (seconds) => int(seconds * 1000 + 0.5);
    return {
        status: int(data.http_code) == (expected_status ?? 204) ? "ok" : "unexpected_http_status",
        http_status: int(data.http_code), remote_ip: data.remote_ip ?? null,
        dns_ms: ms(data.dns), tcp_ms: ms(data.connect - data.dns),
        tls_ms: ms(data.tls - data.connect),
        first_byte_after_tls_ms: ms(data.first_byte - data.tls),
        total_ms: ms(data.total)
    };
}

function extended_quality_enabled(settings) {
    return common.bool_option(settings, "connection_quality_extended", false);
}

// Pair each HTTPS target with both address families and run them in parallel.
// These fixed references remain comparable when the user changes the primary URL.
function router_http_plan() {
    let plan = [];
    for (let target in [
        { provider: "google", url: GOOGLE_URL, expected_status: 204 },
        { provider: "cloudflare", url: ALTERNATIVE_URL, expected_status: 204 },
        { provider: "apple", url: APPLE_URL, expected_status: 200 },
        { provider: "yandex", url: DIRECT_TEST_URL, expected_status: 204 }
    ]) {
        for (let family in [ 4, 6 ])
            push(plan, {
                ...target, family,
                argv: [ "curl", "-q", "-" + family, "--silent", "--noproxy", "*",
                    "--connect-timeout", "3", "--max-time", "4", "--output", "/dev/null",
                    "--write-out", CURL_TIMINGS, target.url ]
            });
    }
    return plan;
}

function direct_quality(primary_url) {
    for (let url in [ GOOGLE_URL, "http://www.gstatic.com/generate_204", ALTERNATIVE_URL, DIRECT_TEST_URL ]) {
        if (url == primary_url)
            continue;
        let result = probe(sb.DIRECT_OUTBOUND_TAG, url);
        emit("outbound.compare", { tag: sb.DIRECT_OUTBOUND_TAG, url, ...result },
            result.status == "ok" ? "info" : "warn");
    }
    if (!exec.ok([ "curl", "--version" ])) {
        emit("router.http", { status: "unavailable", reason: "curl not installed" });
        return;
    }
    let plan = router_http_plan();
    let results = exec.capture_parallel(map(plan, (item) => item.argv));
    let targets = [];
    for (let i = 0; i < length(plan); i++) {
        let item = plan[i];
        let result = curl_result(results[i] ?? { status: 1 }, item.expected_status);
        let address = result.remote_ip ?? "";
        let fakeip = ip.valid_ip(address) ? fakeip_address(address) : null;
        emit("router.http", { family: item.family, provider: item.provider, url: item.url,
            fakeip, ...result }, result.status == "ok" ? "info" : "warn");
        if (item.family == 6 && route_target(address))
            push(targets, { provider: item.provider, target: address });
    }
    // The lookup is unmarked and describes the router's local routing decision,
    // not the path inside sing-box. Do not log the router's source address.
    let checks = [];
    for (let item in targets) {
        push(checks, [ "/sbin/ip", "-6", "route", "get", item.target ]);
        push(checks, [ "ping6", "-c", "2", "-W", "1", "-w", "4", item.target ]);
    }
    if (length(checks) == 0)
        return;
    let routes = exec.capture_parallel(checks);
    for (let i = 0; i < length(targets); i++) {
        let item = targets[i];
        let route = route_result(routes[i * 2] ?? { status: 1 });
        let ping = ping_metrics(routes[i * 2 + 1]?.stdout);
        emit("router.ipv6.route", { ...item, ...route }, route.status == "ok" ? "info" : "warn");
        emit("router.ipv6.ping", { ...item, ...ping }, ping.status == "ok" ? "info" : "warn");
    }
}

// Only inspect dial targets from the active configuration, never log a link or its credentials.
// Runtime subscription providers are not expanded in this file.
function tcp_targets(config) {
    let targets = {};
    for (let outbound in config?.outbounds ?? []) {
        let protocol = outbound.type;
        let host = outbound.server;
        let port = outbound.server_port;
        if (protocol == "parser") {
            let link = common.as_string(outbound.link);
            protocol = url.scheme(link);
            if (match(link, /[?&]type=(quic|kcp)(&|#|$)/))
                continue;
            // Strip query and fragment before the authority helper looks for userinfo.
            let authority = split(split(link, "#")[0], "?")[0];
            host = url.host(authority);
            port = url.port(authority);
        }
        if (index(TCP_TYPES, protocol) < 0 || outbound.network == "udp" ||
            outbound.transport?.type == "quic" || outbound.detour)
            continue;
        host = trim(common.as_string(host));
        let port_text = common.as_string(port);
        if (!match(port_text, /^[0-9]{1,5}$/) || int(port_text) < 1 || int(port_text) > 65535)
            continue;
        port = int(port_text);
        if (!ip.valid_ip(host) && (!length(host) || length(host) > 253 ||
            !match(host, /^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9.]$/)))
            continue;
        if (ip.valid_ip(host) && fakeip_address(host))
            continue;
        let key = lc(host) + "/" + port;
        if (!targets[key])
            targets[key] = { host, port, tags: [] };
        let tag = common.as_string(outbound.tag);
        if (tag != "" && index(targets[key].tags, tag) < 0)
            push(targets[key].tags, tag);
    }
    return map(keys(targets), (key) => targets[key]);
}

// A literal has only its configured family. A hostname is resolved separately for A and AAAA.
// Rotate large configurations instead of opening an unbounded number of connections per minute.
function tcp_plan(targets, minute) {
    let plan = [];
    let count = length(targets);
    for (let i = 0; i < count && i < TCP_TARGETS_PER_SAMPLE; i++) {
        let target = targets[(minute * TCP_TARGETS_PER_SAMPLE + i) % count];
        let families = ip.valid_ipv4(target.host) ? [ 4 ] :
            ip.valid_ipv6(target.host) ? [ 6 ] : [ 4, 6 ];
        for (let family in families)
            push(plan, { ...target, family });
    }
    return plan;
}

function tcp_address(address, family) {
    return (family == 4 ? ip.valid_ipv4(address) : ip.valid_ipv6(address)) &&
        !fakeip_address(address) && !ip.prefix_contains("::ffff:0:0/96", address);
}

function tcp_failure(error, elapsed) {
    let message = lc(common.as_string(error));
    let status = match(message, /timed out|timeout/) ? "timeout" :
        match(message, /refused/) ? "refused" :
        match(message, /unreachable|no route/) ? "unreachable" : "connect_error";
    return { status, elapsed_ms: elapsed };
}

// SO_ERROR must be checked after a writable nonblocking socket; writability alone
// also occurs when connect fails. The mark is already used by sing-box to avoid
// NexRoute's own transparent capture. No protocol bytes are sent.
function tcp_connect(address, port, family) {
    let start = common.monotonic_ms();
    let conn = socket.create(family == 6 ? socket.AF_INET6 : socket.AF_INET,
        socket.SOCK_STREAM | socket.SOCK_NONBLOCK);
    if (!conn)
        return { status: "socket_error" };
    let result;
    try {
        if (!conn.setopt(socket.SOL_SOCKET, socket.SO_MARK, sb.OUTBOUND_MARK))
            result = { status: "mark_error" };
        else if (conn.connect({ address, port }))
            result = { status: "ok", tcp_ms: common.monotonic_ms() - start };
        else {
            let initial = conn.error();
            if (!match(lc(common.as_string(initial)), /in progress|would block/))
                result = tcp_failure(initial, common.monotonic_ms() - start);
            else {
                let ready = socket.poll(TIMEOUT_MS, [ conn, socket.POLLOUT | socket.POLLERR | socket.POLLHUP ]);
                let elapsed = common.monotonic_ms() - start;
                if (!ready)
                    result = { status: "socket_error", elapsed_ms: elapsed };
                else if (!ready[0]?.[1])
                    result = { status: "timeout", elapsed_ms: elapsed };
                else {
                    let error = conn.getopt(socket.SOL_SOCKET, socket.SO_ERROR);
                    result = error === 0 && conn.peername()
                        ? { status: "ok", tcp_ms: elapsed }
                        : tcp_failure(error ? socket.strerror(error) : conn.error(), elapsed);
                }
            }
        }
    }
    catch (e) {
        result = { status: "socket_error" };
    }
    conn.close();
    return result;
}

function tcp_probe(host, port, family) {
    let start = common.monotonic_ms();
    let address = null;
    if (ip.valid_ip(host))
        address = tcp_address(host, family) ? host : null;
    else {
        let info = socket.addrinfo(host, port, {
            family: family == 6 ? socket.AF_INET6 : socket.AF_INET,
            socktype: socket.SOCK_STREAM
        });
        for (let entry in info ?? []) {
            if (tcp_address(entry.addr?.address, family)) {
                address = entry.addr.address;
                break;
            }
        }
    }
    let dns_ms = common.monotonic_ms() - start;
    if (!address)
        return { status: "no_usable_address", remote_ip: null, dns_ms };
    return { remote_ip: address, dns_ms, ...tcp_connect(address, port, family) };
}

function tcp_quality(settings) {
    let config = common.read_json_file(sb.config_path(settings));
    if (type(config) != "object") {
        emit("server.tcp", { status: "config_unavailable" }, "warn");
        return;
    }
    let targets = tcp_targets(config);
    let plan = tcp_plan(targets, int(common.now_seconds() / 60));
    if (!length(plan)) {
        emit("server.tcp", { status: "no_explicit_tcp_targets" });
        return;
    }
    // Resolve and dial in isolated, parallel children. The outer timeout also
    // bounds the system resolver, whose lookup has no native timeout argument.
    if (!exec.ok([ "sh", "-c", "command -v timeout >/dev/null" ])) {
        emit("server.tcp", { status: "unavailable", reason: "timeout not installed" }, "warn");
        return;
    }
    let library = getenv("NEXROUTE_LIB") || "/usr/lib/nexroute";
    let commands = map(plan, (item) => [
        "timeout", "8", "/usr/bin/ucode", "-L", library,
        library + "/service/connection_quality.uc", "tcp-probe",
        item.host, "" + item.port, "" + item.family
    ]);
    let results = exec.capture_parallel(commands);
    for (let i = 0; i < length(plan); i++) {
        let item = plan[i];
        let raw = results[i] ?? { status: 1 };
        let result = raw.status == 0 ? common.parse_json(raw.stdout) : null;
        if (type(result) != "object")
            result = { status: "probe_failed_or_timeout", exit_code: raw.status };
        emit("server.tcp", { ...item, route: "outbound_mark", ...result },
            result.status == "ok" || result.status == "no_usable_address" ? "info" : "warn");
    }
    if (length(targets) > TCP_TARGETS_PER_SAMPLE)
        emit("server.tcp", { status: "rotating_targets", total: length(targets), per_sample: TCP_TARGETS_PER_SAMPLE });
}

function sample() {
    emit("sample", { phase: "start" });
    try { wan(); } catch (e) { emit("wan", { status: "unavailable" }, "warn"); }
    if (!health.sing_box_service_running()) {
        emit("vpn", { status: "core_not_running" }, "warn");
    }
    else {
        let settings = uci.get_all(constants.NEXROUTE_CONFIG_NAME, "settings") ?? {};
        let tags = [ sb.DIRECT_OUTBOUND_TAG ];
        for (let section in uci.section_objects(constants.NEXROUTE_CONFIG_NAME, "section")) {
            if (!common.bool_option(section, "enabled", true) || !connections.is_connections_action(section.action))
                continue;
            let tag = sb.outbound_tag(connections.section_display_name(section[".name"]));
            if (tag != "" && index(tags, tag) < 0)
                push(tags, tag);
        }
        for (let tag in tags) {
            let primary_url = latency_url(settings, tag);
            let source = tag == sb.DIRECT_OUTBOUND_TAG ? "fixed" : primary_url == GOOGLE_URL ? "default" : "configured";
            let result = probe(tag, primary_url);
            emit("outbound", { tag, test_url: source, ...result },
                result.status == "ok" ? "info" : "warn");
            if (tag == sb.DIRECT_OUTBOUND_TAG && extended_quality_enabled(settings)) {
                try { direct_quality(primary_url); } catch (e) { emit("outbound.compare", { tag, status: "unavailable" }, "warn"); }
            }
        }
        if (extended_quality_enabled(settings)) {
            try { tcp_quality(settings); } catch (e) { emit("server.tcp", { status: "unavailable" }, "warn"); }
        }
        try {
            dns_quality(settings);
        }
        catch (e) {
            emit("dns", { status: "unavailable" }, "warn");
        }
    }
    emit("sample", { phase: "end" });
}

// An event-triggered probe is independent of the periodic quality-log setting.
// Reuse an existing cache-disabled, per-server rule when available. Otherwise
// test the normal core DNS path, explicitly without attributing it to a server.
function event_dns(tag) {
    let settings = uci.get_all(constants.NEXROUTE_CONFIG_NAME, "settings") ?? {};
    let config = common.read_json_file(sb.config_path(settings));
    let selected = null;
    for (let rule in config?.dns?.rules ?? []) {
        if (rule.server == tag && rule.inbound == sb.DNS_INBOUND_TAG && rule.disable_cache == true &&
            type(rule.domain) == "string" && match(rule.domain, /^nexroute-quality-[0-9]+[.]example[.]com$/)) {
            selected = rule.domain;
            break;
        }
    }
    let server = selected ? filter(config?.dns?.servers ?? [], (item) => item.tag == tag)[0] : null;
    if (!server)
        selected = null;
    for (let kind in [ "A", "AAAA" ]) {
        let result = dns_probe(selected ?? "example.com", kind);
        emit("event.dns", {
            requested_tag: tag, scope: selected ? "configured_server" : "normal_core_path",
            cache_disabled: selected != null,
            external_dns_checked: selected != null,
            transport: server?.type ?? null,
            configured_family: dns_server_family(server?.server ?? ""),
            query_type: kind, ...result
        }, result.status == "ok" ? "info" : "warn");
    }
}

if (ARGV[0] == "event-dns" && (sourcepath(1) == null || sourcepath(1) == "")) {
    event_dns(ARGV[1] ?? "");
    exit(0);
}

if (ARGV[0] == "tcp-probe" && (sourcepath(1) == null || sourcepath(1) == "")) {
    let family = int(ARGV[3]);
    let port = int(ARGV[2]);
    if ((family != 4 && family != 6) || port < 1 || port > 65535)
        exit(1);
    print(sprintf("%J", tcp_probe(ARGV[1], port, family)));
    exit(0);
}

if (ARGV[0] == "run" && (sourcepath(1) == null || sourcepath(1) == "")) {
    if (common.bool_option(uci.get_all(constants.NEXROUTE_CONFIG_NAME, "settings"), "connection_quality_logs", false))
        sample();
    exit(0);
}
return { encoded, probe, ping_metrics, dns_packet, dns_result, dns_server_family, wan_candidate, curl_result, extended_quality_enabled, router_http_plan, latency_url, fakeip_address, route_target, route_result, tcp_targets, tcp_plan, tcp_address, tcp_failure };
