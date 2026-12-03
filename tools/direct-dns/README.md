# Experimental Direct DNS dispatcher

Standalone Linux DNS pre-router. This is an executable component, not an enabled NexRoute feature. It has no production nftables or service-lifecycle integration yet.

It selects a resolver before sending a DNS message. Matched Direct requests go to a local system DNS endpoint only; a timeout or transport error does not retry through the fallback. Other requests go to a separate local fallback. Rules are ordered, with the first match winning. It handles UDP, TCP, A, AAAA and HTTPS queries without rewriting response records. Source CIDRs restrict rules; listener profiles can represent independently classified devices. A configured loopback fallback source is available for future per-device metadata mapping, but that mapping is **not** installed by this component.

The rule_set field accepts local JSON rule-set snapshots. Flat domain, domain_suffix, domain_keyword and domain_regex rules are supported. IP-only branches do not match a DNS question; mixed or unsupported constraints fail configuration validation. Native SRS decoding, remote refresh and synchronization with the core's active rules are not implemented. Local JSON can be prepared from SRS with the existing sing-box rule-set decompile command.

Build and test on Linux with Go 1.22 or later:

    go test -race ./...
    go build -o nexroute-direct-dns .
    ./nexroute-direct-dns -config example.json -check

Example configuration uses loopback only for safe standalone testing. Do not redirect production client traffic to the example: a real deployment must preserve device identity on the fallback path, validate rule priority and snapshots, prevent DNS loops, supervise the process, and restore the old DNS redirect on failure. The noarch NexRoute package does not ship this binary. No existing settings or services are changed by these files.
