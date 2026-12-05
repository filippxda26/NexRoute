# Optional Direct DNS IP matcher

The global UCI option `direct_dns_ipmatch` defaults to 0. LuCI reports whether the relay and optional IPMatch binary implement protocol 1. Enable the option and apply the configuration only after installing compatible components. Per-section native domain DNS continues to work separately.

## Runtime and guarantees

The generator records each enabled section's DNS and route rules in their existing order, with static and reserved DNS guards. The relay first evaluates its unchanged native domain path, then asks IPMatch whether there is an eligible IP-only Direct candidate. Only then does it resolve via the marked system resolver (127.0.0.1:53, 1.5 s timeout). A second IPC call examines the actual answer. All addresses must match the same Direct section and no preceding applicable/unknown rule may take precedence. The original packet is returned unchanged. Otherwise the original question goes to the existing transparent sing-box backend; the source address and device profile are preserved. No new destination address is added to nftables, and no new downloader is introduced.

Supported: IN A/AAAA, IPv4/IPv6 CIDRs, single IP addresses, flat JSON versions 1–5 and SRS files decoded by the installed core, including flat GeoIP sets. Unsupported rules, ambiguous answers, CNAME, DNSSEC, negative/truncated responses, non-address types, mixed Direct sections and FakeIP ranges are delegated to sing-box. This deliberately does not attempt to reproduce the complete sing-box rule engine. Static records and local zones are guards. The existing per-section domain feature retains its own semantics. The global option can widen eligible DNS capture to all configured LAN/router profiles (not new network interfaces). The native capture expires if the relay stops.

Remote sets are read from the exact core cache paths; local files use the existing pinned snapshots. The worker refreshes every five seconds, checks inode/size/mtime for every used provider and atomically publishes a snapshot. Missing/changed/invalid files cause fallback. A 500,000-prefix cache budget, 64 concurrent IPC connections and bounded request/answer sizes limit resource use; limits or IPC failure lead to core processing. A match never triggers a second upstream query. On a miss the core must independently decide, so another lookup is possible. Router DNS cache may absorb it. IPMatch is a separate process started and stopped by the relay; removing or replacing the executable makes the existing relay stop using it. Apply settings after an install/update to start the compatible version.

## Build and installation

From the repository root, for example:

```sh
NEXROUTE_BUILD_IPMATCH=1 NEXROUTE_IPMATCH_ARCHES='aarch64_cortex-a53 x86_64' ./build.sh 2.1.8 /absolute/output/path
```

The version above is an example, not a published release. The output contains `nexroute-direct-dns-ipmatch_<version>_<arch>.ipk` and `.apk`, included in SHA256SUMS. Use the architecture reported by the router's package manager and the matching NexRoute version. The normal NexRoute packages do not depend on IPMatch. Both the standalone relay archive and all-in-one variants still omit IPMatch unless the separate package is installed. Install/remove using the router's normal package manager and apply settings afterward.

## Tests

```sh
cd tools/direct-dns
go test -race ./...
go test -tags ipmatch ./...
go test -run '^$' -bench '^BenchmarkIPMatch' -benchmem ./...
```

Backend tests include generation of the ordered plan without alteration of normal core policy; frontend tests cover settings and diagnostics. Verify APK packages builds and checks separate IPK/APK outputs. Real-router qualification is distinct from these tests: test LAN and router-origin traffic over UDP/TCP, IPv4/IPv6, explicit DNS and static hosts, mixed answers, high-priority Block/Connection, provider replacement, dnsmasq failure and IPMatch termination/removal.

## Device measurements

Use `benchmark-ipmatch.sh` on an isolated test router with dig available. Supply a file of representative domain names (one per line). Run with the feature disabled, then enable and apply settings, warm the same cache and repeat with identical input. The script does not modify settings, firewall or caches. Its DNS timing is dig's query time, and the process metrics are CPU ticks and sampled RSS; record CPU clock tick frequency when converting ticks to seconds. For a LAN-client path run DNS load from a separate test client and sample the router processes separately; loopback measurements cannot prove LAN capture. Report matched and fallback workloads separately, repeat warm and cold trials, and record router model, OpenWrt/core versions, cache size and query count. No physical-router numbers are claimed by the automated tests.
