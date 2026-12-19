# Native Direct DNS and transport bypass

LuCI exposes one Native Direct DNS switch for Direct actions. It saves both per-section UCI options `direct_dns_native` and `direct_ipmatch` together. The former per-section key `direct_dns_ipmatch` is read only when the new key is absent and migrated on save. Existing configurations with either option enabled load as enabled and are synchronized on save. LuCI checks protocol 3 compatibility (both helper binaries must be updated). Global IPMatch settings are ignored, never inherited. Successful IPMatch requests appear under Direct in monitoring with the transport marker `direct_ipmatch`.

## Runtime and guarantees

The generator records enabled sections' DNS and route rules in order, with static and reserved DNS guards. Protocol 3 probes supported domain or IP rules, resolves via the marked system resolver (127.0.0.1:53, 1.5 s timeout), and checks all final addresses. The relay installs section- and client-scoped IPv4/IPv6 timeout elements before returning the real answer with a bounded TTL. Failed installation, ambiguous rules or unmatched questions use the existing transparent sing-box backend. Only destination/domain matches of an explicitly opted-in Direct section acquire native transport leases or conntrack labels; device-wide and port-only rules retain their routing verdict without labelling arbitrary destinations. The Direct monitoring filter accepts labelled transport flows and existing DNS events, not generic Clash direct-out rows; ordinary Direct, Bypass, Connection, Block and unmatched traffic retain their existing handling. An independently configured legacy DNS-only section retains its resolver path when identified by the ordered matcher.

Supported: IN A/AAAA with a single validated CNAME chain, domain conditions, IP/CIDR rules, supported flat JSON/SRS sets, and source conditions. DNSSEC records, unknown constraints, mixed Direct sections, FakeIP, local answers and truncated/unsupported replies stay in the core. Port-constrained rules that cannot be evaluated at DNS time also stay in the core. MAC-only cross-family leases require a known MAC and no source-IP constraints. The kernel cannot identify a domain from its address: this is an opt-in IP-oriented mode, and observed conflicts revoke leases, not a guarantee of distinguishing unknown cached/DoH answers on shared IPs. See [the design and limits](../../docs/sections/direct-native-design.md).

Remote sets are read from the exact core cache paths; local files use the existing pinned snapshots. The worker refreshes every five seconds, checks inode/size/mtime for every used provider and atomically publishes a snapshot. Missing/changed/invalid files cause fallback; provider changes invalidate learned transport leases. A 500,000-prefix cache budget, 64 concurrent IPC connections and bounded request/answer sizes limit resource use; limits or IPC failure lead to core processing. A match never triggers a second upstream query. On a miss the core must independently decide, so another lookup is possible. Router DNS cache may absorb it. IPMatch is a separate process started and stopped by the relay; removing or replacing the executable makes the existing relay stop using it. Apply settings after an install/update to start the compatible version.

An unchanged provider whose local decode failed is retried after 30 seconds; a changed file is checked immediately. A transient nft transport failure closes the gate and retries a clean, empty transaction after 30 seconds (on the periodic renewal tick). Previously cached conflicting answers remain quarantined, including answers observed during the outage. Old leases are never replayed. A conflict-budget overflow remains fail-closed to native transport until restart.

Different domains independently verified in the same Direct section and client scope may share one destination lease. Existing advertised DNS lifetimes are not shortened by a subsequent answer; different sections/scopes and conflicting core answers still revoke and quarantine the address.

Integrated DNS admission is bounded separately for TCP sockets and UDP datagrams. Native execution has 16 TCP / 64 UDP slots and 8 requests per client; core has 48 TCP / 128 UDP slots and 24 requests per client. Per-path client quotas are shared across transports. Only active resolver exchanges hold execution slots; post-resolution matching and nft accounting remain bounded by ingress. The separate minute-level resolver summary includes mean and maximum Native slot occupancy. Exhausting TCP socket admission can reject new TCP sessions. Fallback releases the Native execution slot before trying core. A saturated speculative IPMatch probe delegates the unclassified question to core; a saturated final execution path returns SERVFAIL for ordinary queries. Admission overload does not trigger forwarding-health checks. Overload logs remain rate-limited with stage/reason counters. A separate logger emits nonempty fallback summaries once per minute, grouped by protocol and reason, with the interval delta and cumulative count. Each summary contains the latest sample's domain, query type, matching section ID, configured section action and rule (empty when unavailable). Sample fields describe one event, not every request in the batch; the configured action is not the final sing-box routing verdict. Detailed DNS history remains separately bounded. No per-domain counters are allocated.

Established Direct and core-owned flows keep their original path until completion; recovery changes new flows, not established connections. No blanket conntrack flush is performed by recovery. A fallback is not necessarily a VPN route: sing-box makes its own ordered routing decision. Provider-backed kernel subnet sets retry failed nft transactions after 60 seconds even without a new provider revision.

## Build and installation

From the repository root, for example:

```sh
NEXROUTE_ALL_IN_ONE=1 NEXROUTE_ALL_IN_ONE_ARCH='aarch64_cortex-a53 x86_64' ./build.sh 2.1.8 /absolute/output/path
```

The version above is a test version, not a published release. Each compact `nexroute_<version>_<arch>.apk` owns both DNS binaries along with LuCI and translations; install only the APK for your router architecture. The installer selects a compact APK for the exact router architecture when the release checksums list it, including conversion from a split installation at the same version. It does not silently replace installed compact DNS components with a split APK. Where no compact build exists, new and existing split installations continue to use split packages. Normal split packages and the legacy universal APK do not depend on IPMatch. Separate IPMatch IPK/APK builds remain available explicitly with `NEXROUTE_BUILD_IPMATCH=1` for legacy split deployments.

## Tests

```sh
cd tools/direct-dns
go test -race ./...
go test -tags ipmatch ./...
go test -run '^$' -bench '^BenchmarkIPMatch' -benchmem ./...
```

Backend tests include generation of the ordered plan without alteration of normal core policy; frontend tests cover settings and diagnostics. Verify APK packages builds and checks the two compact APKs containing both binaries. Real-router qualification is distinct from these tests: test LAN and router-origin traffic over UDP/TCP, IPv4/IPv6, explicit DNS and static hosts, mixed answers, high-priority Block/Connection, provider replacement, dnsmasq failure and IPMatch termination/removal.

## Device measurements

Use `benchmark-ipmatch.sh` on an isolated test router with dig available. Supply a file of representative domain names (one per line). Run with the feature disabled, then enable and apply settings, warm the same cache and repeat with identical input. The script does not modify settings, firewall or caches. Its DNS timing is dig's query time, and the process metrics are CPU ticks and sampled RSS; record CPU clock tick frequency when converting ticks to seconds. For a LAN-client path run DNS load from a separate test client and sample the router processes separately; loopback measurements cannot prove LAN capture. Report matched and fallback workloads separately, repeat warm and cold trials, and record router model, OpenWrt/core versions, cache size and query count. No physical-router numbers are claimed by the automated tests.

Validated CNAME-only NOERROR replies with no address, optional SOA and OPT are still delegated to core, but no longer create a client-wide conflict barrier. Malformed or ambiguous positive replies remain fail-closed. Rule-set generation changes quarantine previously delivered addresses until their outstanding leases expire. Fallback samples include a bounded detail field (specific unsupported-answer category or conflict IP, kind and remaining quarantine time when available), plus whether a speculative resolution ran and its duration.
