# Experimental native Direct DNS

The opt-in integration reads the generated DNS rules, pins supported local rule sets to identical immutable JSON snapshots and reads supported remote rule sets from the sing-box-forkop file cache, and applies DNS redirection only after the helper has opened its listeners. Matching Direct DNS queries go straight to the router resolver at 127.0.0.1:53. The original source address of fallback queries is retained with transparent sockets; MAC-specific listeners and matching DNS-rule aliases preserve the generated device rules. Existing sections and rule priority remain authoritative; unimplemented matching semantics stay in the core.

Build a Linux binary for the router architecture from this directory (Go 1.22 or later, CGO_ENABLED=0). Install it as /usr/bin/nexroute-direct-dns with executable permissions, and install the OpenWrt conntrack utility. The normal NexRoute package is noarch and does not include this architecture-specific binary. The separate helper archives remain available for the legacy split packages. The 2.1.6 APK verification artifact now contains the optional universal all-in-one APK, which includes LuCI, Russian localization and all helper archives and selects the appropriate executable during live installation. Enable Native Direct DNS under Direct in an individual section's Route tab. A section's direct_dns_native option accepts 1 to opt in and 0 to opt out. For compatibility, an absent option or the old inherit value still reads the former global setting, which is no longer displayed in Settings. The default for new configurations is off. Apply settings after changing the section. Ports 16100–16163 and 16200–16263 and mark bit 0x20000000 are reserved in this mode.

Remote providers remain unchanged in the generated sing-box configuration. Only sing-box downloads and updates them, using each provider's configured HTTP client, detour and update interval. Native Direct DNS reads the exact provider files under the enabled absolute cache path plus .rule-sets (for example /tmp/sing-box/cache.db.rule-sets), using the core's tag and cache-ID filename algorithm. No second database connection or HTTP download is made. The helper checks file changes every five seconds in a separate worker; SRS sets are decoded using the installed sing-box rule-set decompile command. Supported flat domain and IP-only sets are validated and swapped into the relay in memory without a core reload. A failed core download leaves the last good cache in use. Missing initial files, unsupported formats or newly published sets with unsupported logical constraints are delegated to the core. Local snapshots are refreshed on configuration reload. The legacy DNS-only path retains the system TTL. Protocol 3 full transport bypass clamps the returned DNS TTL to the installed kernel lease. DNS over HTTPS or TLS sent directly by clients is not intercepted by this feature.

The active plan's CoreSets map records remote cache paths (Sets is reserved for local snapshots). The runtime log reports when a rule set is loaded from the core cache. On older core builds without file-backed rule-set cache, the rule stays in sing-box.

The helper supervises activation using an expiring nftables set. When stopped, the existing capture remains available. Existing NAT connections may briefly need to reconnect; the lifecycle removes matching conntrack entries for the relay's old ports. This is not a production-ready release until full OpenWrt tests with the actual core and firewall pass.

Tests: go test -race ./... . The optional TestTransparentOriginalIP requires an isolated network namespace with a marked local route for IPv4 and IPv6; it tests TCP/UDP with nonlocal IPv4, IPv6 and link-local IPv6 source addresses. The standalone -config mode is still available for independent testing.

## Prebuilt helper targets

Match the router's package architecture (shown by `cat /etc/apk/arch` on APK-based OpenWrt or `opkg print-architecture` on older versions), rather than the architecture of the computer or phone used to download the package.

| OpenWrt CPU family | Helper target |
| --- | --- |
| x86_64 | amd64 |
| i386_pentium4 | 386 |
| aarch64_* | arm64 |
| arm_cortex-a* (ARMv7 with VFP) | armv7 |
| ARMv6 with VFP | armv6 |
| ARMv5, little-endian | armv5 |
| mipsel_* | mipsle-softfloat |
| mips_* | mips-softfloat |
| mips64el_* | mips64le-softfloat |
| mips64_* | mips64-softfloat |
| riscv64_* | riscv64 |
| loongarch64_* | loong64 |

Check CPU support separately; a helper build does not imply the required sing-box-forkop build exists or that the router has sufficient RAM/flash. Unsupported CPUs are not covered. The helper archives contain an executable named `nexroute-direct-dns`. Verify its archive using the corresponding line in DIRECT-DNS-SHA256SUMS before extracting and installing it. Rebuilding locally: `./build-release.sh 2.1.6 /absolute/output/path`. The test workflow does not publish an official release.

## All-in-one APK

The Verify APK packages workflow builds two compact test APKs: `nexroute_2.1.8_aarch64_cortex-a53.apk` and `nexroute_2.1.8_x86_64.apk`. Each contains only the matching helper executable, owned by APK, and no helper archives. The APK metadata carries the exact OpenWrt architecture. Set `NEXROUTE_ALL_IN_ONE_ARCH` to one architecture or a space-separated list of supported architectures, e.g. `NEXROUTE_ALL_IN_ONE=1 NEXROUTE_ALL_IN_ONE_ARCH='aarch64_cortex-a53 x86_64' ./build.sh 2.1.8 /absolute/output/path`. Split packages and standalone helper archives remain available; a build without the architecture variable retains the legacy universal APK.

The older universal build produced `nexroute_2.1.6.apk` and its checksum. It contains the backend, UI, Russian translation and all 12 compressed helper targets. The post-install hook detects the package architecture, verifies the embedded archive and extracts only the selected executable. The remaining archives stay on flash as package-owned files, so the APK and installed footprint are considerably larger than the split packages. Native Direct DNS remains off by default. System dependencies (including sing-box-forkop, luci-base and conntrack) must still be available through the package manager.

This is an experimental live-install package. Do not mix it with the same-version split APKs. Back up settings before attempting a migration from an existing split installation; package replacement and future upgrades with the existing Components updater need testing on a real router. The release workflow retains the split assets for compatibility. To build locally, use `NEXROUTE_ALL_IN_ONE=1 ./build.sh 2.1.6 /absolute/output/path` from the repository root.

## Device-scoped experimental capture

Native Direct DNS only intercepts sources explicitly selected by a Direct section: MAC addresses, source IP/CIDR or the router itself. An unscoped legacy DNS-only section continues to use normal core DNS; an explicitly enabled protocol 3 Direct domain/IP section may capture the normal LAN/router scope. Local-zone and unmatched-system-DNS rules are not classified as Direct merely because they use dnsmasq. The relay preserves earlier DNS rule priority and delegates nonmatching queries from selected devices to sing-box. The experimental switch remains opt-in until end-to-end testing succeeds.

Before arming redirects, the relay now requires DNS responses from the local resolver and each scoped core alias over TCP/UDP and the enabled address families. Core probes use an alias-only predefined response and documentation-range source addresses; they do not depend on an external DNS service. If the startup probes fail, a listener fails, or a request failure is followed by two failed forwarding health checks, native capture is disarmed and is not automatically respawned into a failing state. An individual upstream timeout or reset does not stop the helper if the health check succeeds. Request errors are coalesced and health checks are rate limited after a successful check. Existing relay conntrack entries are removed. A new configuration application may retry it. This is a safety check, not a substitute for testing actual LAN clients.

The most recent 128 completed native DNS exchanges are kept in the private runtime directory and restored across helper restarts, including after fail-open. They are cleared when the service is explicitly stopped, native capture is disabled, or the router reboots. History is not a worker health indicator. The synthetic health checks verify resolver reachability and the marked forwarding path, not every external DNS domain or client address.

Native DNS monitoring publishes bounded snapshots of genuine in-flight requests and completed successful exchanges. The active view samples the worker's snapshot every second; short DNS requests can complete between samples and appear only in Closed. The worker publishes changes at up to two snapshots per second. Active rows disappear when the query ends or the worker snapshot is stale; only a completed exchange produces a closed-history row. DNS rows cannot be closed through Clash API controls. No traffic is delayed for monitoring.

When the Direct filter is selected, the Active + DNS (10 s) counter includes in-flight Direct DNS and completed Direct DNS exchanges from the last ten seconds in both native and ordinary sing-box modes. Completed exchanges remain in their separately labelled recent-completions list and cannot be closed again. The same filters and time window apply to the count and the list. Native DNS records milliseconds and the actual TCP/UDP protocol. Ordinary Direct DNS is reconstructed from matching core logs; elapsed context timestamps provide timing when available, otherwise syslog has second-level resolution. TCP/UDP is only shown when the corresponding inbound log is present. No traffic is delayed for monitoring.

## Optional full Direct DNS and transport matcher

See [IPMATCH.md](IPMATCH.md) for per-section opt-in, compact APK packaging, optional split packages, supported rule semantics, fail-open behavior, testing and device benchmarks. LuCI exposes one switch that saves the domain-based and IPMatch options together; the backend retains both keys for compatibility.
