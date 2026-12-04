# Experimental native Direct DNS

The opt-in integration reads the generated DNS rules, pins supported remote/local rule sets to identical immutable JSON snapshots for the relay and sing-box, and applies DNS redirection only after the helper has opened its listeners. Matching Direct DNS queries go straight to the router resolver at 127.0.0.1:53. The original source address of fallback queries is retained with transparent sockets; MAC-specific listeners and matching DNS-rule aliases preserve the generated device rules. Existing sections and rule priority remain authoritative; unimplemented matching semantics stay in the core.

Build a Linux binary for the router architecture from this directory (Go 1.22 or later, CGO_ENABLED=0). Install it as /usr/bin/nexroute-direct-dns with executable permissions, and install the OpenWrt conntrack utility. The normal NexRoute package is noarch and does not include this architecture-specific binary. The separate helper archives remain available for the legacy split packages. The 2.1.6 APK verification artifact now contains the optional universal all-in-one APK, which includes LuCI, Russian localization and all helper archives and selects the appropriate executable during live installation. Enable Native Direct DNS under Direct in an individual section's Route tab. A section's direct_dns_native option accepts 1 to opt in and 0 to opt out. For compatibility, an absent option or the old inherit value still reads the former global setting, which is no longer displayed in Settings. The default for new configurations is off. Apply settings after changing the section. Ports 16100–16163 and 16200–16263 and mark bit 0x20000000 are reserved in this mode.

Remote SRS sets are decoded using the installed sing-box rule-set decompile command. Supported flat domain and IP-only sets needed before the relevant Direct rules are downloaded directly, validated and pinned. Automatic reload checks follow the configured list refresh interval (at most one hour between checks); on failure the previous valid snapshot is retained. Rules requiring the configured proxy download detour or unsupported logical constraints remain in sing-box. Existing core provider updates for pinned sets are replaced by the helper's scheduled refresh; a manual reload checks the same refresh interval. Local snapshots are also refreshed on reload. Direct responses retain system DNS TTL rather than rewriting records. DNS over HTTPS or TLS sent directly by clients is not intercepted by this feature.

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

Native Direct DNS only intercepts sources explicitly selected by a Direct section: MAC addresses, source IP/CIDR or the router itself. An unscoped Direct section continues to use the normal core DNS rules. Local-zone and unmatched-system-DNS rules are not classified as Direct merely because they use dnsmasq. The relay preserves earlier DNS rule priority and delegates nonmatching queries from selected devices to sing-box. The experimental switch remains opt-in until end-to-end testing succeeds.

Before arming redirects, the relay now requires DNS responses from the local resolver and each scoped core alias over TCP/UDP and the enabled address families. Core probes use an alias-only predefined response and documentation-range source addresses; they do not depend on an external DNS service. If a probe or later forwarding exchange fails, native capture is disarmed and is not automatically respawned into a failing state. Existing relay conntrack entries are removed. A new configuration application may retry it. This is a safety check, not a substitute for testing actual LAN clients.

## Monitoring

The Monitoring page reads a separate `nexroute native_monitoring` snapshot every five seconds while visible and auto-refresh is enabled. Native Direct / Bypass counters are matches of nftables priority rules, not a count of connections or total WAN traffic (offloaded flows may not increment these counters). Native DNS counters count completed upstream exchanges by system resolver or sing-box, and forwarding errors observed by the current worker. They reset when the worker restarts; the nftables counters reset when the rules are rebuilt. DNS statistics are unavailable when the worker or its snapshot is absent or stale. No per-domain history is stored. The existing active/closed connections list remains Clash API only: per-flow conntrack attribution and filtering of native traffic are not implemented by these aggregate counters.

The native observer now joins conntrack entries with bounded nftables observation sets (no packet or connection marks are changed). Direct and Bypass are attributed only when their actual accepting rule was observed. Other forwarded flows are labelled kernel routing, not a particular proxy or section. Router-originated flows are included only after an explicit native rule matched. The ordinary routing transaction is retried without observation if the kernel rejects the optional expressions. The observer retains at most 16384 IDs per set for up to one day since the last matching slow-path packet; old/offloaded connections may not be observed. At most 512 native flows are returned per poll. The list shows observed duration (a lower bound) and conntrack byte counts when accounting is available, otherwise a dash. The close buttons operate on sing-box only: deleting a conntrack entry cannot reliably terminate TCP/UDP and may disrupt NAT. The worker keeps up to 128 completed direct DNS exchanges in RAM, with short-lived A/AAAA/CNAME answer hints; no query payloads or durable domain history are saved. A DNS hint is not proof of which domain a later connection used. History in the browser is bounded and based on snapshots; short flows between polls can be missed.

The RPC response has separate size budgets for DNS history and native flows. A truncated flow snapshot is marked partial; an observer generation change does not create false closed entries. Connection tracking accounting is not enabled globally by monitoring; it uses the byte counters already supplied by the kernel.
