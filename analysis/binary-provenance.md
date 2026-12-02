# Build clues in three retained miner binaries

Static review on December 1, 2026 UTC. The review read ELF headers, section tables, compiler strings and the embedded Go build information. It did not execute the samples. First-observed timestamps come from the retained honeypot artifact records.

| Sample | SHA-256 | First captured UTC | Static build clues |
|---|---|---|---|
| .16 | a151d3f4f2422531f30a843ffb35479596c86722bb103bdf8591105687f9b125 | 2026-10-27 21:23:45.624927 | Stripped and statically linked x86-64 ELF. Its .comment section identifies GCC 11.2.1 with compiler build tag 20211120. A separate Red Hat GCC 4.4.7 string is present outside that section. |
| .b0s | fba55fd42a6cb14c417c3922d09fbcd105bdce13aff48ef908e6a201174a535d | 2026-10-27 21:23:49.280113 | Stripped and statically linked x86-64 ELF. Its .comment section has the same GCC 11.2.1 build tag 20211120. |
| akbarniga.x86_64 | 3afe4a4e7a6c51b32f6dfed59064e78e4e50efa55b1434829386d848a22bbf9a | 2026-11-02 13:25:31.304524 | Stripped and statically linked x86-64 ELF. An embedded Go build record identifies Go 1.26.0, linux/amd64, and the development module browser_plus/browser_core. The stored source paths include /root/server/bot/browser/. The Go build record has no VCS revision or timestamp fields. |

The matching GCC tags identify a shared toolchain clue. The dates in these strings refer to the compiler, and the tags alone cannot connect the samples to one builder. Go 1.26.0 was released on February 10, 2026. If the embedded metadata reflects the actual public release toolchain, that date and the November 2 capture bound when the embedded component could have been built. The outer file's precise build date is unknown. [Go release history](https://go.dev/doc/devel/release#go1.26.0).

The /root path is consistent with a root-directory build environment such as a container. It provides no machine hostname or verified operator identity. The date, path, ABI and toolchain strings do not identify a geographic region.

## Deeper static findings

The following findings come from ELF metadata, embedded Go build information, readable strings and recovered Go function names. The samples were not executed.

### akbarniga.x86_64

This sample is more than a miner launcher. Its embedded function names and strings show several additional capability groups.

| Finding | What the binary contains | Assessment |
|---|---|---|
| Narrower component build window | Dependency `github.com/dop251/goja` appears as pseudo-version `v0.0.0-20261031103838-cf2ff0ec0b31`. The outer sample was first captured at 2026-11-02 13:25:31.304524 UTC. | Go's module reference says a pseudo-version timestamp is the UTC commit time. If the build record is authentic, the embedded Go component was built no earlier than 2026-10-31 10:38:38 UTC and no later than the outer sample's first capture, a window of 2 days, 2 hours, 46 minutes and 53.304524 seconds. This does not date the outer bot's compilation. |
| Reproducible build settings | `CGO_ENABLED=0`, `GOOS=linux`, `GOARCH=amd64`, `GOAMD64=v1`, `-buildmode=exe`, `-compiler=gc` and linker flags `-s -w`. | It was intentionally built as a self-contained baseline x86-64 Linux executable with Go symbol and DWARF tables stripped. The Go runtime still exposes package and function names. |
| Local module state | Main module `browser_plus/browser_core` is marked `(devel)`. No VCS revision, VCS time or dirty-tree field is stored. | The operator likely built an untagged local module. The metadata cannot identify a repository, account or host. Absence of VCS fields is not proof that version control was unused. |
| Privilege escalation | Strings and routines closely match the RxRPC path of the Dirty Frag Linux local privilege-escalation proof of concept. They reference `AF_RXRPC`, RxRPC keys, page-cache writes, a target file, staged kernel triggers and spawning a root shell. | This is strong evidence that the bot carries a local privilege-escalation component consistent with CVE-2026-43500. NVD describes that flaw as a local, low-complexity RxRPC write primitive with high confidentiality, integrity and availability impact. Static presence does not prove the exploit succeeded on a captured host. |
| Persistence | Embedded paths and unit text cover systemd services, timers, generators, root crontabs, shell startup files and many fallback locations. The recurring name is `network-dispatch`. | The binary was designed to survive reboots and adapt to different Linux service layouts. |
| Command and control clues | It contains `POST /api/v1/beacon`, an `X-Campaign` header, a structured beacon body and the strings `beacon.systemd-notify-service[.]co` and `mgmt-panel.serverstats-daemon[.]com`. | These are embedded beacon or management endpoint strings, not mining pools. Static strings alone do not establish that either host was contacted during the retained session. |
| Flood and proxy functions | Recovered Go names include `flooder.StartFlooder`, `flooder.KillAll`, Cloudflare challenge handling, proxy selection, cookie caching and multiple HTTP-oriented protocol labels. | The sample includes traffic-generation and access-bypass code unrelated to Monero mining. This broadens its role from miner manager to a multipurpose Linux bot. |
| Downloader and update logic | Strings select BusyBox, `wget` or `curl`, stage replacement binaries in `/tmp`, and include Linux and Android paths. | The sample can retrieve and replace components across more than one Linux-like environment. Static analysis does not show which branch ran on the honeypot. |
| Miner management | It maintains `.xmrig` configuration, PID, log and target files, writes an XMRig JSON configuration and uses a fallback `pool.supportxmr.com:3333` string when a wallet is configured. | This appears to be a controller that can deploy or manage a separate XMRig process. The fallback pool string is an unconfirmed mining destination unless session evidence shows it was used. |
| Hardening metadata | The ELF is fixed-address rather than PIE, has an executable stack marker, has no GNU RELRO program header and targets baseline x86-64. | These are build properties, not attribution clues. The executable-stack marker can also arise from assembly or linker inputs and does not by itself prove intent. |

The dependency versions embedded in this sample are `github.com/dlclark/regexp2/v2` v2.11.0, `github.com/dop251/goja` at commit prefix `cf2ff0ec0b31`, `github.com/go-sourcemap/sourcemap` v2.1.3, `github.com/google/pprof` at pseudo-version `v0.0.0-20230207041349-798e818bf904`, and `golang.org/x/text` v0.43.0. These can support future similarity searches across samples, but none identifies an operator by itself.

### Embedded components inside akbarniga.x86_64

ELF boundary analysis shows that the outer 16,803,776-byte file is a bundle rather than one monolithic program.

| Component | Location in outer file | Static details |
|---|---:|---|
| Outer bot | `0x0` | Statically linked x86-64 ELF containing Mirai-like bot functions, downloader code, persistence, mining control and Dirty Frag strings. |
| Root-shell stub, copy 1 | `0x17ef80` | Complete 184-byte x86-64 ELF. SHA-256 `c34906b4327f1ead3cf9f00643effd98c5d76d0a86adc4fa4c21b2695965c6c9`. It requests root user and group IDs and starts `/bin/sh`. |
| Root-shell stub, copy 2 | `0x17fec0` | Byte-identical second copy of the same 184-byte ELF. Outer-code references point to both copies. |
| Go flooder | `0x1c4464` | Complete 14,934,178-byte stripped Go ELF. SHA-256 `7a6fbee7258f49cef384a1cd46410017df89e94b11281d4ddc1479b09f1645b6`. GNU build ID `3598eac64109c972f2e3300f21ffc93a5df6f709`. Go build ID `YofRS2lsU1AbbsJKOlwi/yzJx-QZ0gEpo7A0-IXYz/Z9BJAr7FU9vk3WAJcLkt/9wjFITLeKn0sqmdgL5xE`. |

The Go payload retains a recoverable function table despite linker stripping. It contains 17,939 function records in total, including 117 under `browser_plus/browser_core`. Named functions include `flooder.StartFlooder`, `flooder.KillAll`, `internal/bypass.ClassifyTarget`, cookie-cache handling, Cloudflare challenge handling, `startFloodOnlyMode`, `resolveAutoProvider` and `launchFloodOne`. This proves the traffic-generation code is a separately buildable embedded program rather than an incidental collection of strings in the outer bot.

The Go component accepts provider modes described by its strings as `auto`, `CDNFLY`, `cloudflare` and `none`. Its precheck modes are described as `auto`, `burst`, `jitter` and `off`. Configuration names include `CDNFLY_API_URL`, `BYPASS_TYPE`, `BYPASS_URL`, `POST_DATA`, proxy-fetch settings, cookie-cache settings, rate controls and thread controls. These details are defensive fingerprints and do not show which options were selected in the retained execution.

The two tiny ELF files support the privilege-escalation interpretation. They are purpose-built root-shell stubs rather than general utilities. Their presence alongside source-identical Dirty Frag diagnostic strings shows that the sample packages both an escalation path and a post-escalation payload. It still does not prove the exploit succeeded on the honeypot.

### .16 and .b0s

Both samples combine XMRig code with host-control logic that is not part of a normal miner configuration.

| Finding | .16 | .b0s | Assessment |
|---|---|---|---|
| Persistence names | `/var/tmp/snap`, `/var/tmp/snapd`, `$HOME/.X0-lock`, `system-helper.service`, `system-helper.timer` and shell-startup hooks | `/var/tmp/snap.service.d`, `/var/tmp/snapd.service.d`, `/var/tmp/snap`, `/var/tmp/snapd`, `$HOME/.X0-lock`, `$HOME/.bash_history` and shell-startup hooks | The variants use overlapping persistence families but different disguised filenames. The `.bash_history` executable path in `.b0s` is particularly deceptive. |
| Cron concealment | A shell wrapper filters miner persistence entries from normal `crontab` listing and edit flows. | A different wrapper interferes with normal `crontab` behavior. | Both attempt to make persistence harder for an administrator to see or remove. |
| SSH-session interference | Shell-startup logic checks SSH environment variables and permits common file-transfer commands before exiting noninteractive sessions. | A related but shorter check is present. | This can disrupt remote administrative shells while leaving transfer paths available. The exact runtime effect depends on whether the startup-file modification succeeded. |
| Rival-process control | Commands terminate processes associated with `.b0s`, logs, duplicate `16` miners and selected GPU workloads. | Commands target suspicious `sshd` processes, duplicate `b0s` miners and selected GPU workloads. | The pair appears designed to suppress competitors and retain CPU or GPU resources. Some targets may also be cleanup of another component in the same campaign. |
| Public-IP discovery | Cloudflare trace, ipify, ifconfig.me, icanhazip and ipinfo strings | The same five public-IP services | The shared list is another campaign similarity clue. It reveals no region until a request and response are observed. |
| Pool selection | Seven SupportXMR regional endpoints are embedded | The same seven endpoints are embedded in JSON | The regional names are pool choices, not proof of the builder's physical location. |
| Hardening metadata | Fixed-address ELF, partial RELRO and an executable-stack marker | Fixed-address ELF, partial RELRO and a non-executable stack marker | The difference suggests separate link outputs or build inputs despite the shared GCC tag and overlapping code. It is not enough to infer separate authors. |

The `.16` and `.b0s` files are 3,373,344 and 1,719,760 bytes respectively. Their different sizes, entry points, section layouts, stack flags and persistence text show that they are distinct builds rather than byte-level copies with only wallet strings changed.

### Embedded components inside .16

The `.16` sample contains two additional ELF files.

| Component | Location in outer file | Static details |
|---|---:|---|
| UPX-packed executable | `0x1634b8` | Complete 1,615,886-byte x86-64 ELF with SHA-256 `dc7f88503a896fc7cc47cc0b31a536d7ec70b5486ce18ee7b13b6fb38e863de2`. It identifies UPX 4.24 and has no section table. It was not unpacked or executed during this review. |
| `libcommon.so` preload rootkit | `0x335408` | Complete 9,496-byte x86-64 shared object with SHA-256 `5a37be68e227a13a51876ab613e327a6d2188954d3a22c2195fd2927953d83a2` and GNU build ID `795213309f3a0b82eada4ac29a90be7cfb5c7b41`. |

The shared object exports replacements for `readdir` and `readdir64`, resolves the genuine libc functions with `dlvsym` or `dlsym`, detects when a caller is listing `/proc`, reads `/proc/<pid>/comm`, and suppresses entries whose command name equals `16`. The surrounding installer writes `/usr/local/lib/libcommon.so` and references `/etc/ld.so.preload`. Together, these facts establish process hiding through a dynamic-linker preload rootkit. This is stronger than a generic rootkit label.

The `GCC 4.4.7 20120313 (Red Hat 4.4.7-23)` string in `.16` belongs to the embedded `libcommon.so` `.comment` section. It does not describe the outer miner's compiler. The outer file's own `.comment` section identifies GCC 11.2.1 with build tag 20211120.

The outer `.16` file also embeds shell functions that falsify common administrative views. Its `top` wrapper filters the miner and `libbase.sh` from output. Its `crontab` wrapper hides persistence entries. Its `kill` wrapper removes requests for signal 9 before invoking the real command. It also installs a fail2ban policy with permanent bans and only three retries, which can impede other scanners or administrators while preserving the operator's foothold.

The `.b0s` sample has related concealment and preload installer strings, but no second valid ELF image is present in plaintext. Its `libdaemon.so` component appears intended to be retrieved or decoded at runtime. Static strings alone are not enough to claim that the shared object is identical to `.16`'s `libcommon.so`.

## External exact-hash sightings

Public records move the global sightings of two exact binaries earlier than the retained local captures.

| Sample | Retained local first capture | Earlier public exact-hash record |
|---|---|---|
| `.16` | 2026-10-27 21:23:45.624927 UTC | MalwareBazaar lists first seen at 2026-09-24 05:19:20 UTC. Joe Sandbox records submission at 2026-09-24 05:34:24 UTC. |
| `.b0s` | 2026-10-27 21:23:49.280113 UTC | MalwareBazaar cites a Kaspersky first-seen time of 2026-08-26 19:30:00 UTC. |

These are database observation times, not compile dates or proof of the campaign's beginning. TZ-CERT later listed the exact `.16` hash as `miner.malxmr/rootkit`, providing independent confirmation that the same file circulated beyond this honeypot collection. Independent reporting has associated the exact `.16` hash with the DIICOT or Mexals campaign. That family label is useful but should remain an attribution assessment rather than be presented as an operator identity.

## What remains unknown

Static analysis still does not recover a trustworthy computer name, username, country, timezone, source repository URL or exact compile timestamp. The `/root` toolchain path, regional pool hostnames, user-agent strings and service names are all easy to choose or inherit. They should not be treated as operator identity or location evidence.

Primary and independent references: [Go module pseudo-versions](https://go.dev/ref/mod#pseudo-versions), [NVD CVE-2026-43500](https://nvd.nist.gov/vuln/detail/CVE-2026-43500), [Linux RxRPC documentation](https://docs.kernel.org/networking/rxrpc.html), [Dirty Frag source match](https://github.com/linnemanlabs/dirtyfrag-arm64/blob/main/dirtyfrag_arm64.c), [MalwareBazaar `.16` record](https://bazaar.abuse.ch/sample/a151d3f4f2422531f30a843ffb35479596c86722bb103bdf8591105687f9b125/), [MalwareBazaar `.b0s` record](https://bazaar.abuse.ch/sample/fba55fd42a6cb14c417c3922d09fbcd105bdce13aff48ef908e6a201174a535d/), [Joe Sandbox `.16` analysis](https://www.joesandbox.com/analysis/1977190), and [TZ-CERT weekly report](https://www.tzcert.go.tz/sw/report/TZCERT-HON-26-0120-honeypot-report-16th-november-2026/download).
