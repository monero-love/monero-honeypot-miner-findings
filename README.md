# Monero honeypot miner findings

At 22:45 UTC on December 1, 2026, SupportXMR, HashVault and C3Pool reported **31.603179390002 XMR paid**, **0.040593404847 XMR unpaid** and **921.889 kH/s** across five Monero addresses we recovered from honeypot miner samples or their recorded launch settings. `.16` and `.b0s` accounted for every reported payout and all the hashrate in that snapshot.

## Safety warning

The `samples/` directory contains live Linux malware in AES-256 encrypted ZIP archives. The password is `password`. Do not extract or execute these files on a normal workstation, server or production network. The archives are supplied for defensive research in an isolated environment.

## Repository contents

| Path | Contents |
|---|---|
| [`evidence/`](evidence/) | Hashrate source data and chart, payout ledger, and SupportXMR dashboard captures |
| [`analysis/binary-provenance.md`](analysis/binary-provenance.md) | Detailed static findings, embedded components, build bounds and limitations |
| [`analysis/tables/`](analysis/tables/) | Wallet mappings, endpoints, session evidence and machine-readable findings |
| [`analysis/strings/`](analysis/strings/) | Static strings retained from binaries and deployment scripts |
| [`analysis/disassembly/`](analysis/disassembly/) | Static disassembly listings for the three complete ELF samples |
| [`analysis/scripts/`](analysis/scripts/) | Analysis and validation scripts used for the retained results |
| [`samples/`](samples/) | Password-protected samples and carved embedded components |
| [`SHA256SUMS`](SHA256SUMS) | SHA-256 manifest for every published research file |

The repository contains the complete filtered dataset underlying the article. It does not include the unrelated records from the broader 1,018-file honeypot quarantine snapshot.

## Hashrate and worker observations

The combined SupportXMR hashrate for `.16` and `.b0s` peaked at **1.022294 MH/s** at 20:37:44 UTC on December 1, 2026, across 480 matching timestamps. SupportXMR showed two active worker labels at 22:53 UTC that day, `16` and `b0s`. The highest directly observed count was three on November 6, 2026 at 01:14 UTC, when SupportXMR also showed `kworker`. A single label may represent multiple machines behind a proxy. The retained histories cannot establish an all-time worker count.

## Pool accounts

The unpaid amounts are credits reported by the queried pools. The paid amounts are cumulative pool payouts. A public Monero address alone cannot reveal the wallet's on-chain balance.

| Sample group | Hashrate (H/s) | Unpaid (XMR) | Paid (XMR) |
|---|---:|---:|---:|
| .16 | 830,889 | 0.022553005143 | 25.210068390002 |
| .b0s | 91,000 | 0.017704854623 | 6.393111 |
| akbarniga.x86_64 | 0 | 0.000195322161 | 0 |
| XMR deployment scripts | 0 | 0 | 0 |
| C3Pool JSP samples | 0 | 0.00014022292 | 0 |


### Pool accounts with nonzero results


| Sample group | Pool | Hashrate (H/s) | Unpaid (XMR) | Paid (XMR) |
|---|---|---:|---:|---:|
| .16 | [SupportXMR](https://www.supportxmr.com/api/miner/89PNDJssF3RbL6m7aSydYB4tLrvjZ28Cr8n4LucmFHat8botWkWr6oDPEaSHfeZn4wfA3dC5QsE7nZV1P6tE81sK2i9heam/stats) | 830,889 | 0.021729241208 | 25.210068390002 |
| .16 | [HashVault](https://api.hashvault.pro/v3/monero/wallet/89PNDJssF3RbL6m7aSydYB4tLrvjZ28Cr8n4LucmFHat8botWkWr6oDPEaSHfeZn4wfA3dC5QsE7nZV1P6tE81sK2i9heam/stats?workers=true&chart=false&inactivityThreshold=10) | 0 | 0.000532962792 | 0 |
| .16 | [C3Pool](https://api.c3pool.com/miner/89PNDJssF3RbL6m7aSydYB4tLrvjZ28Cr8n4LucmFHat8botWkWr6oDPEaSHfeZn4wfA3dC5QsE7nZV1P6tE81sK2i9heam/stats) | 0 | 0.000290801143 | 0 |
| .b0s | [SupportXMR](https://www.supportxmr.com/api/miner/4ALMv7Z7Vn2YoJX89ccULYCukCefUKjSyMC1rWkVCWTB8G18Grue3hkgnbiDrCgr66TkdxnitVfyrXfxU9PhjvKMLomGLAH/stats) | 91,000 | 0.011573670207 | 5.839611 |
| .b0s | [HashVault](https://api.hashvault.pro/v3/monero/wallet/4ALMv7Z7Vn2YoJX89ccULYCukCefUKjSyMC1rWkVCWTB8G18Grue3hkgnbiDrCgr66TkdxnitVfyrXfxU9PhjvKMLomGLAH/stats?workers=true&chart=false&inactivityThreshold=10) | 0 | 0.006131184416 | 0.5535 |
| akbarniga.x86_64 | [SupportXMR](https://www.supportxmr.com/api/miner/43cLb4E2oLf3mfy9SZbKHvSxDVm3X7rxVcLCzBt4BdHjEud7YasW5f7AnQR7oBSx9s83Muo4FnyZoXs5j1opAn2yASGdLoX/stats) | 0 | 0.000195322161 | 0 |
| C3Pool JSP samples | [C3Pool](https://api.c3pool.com/miner/87FjG9Yn2MASj6JQ3KyL1MQGdTijxsBCBWLAb4pfBx9gi1MTgnwiGGJ6jc6jKHgk78b8h6rXK6M4k4L8Wv4veL1oNmL5sDZ/stats) | 0 | 0.00014022292 | 0 |

## Earliest observed payouts

### .b0s at HashVault

2025-09-14 15:13:45 UTC for **0.0134 XMR**. [Pool payment records](https://api.hashvault.pro/v3/monero/wallet/4ALMv7Z7Vn2YoJX89ccULYCukCefUKjSyMC1rWkVCWTB8G18Grue3hkgnbiDrCgr66TkdxnitVfyrXfxU9PhjvKMLomGLAH/payments?page=0&limit=100)

Transaction hash `97244b9d34b5d0d621ddfa2550ae8a85ef937c24ecbfe1240709e70b0ce1274d`

### .16 at SupportXMR

2025-12-20 00:29:43 UTC for **0.065878 XMR**. [Pool payment records](https://www.supportxmr.com/api/miner/89PNDJssF3RbL6m7aSydYB4tLrvjZ28Cr8n4LucmFHat8botWkWr6oDPEaSHfeZn4wfA3dC5QsE7nZV1P6tE81sK2i9heam/payments?limit=500)

Transaction hash `9cf13df08165dc908378ac3933ff273d4ed0df3917fc58eb3208ff40e613c4f5`

### .b0s at SupportXMR

2025-12-20 19:30:35 UTC for **0.015215 XMR**. [Pool payment records](https://www.supportxmr.com/api/miner/4ALMv7Z7Vn2YoJX89ccULYCukCefUKjSyMC1rWkVCWTB8G18Grue3hkgnbiDrCgr66TkdxnitVfyrXfxU9PhjvKMLomGLAH/payments?limit=500)

Transaction hash `1ad5d8d5505b29473e342332cad56a92bdd832f27b1352cf9dfcf4587779208d`

## Five addresses and 16 configured mining endpoints

The endpoint count covers distinct host and port pairs documented in the miner settings. It includes seven fallbacks shared by `.16` and `.b0s` and one installer whose miner login was the literal `.`. The settings identify the intended destinations. The payment histories identify the accounts that received payouts.

| Sample group | Full Monero address | Configured mining endpoints |
|---|---|---|
| `.16` | `89PNDJssF3RbL6m7aSydYB4tLrvjZ28Cr8n4LucmFHat8botWkWr6oDPEaSHfeZn4wfA3dC5QsE7nZV1P6tE81sK2i9heam` | `project0[.]cc:443`, `5.189.149[.]171:443`, `169.58.248[.]162:443` |
| `.b0s` | `4ALMv7Z7Vn2YoJX89ccULYCukCefUKjSyMC1rWkVCWTB8G18Grue3hkgnbiDrCgr66TkdxnitVfyrXfxU9PhjvKMLomGLAH` | `fvbi[.]cc:443`, `130.12.182[.]19:443` |
| `akbarniga.x86_64` | `43cLb4E2oLf3mfy9SZbKHvSxDVm3X7rxVcLCzBt4BdHjEud7YasW5f7AnQR7oBSx9s83Muo4FnyZoXs5j1opAn2yASGdLoX` | `pool.supportxmr[.]com:3333` |
| XMR deployment scripts | `86dUB9nfevZBA63EEQ4bAvhpmohm6kwFXDNZu5L2HfryLbc9qjq2JRMaugzFHc62NabNLtns38a41DiFWEzuKoCnFq13nUS` | `pool.hashvault[.]pro:443` |
| C3Pool JSP samples | `87FjG9Yn2MASj6JQ3KyL1MQGdTijxsBCBWLAb4pfBx9gi1MTgnwiGGJ6jc6jKHgk78b8h6rXK6M4k4L8Wv4veL1oNmL5sDZ` | `auto.c3pool[.]org:80` |

The shared SupportXMR fallbacks were `pool-fr.supportxmr[.]com:5555`, `pool-phx.supportxmr[.]com:5555`, `pool-nyc.supportxmr[.]com:5555`, `pool-hk.supportxmr[.]com:5555`, `pool-sg.supportxmr[.]com:5555`, `pool-aus.supportxmr[.]com:5555` and `pool-ca.supportxmr[.]com:5555`.

### Installer, downloads and unconfirmed strings

- The installer with SHA-256 `970fad5202954c549a35044d2f5c4a23849e509976656d09b200b390623b902d` used the mining endpoint `175.125.92[.]77:443` with login `.`. Its listed download hosts on port 8765 were `175.125.92[.]77:8765`, `85.215.219[.]126:8765`, `138.197.174[.]121:8765` and `158.220.105[.]179:8765`.
- The `akbarniga.x86_64` binary came from `http://77.239.124[.]165:80/akbarniga.x86_64`. The C3Pool JSP samples referenced the download URL `https://badmonner.s[.]gy/dota-download`. A representative JSP had SHA-256 `0d86c38719417cce808230a21fc47c617951bc1f90872a449b1945ac82e76bba`.
- Two Android binaries contained the same `pool.supportxmr[.]com:3333` default already counted above. We could not associate an embedded wallet with either binary. Their SHA-256 hashes are `1576ac19a2e914c492044c1a14ce44cc96f5b7996be02804bcc92f3fe579f129` and `d96ad50bd29bfafdc415b3c4b9203fbe56a03b9b112e2bc5f34749932d5951f7`.
- The `soft.elf` launcher referenced `http://206.245.152[.]124/config.json`, a remote configuration file unavailable in the retained captures. The binary contained `stratum+ssl://randomx.xmrig[.]com:443` as a benchmark string. Two ARM samples contained the string `pool.minexmr[.]com:4444`. The count excludes both strings because the retained settings do not confirm either one as a mining destination.

## Evidence files

| File | Contents |
|---|---|
| [Hashrate chart](evidence/hashrate-over-time.svg) | Four time series, each with its own date range and scale |
| [Hashrate data](evidence/hashrate-data.csv) | 1,722 UTC observations with source URLs |
| [Payout ledger](evidence/payout-ledger.csv) | 486 pool records with full transaction hashes |
| [SupportXMR dashboard for .16](evidence/supportxmr-89PN.png) | December 1, 2026 at 22:50 UTC |
| [SupportXMR dashboard for .b0s](evidence/supportxmr-4ALM.png) | December 1, 2026 at 22:50 UTC |
| [SHA-256 checksums](SHA256SUMS) | Checksums for every published research file |

## Static-analysis summary

- The 56 `.16` hashes are exact prefixes of one complete binary. The 55 shorter captures end at 32 KiB boundaries, which is consistent with interrupted capture rather than separate builds.
- `.16` contains an UPX-packed executable and a complete `libcommon.so` preload rootkit that hides processes named `16` from `/proc` directory listings.
- `akbarniga.x86_64` contains two root-shell ELF stubs and a separate 14,934,178-byte Go flooder with recoverable campaign, proxy, cookie and Cloudflare-related function names.
- `.b0s` contains related preload and concealment strings, but no second complete ELF was recovered from its plaintext bytes.
- Six deployment scripts show rapid iteration from unlabeled versions to `xmr_payload.sh v2.9.4`. They can rewrite `monerod` configuration, reuse or install XMRig, take over miner containers, and persist through systemd and cron.

See [the full binary provenance report](analysis/binary-provenance.md) for hashes, offsets, build records, external exact-hash sightings and confidence limits.

## Research changelog

December 3, 2026 UTC. [Independent comparison with SANS ISC diary 33546](analysis/independent-corroboration/sans-isc-33546.md) adds a local byte check, overlapping capture windows, deduplicated session counts and a dated SupportXMR ledger refresh.
