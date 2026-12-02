# Encrypted malware samples

These archives contain live Linux malware retained from the honeypot research. They use AES-256 ZIP encryption. The password is `password`.

Do not extract or execute them on a normal workstation, server or production network. Use an isolated malware-analysis environment with networking disabled or tightly controlled.

| Archive | Contents |
|---|---|
| `a151d3f4f2422531f30a843ffb35479596c86722bb103bdf8591105687f9b125.zip` | Complete `.16` sample, embedded UPX-packed executable and `libcommon.so` preload rootkit |
| `fba55fd42a6cb14c417c3922d09fbcd105bdce13aff48ef908e6a201174a535d.zip` | Complete `.b0s` sample |
| `3afe4a4e7a6c51b32f6dfed59064e78e4e50efa55b1434829386d848a22bbf9a.zip` | Complete `akbarniga.x86_64` sample, two root-shell stubs and embedded Go flooder |

## Internal file hashes

| File | SHA-256 |
|---|---|
| Complete `.16` | `a151d3f4f2422531f30a843ffb35479596c86722bb103bdf8591105687f9b125` |
| Embedded UPX executable | `dc7f88503a896fc7cc47cc0b31a536d7ec70b5486ce18ee7b13b6fb38e863de2` |
| Embedded `libcommon.so` | `5a37be68e227a13a51876ab613e327a6d2188954d3a22c2195fd2927953d83a2` |
| Complete `.b0s` | `fba55fd42a6cb14c417c3922d09fbcd105bdce13aff48ef908e6a201174a535d` |
| Complete `akbarniga.x86_64` | `3afe4a4e7a6c51b32f6dfed59064e78e4e50efa55b1434829386d848a22bbf9a` |
| Root-shell stub, both copies | `c34906b4327f1ead3cf9f00643effd98c5d76d0a86adc4fa4c21b2695965c6c9` |
| Embedded Go flooder | `7a6fbee7258f49cef384a1cd46410017df89e94b11281d4ddc1479b09f1645b6` |

The repository root `SHA256SUMS` records the archive hashes. The detailed provenance report records offsets, sizes and build identifiers.
