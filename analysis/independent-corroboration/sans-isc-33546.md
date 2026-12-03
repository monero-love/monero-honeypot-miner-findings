# Independent observations of the .16 executable

On December 3, 2026 UTC, we compared Trevor Renner's SANS ISC diary 33546 with the November 3 wallet table and hashed the complete retained file again. All three identify the same 3,373,344 bytes by SHA-256.

```text
a151d3f4f2422531f30a843ffb35479596c86722bb103bdf8591105687f9b125
```

Renner recorded six uploads on October 25 to 28. Our earliest retained sighting falls between his fifth and sixth uploads. In the original table the last observation falls on November 3. The extended snapshot places it at November 6 00:27:27.149709 UTC. All dated observations refer to the coverage of a particular source. See the [UTC timeline](observation-timeline.csv) and [identity comparison](sample-comparison.csv).

The extended inventory has 16,555 distinct sensor and session pairs in sightings for the complete hash. A separate receipt-window view contains 11,791 file-upload sessions. They share 10,199 keys, leaving 18,147 distinct recorded sessions across both views. All carry the filename .16. The live and durable upload tables have identical session-key sets for this hash. Counts represent recorded interactions. One client can open many sessions. The source data for this count remain private. See [session counts](session-counts.csv).

The original mapping has 56 hashes associated with this wallet. Hashing the full file up to each listed length reproduces all 55 shorter hashes. The shorter observations are incomplete copies. The separate .b0s executable shares fallback pool names but carries a different wallet. Matching configuration fields cannot identify a common financial beneficiary.

At 14:32 UTC on December 3, SupportXMR listed 340 payments for the address embedded in .16. Their sum of 25.310453390002 XMR agrees with the pool's paid counter. Each of the December 1 ledger's 338 transactions retained its original amount. The two additional entries total 0.100385 XMR. The median of 339 adjacent payment intervals is 50,439 seconds. The [public payment rows](supportxmr-payments.csv) include only the pool's timestamp, amount in atomic units and public transaction identifier.

Renner tested shell responses without executing the file. The two investigations provide complementary evidence about delivery, configuration and account activity. Neither the field observations nor the laboratory replay establish the operator's identity, a shared campaign, revenue from unauthorized mining or any effect on the network's hashrate. The earlier isolated guest trace is evidence of execution in that guest only.

[Sources and dataset revisions](sources.md) · [Comparison method](methodology.md)
