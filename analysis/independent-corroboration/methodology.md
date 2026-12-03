# Reproducing the comparisons

From a checkout of the repository, the following Python reads the public CSVs. Copy the full identifier independently from listing 2 in the SANS diary. Compare the size with the retained-file paragraph in that diary.

```python
import csv
from pathlib import Path

root = Path("analysis")
with (root / "tables/sample-wallet-mapping.csv").open() as source:
    records = list(csv.DictReader(source))
digest = input("SHA-256 from ISC listing 2: ").strip()
match, = [row for row in records if row["sha256"] == digest]
print(match["size"], match["first_seen"], match["last_seen"])
with (root / "independent-corroboration/supportxmr-payments.csv").open() as source:
    payments = list(csv.DictReader(source))
assert len({row["transaction_hash"] for row in payments}) == len(payments)
print(len(payments), sum(int(row["atomic_amount"]) for row in payments))
```

The local byte check used read-only hashing and a byte count. We also hashed prefixes ending at every length listed for the same wallet. Public readers can reproduce the metadata and payment comparisons without downloading a sample.

For the extended session count, filter each retained table on the full SHA-256. Within each table deduplicate on sensor and nonempty session identifier. Intersect the two key sets before taking their union. The sightings table is cumulative. The upload-event view filters collector receipts from October 29 23:23:36 to November 6 00:59:30 UTC. Preserve both windows when comparing counts. Public aggregates omit session identifiers, addresses and authentication data.

For the payment update, compare (transaction hash, atomic amount) pairs with the December 1 ledger for the same wallet and pool. Sort the December 3 timestamps and take the median of the 339 successive differences. The endpoint returned fewer than the 500 requested rows. Its sum agreed with the independently queried account counter at the check time. These are the pool's records of payments to an address. They cannot establish which machines contributed the work.
