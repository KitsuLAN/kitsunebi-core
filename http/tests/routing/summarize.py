"""Filter node diagnostics, validate ten rounds per mode and print CSV to stdout."""
import csv
from collections import defaultdict
import re
from statistics import median
import sys

fields = "delay_ms round mode elapsed_us charged payload replans requests reads storage".split()
out = csv.writer(sys.stdout, lineterminator="\n")
out.writerow(fields)
groups = defaultdict(list)
for line in sys.stdin:
    if not re.fullmatch(r"(?:0|20),[0-9],(?:verified|knr1|bridge|gone|deny)(?:,[0-9]+){7}", line.strip()):
        continue
    delay, index, mode, *metrics = line.strip().split(",")
    elapsed, charged, payload, replans, requests, reads, storage = map(int, metrics)
    expected = {"verified": (33552, 32768, 0, 2), "knr1": (33676, 32768, 0, 1),
                "bridge": (49608, 49152, 0, 1), "gone": (33590, 32768, 1, 3),
                "deny": (33676, 0, 0, 1)}
    assert (charged, payload, replans, requests) == expected[mode]
    groups[delay, mode].append((int(index), elapsed, reads, storage))
    out.writerow([delay, index, mode, *metrics])
assert len(groups) == 10
for key, rows in sorted(groups.items()):
    assert sorted(row[0] for row in rows) == list(range(10))
    times = sorted(row[1] for row in rows)
    print(*key, "median_us", median(times), "min", min(times), "max", max(times),
          "reads", median(r[2] for r in rows), "storage", median(r[3] for r in rows), file=sys.stderr)
