"""Summarize the saved verification output without executing any sample."""
from collections import Counter
from pathlib import Path
import re


def summarize(path):
    counts = Counter()
    names = set()
    data = path.read_text(encoding="utf-8")
    for line in data.splitlines():
        if not line.startswith("["):
            continue
        match = re.fullmatch(r"\[PASS\]\s+(\S+)\s+(.+)", line)
        if not match:
            raise ValueError(line)
        name, outcome = match.groups()
        if name in names:
            raise ValueError(f"Duplicate: {name}")
        names.add(name)
        if "EX2A_PASS" in outcome:
            counts["marker"] += 1
        elif outcome.startswith("confirmed:") and "faults" in outcome:
            counts["expected_fault"] += 1
        else:
            raise ValueError(outcome)
    n = len(names)
    if not n or f"{n}/{n} cases passed" not in data.splitlines() or "verify_all rc=0" not in data.splitlines():
        raise ValueError("Summary and case records disagree")
    return counts


if __name__ == "__main__":
    print(dict(summarize(Path(__file__).parent / "evidence" / "verify_all.log")))

