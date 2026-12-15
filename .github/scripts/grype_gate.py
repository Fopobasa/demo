"""Fail on critical Grype matches or matches carrying a CWE identifier."""
import json
import re
import sys
from pathlib import Path


def main():
    try:
        report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8-sig"))
        if report["descriptor"]["name"] != "grype":
            raise ValueError("unexpected scanner")
        matches = report["matches"]
        if not isinstance(matches, list):
            raise ValueError("matches must be a list")
        blockers = []
        for match in matches:
            entries = [match["vulnerability"], *match.get("relatedVulnerabilities", [])]
            critical = any(entry["severity"].casefold() == "critical" for entry in entries)
            cwes = sorted({
                identifier
                for entry in entries
                for value in (entry.get("cwes") or [])
                for identifier in re.findall(r"\bCWE-\d+\b", str(value))
            })
            if critical or cwes:
                item = match["artifact"]
                blockers.append((item["name"], item["version"], entries[0]["id"], critical, cwes))
    except (OSError, ValueError, TypeError, AttributeError, IndexError, KeyError) as error:
        print(f"REPORT ERROR: {error}", file=sys.stderr)
        return 2

    for name, version, advisory, critical, cwes in blockers:
        print(f"BLOCK {name}@{version} {advisory} critical={critical} {' '.join(cwes)}")
    print(f"{'FAIL' if blockers else 'PASS'}: {len(blockers)} blocking matches out of {len(matches)}")
    return int(bool(blockers))


if __name__ == "__main__":
    sys.exit(main())
