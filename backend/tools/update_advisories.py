"""Downloads the list of known vulnerabilities in Python packages and saves a small copy.

Source: https://github.com/pypa/advisory-database (license CC-BY 4.0). With the copy the check
works offline, and the package list of a user never leaves the server. Run it once a week:

    python -m tools.update_advisories
"""

import gzip
import io
import json
import sys
import tarfile
from collections import defaultdict
from datetime import date
from pathlib import Path

import httpx
import yaml
from packaging.utils import canonicalize_name

URL = "https://codeload.github.com/pypa/advisory-database/tar.gz/refs/heads/main"
TARGET = Path("app/analysis/data/advisories.json.gz")


def shorten(advisory: dict, affected: dict) -> dict:
    ranges = []
    for item in affected.get("ranges", []):
        start = None
        for event in item["events"] if item["type"] == "ECOSYSTEM" else []:
            if "introduced" in event:
                start = event["introduced"]
            elif "fixed" in event or "last_affected" in event:
                ranges.append([start or "0", event.get("fixed"), event.get("last_affected")])
                start = None
        if start is not None:
            ranges.append([start, None, None])  # not fixed yet
    names = [advisory["id"], *advisory.get("aliases", [])]
    text = " ".join((advisory.get("summary") or advisory.get("details") or "").split())
    return {
        "id": next((n for n in names if n.startswith("CVE-")), advisory["id"]),
        "text": text if len(text) <= 200 else text[:197] + "...",
        "ranges": ranges,
        "versions": [] if ranges else affected.get("versions", []),
    }


def main() -> None:
    if len(sys.argv) > 1:
        data = Path(sys.argv[1]).read_bytes()
    else:
        data = httpx.get(URL, timeout=120, follow_redirects=True).raise_for_status().content
    packages: dict[str, dict[str, dict]] = defaultdict(dict)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            if "/vulns/" not in member.name or not member.name.endswith(".yaml"):
                continue
            advisory = yaml.load(archive.extractfile(member), Loader=yaml.CSafeLoader)
            if advisory.get("withdrawn"):
                continue
            for affected in advisory["affected"]:
                name = canonicalize_name(affected["package"]["name"])
                entry = shorten(advisory, affected)
                if entry["ranges"] or entry["versions"]:
                    packages[name][entry["id"]] = entry
    content = {
        "date": date.today().isoformat(),
        "packages": {name: list(packages[name].values()) for name in sorted(packages)},
    }
    TARGET.parent.mkdir(exist_ok=True)
    TARGET.write_bytes(gzip.compress(json.dumps(content, separators=(",", ":")).encode(), mtime=0))
    count = sum(len(entries) for entries in packages.values())
    print(f"{count:,} vulnerabilities in {len(packages):,} packages")


if __name__ == "__main__":
    main()
