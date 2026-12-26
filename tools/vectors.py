#!/usr/bin/env python3
"""Check the copied NB2 vectors against their manifests."""
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "protocol/vectors/nb2-continuation-v1.1"
SUPPLEMENT = ROOT.with_name("nb2-continuation-v1.1-supplement")
FRESH = ROOT.with_name("nb2-fresh-history-v1")
PINNED = {
    SUPPLEMENT / "MANIFEST": "1ae87096cf7503e274cf0b97591709379bd0500efae53b7db46224d945852f1e",
    FRESH / "MANIFEST": "1029bf1f40bf2b2df9a767be133b9b44af9f92a2c527fb1e82951a6274376e10",
    "MANIFEST": "3be02f4163a1a9e06d5b83c0a50ab8468c6a060c1352d3a969a96b477be28034",
    "transcripts/MANIFEST": "41856353c08fa85b87ce59e470ac152213ac7de3031fb8a721989ae08755a651",
}
# only a contract can replay these, so they stay in bft-core
ABSENT = {FRESH / "flag.json", FRESH / "open.json"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check():
    count = 0
    for name, expected in PINNED.items():
        manifest = ROOT / name
        if digest(manifest) != expected:
            raise ValueError(f"manifest digest mismatch for {name}")
        for entry in manifest.read_text().splitlines():
            expected, filename = entry.split(None, 1)
            if manifest.parent / filename in ABSENT:
                continue
            if digest(manifest.parent / filename) != expected:
                raise ValueError(f"vector digest mismatch for {filename}")
            count += 1
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check"])
    parser.parse_args()
    print(f"Verified {check()} NB2 vector files")
