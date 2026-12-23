#!/usr/bin/env python3
"""Show the version, or change it everywhere it is written.

    python tools/version.py          # prints it, and fails if the files disagree
    python tools/version.py 0.11.0   # raises it
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLACES = {
    "Cargo.toml": r'(?m)^(version = ")([^"]+)(")',
    "Cargo.lock": r'(name = "cryptarch"\r?\nversion = ")([^"]+)(")',
    "extension/manifest.json": r'("version": ")([^"]+)(")',
}


def read(name):
    return (ROOT / name).read_bytes().decode("utf-8")


def found():
    return {name: re.search(where, read(name)).group(2) for name, where in PLACES.items()}


def main():
    now = found()
    if len(sys.argv) > 1:
        new = sys.argv[1].removeprefix("v")
        if not re.fullmatch(r"\d+\.\d+\.\d+", new):
            sys.exit("Give a version like 0.11.0.")
        parts = lambda v: [int(n) for n in v.split(".")]
        if parts(new) < max(map(parts, now.values())):
            sys.exit(f"{new} is older than the version now, {max(now.values(), key=parts)}.")
        for name, where in PLACES.items():
            text = re.sub(where, lambda m: m[1] + new + m[3], read(name), count=1)
            (ROOT / name).write_bytes(text.encode("utf-8"))
        now = found()
    if len(set(now.values())) != 1:
        sys.exit("The versions differ: " + ", ".join(f"{n} {v}" for n, v in now.items()))
    print(next(iter(now.values())))


if __name__ == "__main__":
    main()
