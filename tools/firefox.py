#!/usr/bin/env python3
"""Make the Firefox version of the browser extension.

The code is the same as for Chrome; only the manifest differs. Usage:

    python tools/firefox.py [cryptarch-firefox.xpi]

Sign the result at https://addons.mozilla.org before installing it for good.
"""
import json
import pathlib
import sys
import zipfile

HERE = pathlib.Path(__file__).resolve().parent.parent / "extension"
# Also in src/bridge.rs, which only answers to this extension.
ID = "cryptarch@gwimbly03.github.io"


def manifest():
    m = json.loads((HERE / "manifest.json").read_text("utf-8"))
    for chrome_only in ("key", "minimum_chrome_version"):
        m.pop(chrome_only, None)
    m["background"] = {"scripts": [m["background"]["service_worker"]]}
    m["browser_specific_settings"] = {"gecko": {
        "id": ID,
        "strict_min_version": "140.0",
        # Firefox shows this when installing. The app is outside the browser, so
        # the logins and page addresses it is given count, though nothing here
        # goes to the makers of Cryptarch.
        "data_collection_permissions": {"required": ["authenticationInfo", "browsingActivity"]},
    }}
    return json.dumps(m, indent=2)


def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "cryptarch-firefox.xpi")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        # A fixed date, so the same source always gives the same file.
        def add(name, data):
            z.writestr(zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
        add("manifest.json", manifest())
        for f in sorted(HERE.rglob("*")):
            name = f.relative_to(HERE).as_posix()
            if f.is_file() and name != "manifest.json":
                add(name, f.read_bytes())
    print(out)


if __name__ == "__main__":
    main()
