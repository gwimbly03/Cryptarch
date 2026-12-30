"""Submit the released Chrome ZIP to Cryptarch's existing Web Store listing."""
import io
import json
import os
import re
import time
import urllib.error
import urllib.request
import zipfile

ITEM = "oabflpgdoejckakkdhihmnibgccieeco"


def package(path, version):
    # The unpacked build pins a different ID. Let the store sign with its own key.
    output = io.BytesIO()
    with zipfile.ZipFile(path) as source, zipfile.ZipFile(output, "w") as target:
        manifest = json.loads(source.read("manifest.json"))
        if manifest["name"] != "Cryptarch" or manifest["version"] != version:
            raise ValueError("Chrome package does not match the release")
        manifest.pop("key", None)
        for entry in source.infolist():
            if entry.filename != "manifest.json":
                target.writestr(entry, source.read(entry))
        target.writestr("manifest.json", json.dumps(manifest))
    return output.getvalue()


def request(action, body=None):
    publisher = os.environ["CWS_PUBLISHER_ID"]
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", publisher):
        raise ValueError("Invalid Chrome Web Store publisher ID")
    upload = action == "upload"
    base = "https://chromewebstore.googleapis.com" + ("/upload" if upload else "")
    url = f"{base}/v2/publishers/{publisher}/items/{ITEM}:{action}"
    req = urllib.request.Request(url, data=body, headers={
        "Authorization": "Bearer " + os.environ["CWS_TOKEN"],
        "Content-Type": "application/zip" if upload else "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise SystemExit(f"{action} failed (HTTP {error.code}). Check the Web Store dashboard.") from None


def submit(data):
    state = request("upload", data)["uploadState"]
    for _ in range(30):
        if state != "IN_PROGRESS":
            break
        time.sleep(5)
        state = request("fetchStatus").get("lastAsyncUploadState")
    if state != "SUCCEEDED":
        raise SystemExit(f"Upload did not succeed ({state}). No submission made.")
    result = request("publish", b"{}")
    state = result["state"]
    if state not in {"PENDING_REVIEW", "PUBLISHED", "PUBLISHED_TO_TESTERS"}:
        raise SystemExit("Check the submission in the Web Store dashboard.")
    return state


if __name__ == "__main__":
    state = submit(package("cryptarch-chrome.zip", os.environ["VERSION"]))
    print("Chrome Web Store submission:", state)
