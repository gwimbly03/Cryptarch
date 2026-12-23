#!/usr/bin/env python3
"""Sign releases, so the app accepts them as updates.

    python tools/update.py key          # once: makes the key
    python tools/update.py sign dist    # done by the release job on GitHub

The public half goes in assets/update.pub, which is built into the app. The
private half goes in the repository secret UPDATE_KEY and never in the repository.
"""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
import version

PUBLIC = version.ROOT / "assets" / "update.pub"
PURPOSE = "cryptarch-update"  # Also in src/update.rs.


def key():
    private = pathlib.Path.home() / ".ssh" / "cryptarch-update"
    if private.exists() or PUBLIC.read_text().strip():
        sys.exit("There is a key already. Apps out there only accept updates signed with it.")
    private.parent.mkdir(mode=0o700, exist_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", PURPOSE, "-f", str(private)], check=True)
    PUBLIC.write_text(private.with_name(private.name + ".pub").read_text())
    print(f"""Made the key.

1. Copy the contents of this file into a new repository secret named UPDATE_KEY
   (on GitHub: Settings, Secrets and variables, Actions, New repository secret):
   {private}
2. Keep a safe copy of that file. Without it you can't send updates any more.
3. Commit assets/update.pub.""")


def sign(dist, public):
    if not public.read_text().strip():
        print("No key in assets/update.pub, so this release is not offered as an update.")
        return
    secret = os.environ.get("UPDATE_KEY", "").replace("\r", "").strip()
    if not secret:
        sys.exit("The repository secret UPDATE_KEY is missing. See tools/update.py.")
    out = dist / "update.json"
    files = {f.name: {"size": f.stat().st_size, "sha256": hashlib.sha256(f.read_bytes()).hexdigest()}
             for f in sorted(dist.iterdir()) if f.is_file() and not f.name.startswith("update.json")}
    out.write_text(json.dumps({"version": version.found()["Cargo.toml"], "files": files}, indent=2) + "\n")
    sig = dist / "update.json.sig"
    sig.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        private, signers = pathlib.Path(tmp, "key"), pathlib.Path(tmp, "signers")
        private.touch(mode=0o600)
        private.write_text(secret + "\n")
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-n", PURPOSE, "-f", str(private), str(out)], check=True)
        # The app would refuse a release signed with another key, so notice it now.
        signers.write_text("cryptarch " + public.read_text().strip() + "\n")
        checked = subprocess.run(["ssh-keygen", "-Y", "verify", "-n", PURPOSE, "-I", "cryptarch", "-f", str(signers), "-s", str(sig)],
                                 input=out.read_bytes())
    if checked.returncode:
        sys.exit("UPDATE_KEY doesn't belong to assets/update.pub.")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["key"]:
        key()
    elif len(args) in (2, 3) and args[0] == "sign":
        sign(pathlib.Path(args[1]), pathlib.Path(args[2]) if len(args) == 3 else PUBLIC)
    else:
        sys.exit(__doc__)
