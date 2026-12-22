"""Regenerates the key-derivation test vectors with Python, independently of the Rust code.
Needs: pip install argon2-cffi"""
import base64, hashlib, hmac, pathlib
from argon2.low_level import hash_secret_raw, Type
here = pathlib.Path(__file__).parent
pw, salt = b"correct horse", b"test@example.com"
mk = hashlib.pbkdf2_hmac("sha256", pw, salt, 5000)
exp = lambda info: hmac.new(mk, info + b"\x01", hashlib.sha256).digest()
(here / "v_master.txt").write_text(mk.hex())
(here / "v_auth.txt").write_text(base64.b64encode(hashlib.pbkdf2_hmac("sha256", mk, pw, 1)).decode())
(here / "v_stretch.txt").write_text((exp(b"enc") + exp(b"mac")).hex())
(here / "v_argon2.txt").write_text(hash_secret_raw(pw, hashlib.sha256(salt).digest(), 3, 65536, 4, 32, Type.ID).hex())
