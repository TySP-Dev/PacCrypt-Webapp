"""Checks that v1's Python engines decrypt v2 output. Run from the repo root:
    cargo run -q --release -p paccrypt-core --example emit_v2_vectors | python crates/paccrypt-core/tests/vectors/check_v2_in_v1.py
"""
import json, os, sys
ROOT = os.getcwd()
sys.path.insert(0, os.path.join(ROOT, "v1"))
from paccrypt_algos import aes_cbc, aes_gcm, xchacha, rsa_hybrid  # noqa: E402

d = json.load(sys.stdin)
engines = {"aes_gcm": aes_gcm, "aes_cbc": aes_cbc, "xchacha": xchacha}
for t in d["text"]:
    assert engines[t["alg"]].decrypt_text(t["ciphertext"], t["password"]) == t["plaintext"], t
for r in d["rsa"]["items"]:
    assert rsa_hybrid.decrypt_text(r["ciphertext"], d["rsa"]["private_pem"]) == r["plaintext"], r
print(f"v1 decrypted all {len(d['text'])} text and {len(d['rsa']['items'])} RSA items made by v2")
