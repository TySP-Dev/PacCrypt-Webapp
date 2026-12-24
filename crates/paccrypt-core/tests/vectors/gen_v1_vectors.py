"""Generates crates/paccrypt-core/tests/vectors/v1.json with the real v1 engines.

Run from the repo root with a venv that has the v1 requirements (cryptography, pycryptodome):
    python crates/paccrypt-core/tests/vectors/gen_v1_vectors.py
The output is random (fresh salts and nonces) but every entry must decrypt in v2.
"""
import base64, json, os, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
sys.path.insert(0, os.path.join(ROOT, "v1"))
from paccrypt_algos import aes_cbc, aes_gcm, xchacha, rsa_hybrid  # noqa: E402

TEXTS = ["hello", "Pac-Man eats pellets 🍒👻", "", "x" * 1000, "line1\nline2\r\n\ttabs \"quotes\" 'single'"]
PASSWORDS = ["password", "correct horse battery staple", "ünïcødé-🔑", "a"]
FILES = [b"", b"\x00\x01\x02\xff" * 7, os.urandom(4096 + 13)]

def b64(b): return base64.b64encode(b).decode()

# v1 quirk: PyCryptodome's PBKDF2 (XChaCha engine) encodes str passwords as Latin-1, not UTF-8,
# so passwords outside Latin-1 never worked there. Use a Latin-1 non-ASCII one to pin the quirk.
def pw_for(name, pw): return "ünïcødé" if name == "xchacha" and not all(ord(c) < 256 for c in pw) else pw

out = {"text": [], "file": [], "rsa": {}}
for engine, name in [(aes_gcm, "aes_gcm"), (aes_cbc, "aes_cbc"), (xchacha, "xchacha")]:
    for i, t in enumerate(TEXTS):
        pw = pw_for(name, PASSWORDS[i % len(PASSWORDS)])
        out["text"].append({"alg": name, "password": pw, "plaintext": t, "ciphertext": engine.encrypt_text(t, pw)})

# v1 file encryption exists for AES-CBC and XChaCha (AES-GCM raised NotImplementedError in v1).
with tempfile.TemporaryDirectory() as d:
    for engine, name in [(aes_cbc, "aes_cbc"), (xchacha, "xchacha")]:
        for i, data in enumerate(FILES):
            src, dst = os.path.join(d, "in"), os.path.join(d, "out")
            open(src, "wb").write(data)
            pw = pw_for(name, PASSWORDS[i % len(PASSWORDS)])
            engine.encrypt_file(src, dst, pw)
            out["file"].append({"alg": name, "password": pw, "plaintext_b64": b64(data), "ciphertext_b64": b64(open(dst, "rb").read())})

priv, pub = rsa_hybrid.generate_key_pair()
out["rsa"] = {"private_pem": priv.decode(), "public_pem": pub.decode(), "items": []}
for inner in ["aes_gcm", "xchacha", "aes_cbc"]:
    t = f"RSA hybrid over {inner} ✓"
    out["rsa"]["items"].append({"inner": inner, "plaintext": t, "ciphertext": rsa_hybrid.encrypt_text(t, pub.decode(), inner)})

path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "v1.json")
json.dump(out, open(path, "w"), indent=1, ensure_ascii=False)
print("wrote", path, len(out["text"]), "text,", len(out["file"]), "file,", len(out["rsa"]["items"]), "rsa")
