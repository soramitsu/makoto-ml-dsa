"""Reproduce the binary verification corpus from NIST ACVP and Iroha's PQClean NISTKAT."""
import argparse
import hashlib
import json
from pathlib import Path

from compare import frame

HERE = Path(__file__).resolve().parent
PQCLEAN_DIGEST = "7cb96242eac9907a55b5c84c202f0ebd552419c50b2e986dc2e28f07ecebf072"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("prompt", type=Path)
    p.add_argument("results", type=Path)
    p.add_argument("nistkat", type=Path)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    prompts = json.loads(args.prompt.read_bytes())["testGroups"]
    results = {g["tgId"]:g["tests"] for g in json.loads(args.results.read_bytes())["testGroups"]}
    data = bytearray()
    for group in prompts:
        if (group["parameterSet"], group.get("signatureInterface"), group.get("preHash")) != ("ML-DSA-65", "external", "pure"):
            continue
        for t, r in zip(group["tests"], results[group["tgId"]], strict=True):
            assert t["tcId"] == r["tcId"]
            data.extend(frame(r["testPassed"], *(bytes.fromhex(t[k]) for k in ("pk", "signature", "context", "message"))))
    rsp = args.nistkat.read_bytes()
    if hashlib.sha256(rsp).hexdigest() != PQCLEAN_DIGEST:
        raise ValueError("PQClean NISTKAT digest mismatch")
    fields = dict(row.split(" = ") for row in rsp.decode().splitlines() if " = " in row)
    key, sm, msg = (bytes.fromhex(fields[k]) for k in ("pk", "sm", "msg"))
    assert sm[3309:] == msg
    data.extend(frame(True, key, sm[:3309], b"", msg))
    target = HERE / "known-answers.bin"
    if args.write:
        target.write_bytes(data)
    elif target.read_bytes() != data:
        raise ValueError("tracked corpus differs from supplied reference answers")


if __name__ == "__main__":
    main()
