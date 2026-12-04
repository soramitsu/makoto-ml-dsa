"""Check pure ML-DSA-65 verification against standard answers and independent Rust signatures."""
import argparse
import hashlib
from pathlib import Path
import resource
import struct
import subprocess

HERE = Path(__file__).resolve().parent
RELAY = b"soranet.handshake.relay-auth.v1"
PK, SIG = 1952, 3309


def blob(data):
    return struct.pack("<H", len(data)) + data


def frame(valid, pk, sig, ctx, message):
    assert len(pk) == PK and len(sig) == SIG
    return bytes([valid]) + pk + sig + blob(ctx) + blob(message)


def generated(signer, index, ctx, msg):
    seed = hashlib.sha3_256(f"ML-DSA-65 verification test {index}".encode()).digest()
    signed = subprocess.check_output([signer, "sign"], input=seed + blob(ctx) + blob(msg))
    key, sig = signed[:PK], signed[PK:]
    cases = [frame(True, key, sig, ctx, msg)]
    def invalid(pk=key, signature=sig, context=ctx, message=msg):
        cases.append(frame(False, pk, signature, context, message))
    def flip(data, at):
        return data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]
    invalid(context=(ctx + b"x") if len(ctx) < 255 else ctx[:-1])
    invalid(context=b"z" * 256)
    invalid(message=msg + b"x")
    invalid(pk=flip(key, 0))
    invalid(pk=flip(key, PK - 1))
    invalid(pk=bytes(PK))
    invalid(signature=bytes(SIG))
    for position in (0, 47, 48, 3247):
        invalid(signature=flip(sig, position))
    bad = bytearray(sig)
    bad[48:51] = bytes([196, 0, bad[50] & 240])
    invalid(signature=bad)
    bad[48:51] = bytes([60, 255, (bad[50] & 240) | 15])
    invalid(signature=bad)
    for suffix in (bytes([56]) * 6, bytes([2, 1, 1, 1, 1, 1])):
        invalid(signature=sig[:3303] + suffix)
    bad = bytearray(sig)
    bad[3248:3303] = bytes(55)
    bad[3248:3250] = b"\x05\x05"
    bad[3303:] = bytes([2]) * 6
    invalid(signature=bad)
    bad[3248:3250] = b"\x05\x04"
    invalid(signature=bad)
    bad[3248:3303] = bytes(54) + b"\x01"
    bad[3303:] = bytes(6)
    invalid(signature=bad)
    return cases


def run(binary, data):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    completed = subprocess.run([binary], input=data, stdout=subprocess.PIPE)
    if completed.returncode:
        raise RuntimeError(f"{binary.name} failed at case {completed.stdout.decode().strip()}")
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kamotsu", required=True, type=Path)
    p.add_argument("--stock", type=Path, help="optional stock.rs binary linked to the Iroha SoraNet PQ provider")
    args = p.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    subprocess.run(["cargo", "build", "--locked", "--quiet", "--release"], cwd=HERE, check=True)
    native, rust = HERE / "target/debug/signature_vectors", HERE / "target/release/reference"
    official = (HERE / "known-answers.bin").read_bytes()
    cases = []
    signers = [rust] if args.stock is None else [rust, args.stock.resolve()]
    for signer in signers:
        for i, (context, length) in enumerate(((b"", 0), (RELAY, 32), (b"context", 136), (bytes(range(255)), 512))):
            msg = hashlib.shake_256(bytes([i])).digest(length)
            cases.extend(generated(signer, i, context, msg))
    for checker in [native, *signers]:
        run(checker, official + b"".join(cases))
    print(f"{16 + len(cases)} verification cases passed, including 15 NIST ACVP external-pure cases, "
          f"the published PQClean answer and signatures from {len(signers)} Rust provider(s).", flush=True)
    repeated = cases[19]
    assert repeated[0] == 1
    for name, binary in [("checked Makoto",native), ("optimized RustCrypto",rust)]:
        cpu = run(binary, repeated * 128)
        print(f"{name}: {1000 * cpu / 128:.3f} ms process CPU per valid relay-context verification (128 repeats).")


if __name__ == "__main__":
    main()
