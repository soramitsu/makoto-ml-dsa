# ML-DSA-65 verification for Makoto

This Kamotsu library verifies pure ML-DSA-65 signatures for Iroha 3 relay authentication. It implements the FIPS 204 challenge sampler, degree-256 number-theoretic transform, matrix expansion, signed response and hint decoding, and reconstruction of the message commitment. Its dependencies are the Makoto SHA-3 and module-lattice packages. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## Interface

`mldsa65::verify(key, message, used, context, context_len, sig)` accepts a 1,952-byte encoded public key, a message prefix, a context prefix of up to 255 bytes and a 3,309-byte detached signature. Verification returns a Boolean. It validates hint-row boundaries, strict index order, zero padding, the response infinity norm and the challenge commitment. It also rejects inert all-zero key or signature material, matching Iroha's SoraNet provider.

For the relay handshake, pass the authenticated 32-byte relay digest as the message and the ASCII context `soranet.handshake.relay-auth.v1`. The verifier constructs the external-message representative with the FIPS 204 pure mode byte, context length, context and message.

## Testing

Place the Makoto dependencies and their dependencies in sibling directories. Run the following commands with Kamotsu, Cargo and Python 3 installed.

```sh
kamotsu test --native
python3 conformance/compare.py --kamotsu "$(command -v kamotsu)"
```

The conformance test replays all 15 ML-DSA-65 external pure verification cases from NIST's sample vector set and the count-zero PQClean NISTKAT. It also generates signatures with the relay context, an empty context and a maximum-length context, then checks changes to the key, message, context, challenge, response and hint encoding. `conformance/import_answers.py` reproduces the tracked corpus from NIST's original prompt and results JSON plus Iroha's `crates/soranet_pq/tests/fixtures/nistkat/ml-dsa-65.rsp`. [NIST ACVP verification samples](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204)

The default Rust oracle uses the same `ml-dsa` 0.1.1 revision as Iroha. To exercise Iroha's encoded-key provider and its signing routine as well, compile `conformance/stock.rs` against a `pqc`-enabled `soranet_pq` rlib from the selected Iroha build and pass the binary with `--stock`. The program reports per-verification CPU time for a batch of valid relay-context signatures.

## License

Apache License 2.0.
