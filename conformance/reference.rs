//! FIPS 204 verification and deterministic signature generation using Iroha's RustCrypto revision.
mod io_cases;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Seed, Signature, VerifyingKey};
fn main() {
    io_cases::run(
        |pk, sig, ctx, msg| {
            let key = VerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::from(*pk));
            let Ok(signature) = Signature::<MlDsa65>::try_from(sig.as_slice()) else {
                return false;
            };
            key.verify_with_context(msg, ctx, &signature)
        },
        |seed, ctx, msg| {
            let sk = ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
            let sig = sk.sign_deterministic(msg, ctx).unwrap();
            (sk.verifying_key().encode().to_vec(), sig.encode().to_vec())
        },
    );
}
