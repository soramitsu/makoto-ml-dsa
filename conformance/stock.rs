//! Optional reference linked with the selected Iroha workspace's SoraNet PQ provider.
mod io_cases;
use soranet_pq::{
    MlDsaSuite, generate_mldsa_keypair_from_fips_seed, sign_mldsa_from_os, verify_mldsa,
};
fn main() {
    let suite = MlDsaSuite::MlDsa65;
    io_cases::run(
        |pk, sig, ctx, msg| verify_mldsa(suite, pk, ctx, msg, sig).is_ok(),
        |seed, ctx, msg| {
            let keys = generate_mldsa_keypair_from_fips_seed(suite, seed).unwrap();
            let signature = sign_mldsa_from_os(suite, keys.secret_key(), ctx, msg).unwrap();
            (keys.public_key().to_vec(), signature.as_bytes().to_vec())
        },
    )
}
