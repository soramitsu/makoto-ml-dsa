//! Common test framing for RustCrypto and the stock SoraNet provider.
use std::io::{self, Read, Write};
pub fn blob(input: &mut impl Read) -> Vec<u8> {
    let mut len = [0; 2];
    input.read_exact(&mut len).unwrap();
    let mut bytes = vec![0; usize::from(u16::from_le_bytes(len))];
    input.read_exact(&mut bytes).unwrap();
    bytes
}
pub fn run(
    verify: impl Fn(&[u8; 1952], &[u8; 3309], &[u8], &[u8]) -> bool,
    sign: impl Fn(&[u8; 32], &[u8], &[u8]) -> (Vec<u8>, Vec<u8>),
) {
    let mut input = io::stdin().lock();
    if std::env::args().nth(1).as_deref() == Some("sign") {
        let mut seed = [0; 32];
        input.read_exact(&mut seed).unwrap();
        let ctx = blob(&mut input);
        let msg = blob(&mut input);
        let (pk, sig) = sign(&seed, &ctx, &msg);
        let mut stdout = io::stdout().lock();
        stdout.write_all(&pk).unwrap();
        stdout.write_all(&sig).unwrap();
        return;
    }
    let mut flag = [0];
    let mut index = 0;
    while input.read(&mut flag).unwrap() != 0 {
        let mut pk = [0; 1952];
        let mut sig = [0; 3309];
        input.read_exact(&mut pk).unwrap();
        input.read_exact(&mut sig).unwrap();
        let ctx = blob(&mut input);
        let msg = blob(&mut input);
        assert_eq!(verify(&pk, &sig, &ctx, &msg), flag[0] != 0, "case {index}");
        index += 1;
    }
}
