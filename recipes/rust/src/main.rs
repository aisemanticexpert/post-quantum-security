// ML-KEM and ML-DSA through aws-lc-rs, the library beneath many Rust TLS stacks.   cargo run
use aws_lc_rs::{kem, signature::{KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING}};

fn main() -> Result<(), aws_lc_rs::error::Unspecified> {
    let private = kem::DecapsulationKey::generate(&kem::ML_KEM_768)?;
    let (ciphertext, secret) = private.encapsulation_key()?.encapsulate()?;
    let size = ciphertext.as_ref().len();
    let same = private.decapsulate(ciphertext)?.as_ref() == secret.as_ref();
    println!("KEM   ciphertext {size} bytes, same secret: {same}");

    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)?;
    let mut sig = vec![0; ML_DSA_65_SIGNING.signature_len()];
    let n = key.sign(b"release 4.2.0", &mut sig)?;
    let check = |m: &[u8]| UnparsedPublicKey::new(&ML_DSA_65, key.public_key().as_ref()).verify(m, &sig[..n]).is_ok();
    println!("SIGN  signature {n} bytes, verifies: {}, changed message: {}", check(b"release 4.2.0"), check(b"release 4.2.1"));
    Ok(())
}
