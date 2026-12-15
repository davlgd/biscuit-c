// Ephemeral test data only. Compare the same bytes with both implementations.
use biscuit_auth::{Algorithm, AuthorizerBuilder, Biscuit, BlockBuilder, PrivateKey};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    for alg in [Algorithm::Secp384r1, Algorithm::Secp256r1] {
        let root = PrivateKey::new_with_algorithm(alg);
        let other = PrivateKey::new_with_algorithm(alg);
        let next = PrivateKey::new_with_algorithm(alg);
        let open = Biscuit::builder()
            .build_with_key_pair(&root, Default::default(), &next)
            .unwrap();
        let mixed = open
            .append_with_key(&PrivateKey::new(), BlockBuilder::new())
            .unwrap();
        for (name, token) in [
            ("open", open.clone()),
            ("sealed", open.seal().unwrap()),
            ("mixed", mixed.clone()),
            ("mixed-sealed", mixed.seal().unwrap()),
        ] {
            let bytes = token.to_vec().unwrap();
            let verified = Biscuit::from(&bytes, root.public()).unwrap();
            let mut auth = AuthorizerBuilder::new()
                .code("allow if true;")
                .unwrap()
                .build(&verified)
                .unwrap();
            let policy = auth.authorize().unwrap();
            let ids = verified
                .revocation_identifiers()
                .iter()
                .map(|b| hex(b))
                .collect::<Vec<_>>()
                .join(",");
            println!(
                "{name}\t{}\t{}\t{policy}\t{ids}\t{}",
                root.public().to_bytes_hex(),
                hex(&bytes),
                other.public().to_bytes_hex()
            );
        }
    }
}
