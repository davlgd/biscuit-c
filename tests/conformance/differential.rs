// Run the locked reference on one public sample and trusted Datalog from stdin.
use biscuit_auth::{
    builder::Term,
    datalog::{ExternFunc, RunLimits},
    Algorithm, AuthorizerBuilder, Biscuit, PublicKey,
};
use serde_json::json;
use std::{collections::HashMap, io::Read, sync::Arc, time::Duration};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let data = std::fs::read(&args[1]).unwrap();
    let root = PublicKey::from_bytes_hex(&args[2], Algorithm::Ed25519).unwrap();
    let mut source = String::new();
    std::io::stdin().read_to_string(&mut source).unwrap();

    let token = match Biscuit::from(&data, root) {
        Ok(token) => token,
        Err(error) => {
            println!(
                "{}",
                json!({"stage":"verify", "result":{"type":"err", "value":error}})
            );
            return;
        }
    };
    let ids: Vec<_> = token
        .revocation_identifiers()
        .iter()
        .map(hex::encode)
        .collect();
    let test = ExternFunc::new(Arc::new(|left, right| match (left, right) {
        (term, None) => Ok(term),
        (Term::Str(x), Some(Term::Str(y))) => Ok(Term::Str(
            if x == y {
                "equal strings"
            } else {
                "different strings"
            }
            .into(),
        )),
        _ => Err("expected strings".into()),
    }));
    let limits = RunLimits {
        max_time: Duration::from_secs(5),
        ..RunLimits::default()
    };
    let result = AuthorizerBuilder::new()
        .set_extern_funcs(HashMap::from([("test".to_owned(), test)]))
        .code(&source)
        .and_then(|builder| builder.build(&token))
        .and_then(|mut authorizer| authorizer.authorize_with_limits(limits));
    let outcome = match result {
        Ok(policy) => json!({"type":"ok", "value":policy}),
        Err(error) => json!({"type":"err", "value":error}),
    };
    println!(
        "{}",
        json!({"stage":"authorize", "sealed":token.container().proof.is_sealed(),
                           "ids":ids, "result":outcome})
    );
}
