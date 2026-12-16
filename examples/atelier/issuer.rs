//! Local demonstration only. Run in build/atelier. The private key is
//! generated once, never serialized into a token or flashed on the board.
use biscuit_auth::{
    format::SerializedBiscuit, Algorithm, Biscuit, BlockBuilder, PrivateKey, PublicKey,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn signing_key() -> Result<PrivateKey> {
    Ok(PrivateKey::from_bytes(
        &fs::read("issuer.key")?,
        Algorithm::Ed25519,
    )?)
}

fn init() -> Result<()> {
    if !Path::new("issuer.key").exists() {
        let key = PrivateKey::new();
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open("issuer.key")?
            .write_all(&key.to_bytes())?;
    }
    let public = signing_key()?.public().to_bytes();
    if Path::new("public.bin").exists() && fs::read("public.bin")? != public {
        return Err("public key mismatch".into());
    }
    fs::write("public.bin", &public)?;
    let bytes = public
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    fs::write(
        "atelier_key.h",
        format!("static const uint8_t root_key[32] = {{{bytes}}};\n"),
    )?;
    Ok(())
}

fn process(req: Value) -> Result<Value> {
    let public = PublicKey::from_bytes(&fs::read("public.bin")?, Algorithm::Ed25519)?;
    let action = req["action"].as_str().ok_or("missing action")?;
    let token = if action == "issue" {
        let mut source = String::new();
        for code in req["rights"].as_array().ok_or("missing rights")? {
            let rule = match code.as_str() {
                Some("read") => "right(\"read\");",
                Some("record") => "right(\"record\");",
                Some("open") => "right(\"open\");",
                _ => return Err("invalid right".into()),
            };
            if !source.contains(rule) {
                source.push_str(rule);
            }
        }
        if source.is_empty() {
            return Err("select at least one right".into());
        }
        Biscuit::builder().code(source)?.build(&signing_key()?)?
    } else {
        let text = req["token"].as_str().ok_or("missing token")?;
        if text.len() > 2048 {
            return Err("oversize".into());
        }
        let parent = Biscuit::from_base64(text, public.clone())?;
        match action {
            "inspect" => parent,
            "seal" => parent.seal()?,
            "append" => {
                if parent.block_count() >= 6 {
                    return Err("block limit".into());
                }
                let rule = match req["rule"].as_str() {
                    Some("reader") => "check if operation(\"read\");",
                    Some("team") => "check if operation(\"read\") or operation(\"record\");",
                    Some("window") => "check if window(\"open\");",
                    Some("saved") => "check if saved(true);",
                    Some("A") => "check if station(\"A\");",
                    Some("B") => "check if station(\"B\");",
                    _ => return Err("invalid check".into()),
                };
                parent.append(BlockBuilder::new().code(rule)?)?
            }
            _ => return Err("invalid request".into()),
        }
    };
    let bytes = token.to_vec()?;
    let wire = SerializedBiscuit::<PrivateKey>::from_slice(&bytes, public)?;
    let sealed = wire.proof.is_sealed();
    let share = if sealed { token.clone() } else { token.seal()? };
    if token.block_count() > 6 || share.to_vec()?.len() > 1536 {
        return Err("station limit".into());
    }
    let mut blocks = Vec::new();
    for (i, id) in token.revocation_identifiers().iter().enumerate() {
        blocks.push(json!({"source":token.print_block_source(i)?,"id":hex::encode(id)}));
    }
    Ok(
        json!({"sealed":sealed,"token":token.to_base64()?,"share":share.to_base64()?,
              "blocks":blocks,"bytes":bytes.len()}),
    )
}

fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("init") {
        return init();
    }
    let mut data = String::new();
    io::stdin().take(8193).read_to_string(&mut data)?;
    if data.len() > 8192 {
        return Err("request limit".into());
    }
    let reply = process(serde_json::from_str(&data)?)?;
    println!("{reply}");
    Ok(())
}
