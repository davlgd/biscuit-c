#!/bin/sh
# From the repository root, use the same checked crate as the differential tests.
set -eu
make samples-v7
umask 077
mkdir -p build/atelier
tar -xzf build/biscuit-auth-7.0.0.crate -C build/atelier
crate=build/atelier/biscuit-auth-7.0.0
cp examples/atelier/issuer.rs "$crate/issuer.rs"
printf '\n[[bin]]\nname="issuer"\npath="issuer.rs"\n' >> "$crate/Cargo.toml"
cargo build --locked --manifest-path "$crate/Cargo.toml" --bin issuer
cd build/atelier
./biscuit-auth-7.0.0/target/debug/issuer init
