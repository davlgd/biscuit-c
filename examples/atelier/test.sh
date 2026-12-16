#!/bin/sh
set -eu
for board in A B; do
    "${CC:-clang}" -std=c17 -I. -Ibuild/atelier -DSTATION_NAME="\"$board\"" \
        -Wall -Wextra -Wconversion -Wshadow -Wvla -Werror -fno-strict-aliasing \
        -fsanitize=address,undefined -fno-sanitize-recover=all -O1 -g \
        examples/atelier/host.c -o build/atelier/host-"$board"
done
python3 examples/atelier/test.py
