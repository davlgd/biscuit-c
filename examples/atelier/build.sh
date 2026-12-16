#!/bin/sh
# From the repository root in an active ESP-IDF environment.
set -eu
umask 077
python3 examples/atelier/configure.py "${1:-A}"
out="$PWD/build/atelier"
idf.py -C examples/atelier -B "$out/idf" -D SDKCONFIG="$out/sdkconfig" \
    -D IDF_TARGET=esp32c5 -D STATION_RGB="${STATION_RGB:-OFF}" build
