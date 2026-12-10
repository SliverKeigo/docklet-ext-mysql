#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --release --bin docklet-driver-mysql
rm -rf dist/mysql
mkdir -p dist/mysql
exe=docklet-driver-mysql
[ -f "target/release/${exe}.exe" ] && exe="${exe}.exe"
cp "target/release/$exe" "dist/mysql/$exe"
cp manifest.json dist/mysql/
echo "$(pwd)/dist/mysql"
