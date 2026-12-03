#!/usr/bin/env bash
set -euo pipefail

# Portable Linux deployment script for Echo Server
# Usage: ./deploy_linux.sh [build_dir]
#   build_dir defaults to ./build

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${1:-$SCRIPT_DIR/build}"
BIN="$BUILD_DIR/echo_server"
VERSION="1.0.3"
DIST_NAME="echo_server-${VERSION}-linux-x86_64"
OUT_DIR="$SCRIPT_DIR/dist/$DIST_NAME"

if [[ ! -f "$BIN" ]]; then
    echo "Error: $BIN not found. Build in Release mode first:"
    echo "  mkdir -p build && cd build && qmake6 ../echo_server.pro CONFIG+=release && make -j\$(nproc)"
    exit 1
fi

QT_PLUGINS_DIR="$(qmake6 -query QT_INSTALL_PLUGINS 2>/dev/null || echo /usr/lib/qt6/plugins)"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/lib" "$OUT_DIR/plugins"

echo "==> Copying echo_server binary and runtime files..."
cp "$BIN" "$OUT_DIR/echo_server"
chmod +x "$OUT_DIR/echo_server"
cp "$SCRIPT_DIR/ChatProtocol.asn" "$OUT_DIR/"
cp -r "$SCRIPT_DIR/sql" "$OUT_DIR/"

is_excluded_lib() {
    local name="$1"
    case "$name" in
        linux-vdso*|ld-linux*|libc.so*|libm.so*|libdl.so*|librt.so*|libpthread.so*|\
        libresolv.so*|libutil.so*|libnsl.so*|libcrypt.so*|libanl.so*|\
        libstdc++.so*|libgcc_s.so*|libz.so*|libglib-2.0.so*|libgthread-2.0.so*|\
        libsystemd.so*|libcap.so*|libdbus-1.so*)
            return 0 ;;
        *)
            return 1 ;;
    esac
}

bundle_deps() {
    local target="$1"
    ldd "$target" 2>/dev/null | awk '/=> \// {print $1, $3}' | while read -r soname path; do
        if [[ -z "$path" || ! -f "$path" ]]; then continue; fi
        soname="$(basename "$soname")"
        if is_excluded_lib "$soname"; then continue; fi
        if [[ ! -f "$OUT_DIR/lib/$soname" ]]; then
            cp -L "$path" "$OUT_DIR/lib/$soname"
        fi
    done
}

echo "==> Copying Qt6 SQL & TLS plugins..."
for grp in sqldrivers tls; do
    if [[ -d "$QT_PLUGINS_DIR/$grp" ]]; then
        mkdir -p "$OUT_DIR/plugins/$grp"
        cp -L "$QT_PLUGINS_DIR/$grp"/*.so "$OUT_DIR/plugins/$grp/" 2>/dev/null || true
    fi
done

echo "==> Bundling shared libraries..."
bundle_deps "$OUT_DIR/echo_server"
find "$OUT_DIR/plugins" -name '*.so' | while read -r plug; do
    bundle_deps "$plug"
done
for _ in 1 2; do
    find "$OUT_DIR/lib" -name '*.so*' | while read -r lib; do
        bundle_deps "$lib"
    done
done

if command -v patchelf >/dev/null 2>&1; then
    echo "==> Patching RPATH with patchelf..."
    patchelf --set-rpath '$ORIGIN/lib' "$OUT_DIR/echo_server" || true
    find "$OUT_DIR/lib" -name '*.so*' -exec patchelf --set-rpath '$ORIGIN' {} \; 2>/dev/null || true
    find "$OUT_DIR/plugins" -name '*.so' -exec patchelf --set-rpath '$ORIGIN/../../lib' {} \; 2>/dev/null || true
fi

cat > "$OUT_DIR/qt.conf" <<'EOF'
[Paths]
Plugins = plugins
Libraries = lib
EOF

cat > "$OUT_DIR/echo-server.service" <<'EOF'
[Unit]
Description=Echo Voice & Chat Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/echo_server
ExecStart=/opt/echo_server/echo_server
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

echo "==> Creating tarball..."
mkdir -p "$SCRIPT_DIR/dist"
tar -C "$SCRIPT_DIR/dist" -czf "$SCRIPT_DIR/dist/${DIST_NAME}.tar.gz" "$DIST_NAME"

echo "Done!"
echo "  Folder:  $OUT_DIR"
echo "  Archive: $SCRIPT_DIR/dist/${DIST_NAME}.tar.gz"
