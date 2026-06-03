#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/native/libdict_attack.so"
mkdir -p "$ROOT/native"
NVCC="${NVCC:-/usr/local/cuda/bin/nvcc}"
ARCH="${CUDA_ARCH:-sm_86}"
"$NVCC" -O3 -shared -Xcompiler -fPIC -o "$OUT" "$ROOT/native/attack_api.cu" -arch="$ARCH"
echo "Built $OUT"
