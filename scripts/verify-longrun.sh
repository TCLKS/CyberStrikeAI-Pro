#!/usr/bin/env bash
set -Eeuo pipefail
source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$source_root"
command -v go >/dev/null
command -v node >/dev/null
command -v npm >/dev/null
command -v python3 >/dev/null
node -e 'const [a,b]=process.versions.node.split(".").map(Number);if(a<22||(a===22&&b<19))throw Error("Node.js >=22.19 is required")'
go version
node --version
npm --prefix runtime/pi ci --no-audit --no-fund
npm --prefix runtime/pi run build
npm --prefix runtime/pi test
npm --prefix web/frontend ci --no-audit --no-fund
node --test web/static/js/*.test.cjs
node --test web/frontend/tests/classic-continuous.dom.test.mjs
go test ./...
python3 scripts/test_longrun_install_files.py
mkdir -p .longrun-build
go build -trimpath -o .longrun-build/cyberstrike-ai ./cmd/server
go build -trimpath -o .longrun-build/longrun-config ./cmd/longrun-config
go run ./cmd/build-runtime -root runtime/pi > .longrun-build/worker-path.txt
python3 scripts/test-longrun-http.py --report .longrun-build/http-smoke-result.json
printf '\n验证通过。程序与配置迁移工具已生成在 .longrun-build/。\n'
