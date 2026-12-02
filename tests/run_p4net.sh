#!/usr/bin/env bash
# 以 sudo 运行五交换机端到端测试。
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ ! -x .venv/bin/python ]]; then
    echo "请先运行 uv sync --locked" >&2
    exit 1
fi

exec .venv/bin/python -m tests.test_p4net
