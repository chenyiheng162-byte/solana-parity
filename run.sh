#!/bin/bash
# run.sh [CASE ...] : builds the image once and runs the comparison in a closed container. Linux x86_64.
set -e
cd "$(dirname "$0")"
docker image inspect solana-parity:1 >/dev/null 2>&1 || docker build -t solana-parity:1 .
mkdir -p out && chmod 777 out
# io_uring is what the validator needs and Docker forbids. Nothing else is opened.
exec docker run --rm --init --network none --cap-drop ALL --security-opt no-new-privileges --security-opt "seccomp=$PWD/seccomp.json" --ulimit memlock=-1 --ulimit nofile=1000000:1000000 -v "$PWD/parity.py:/p/parity.py:ro" -v "$PWD/cases.py:/p/cases.py:ro" -v "$PWD/cases_loader.py:/p/cases_loader.py:ro" -v "$PWD/cases_time.py:/p/cases_time.py:ro" -v "$PWD/out:/out" solana-parity:1 python3 -u /p/parity.py --json /out/last.json "$@"
