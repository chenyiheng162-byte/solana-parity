# Agave's test validator and Surfpool side by side, for Linux x86_64. Both downloads are checked.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl bzip2 python3 python3-pip libudev1 libssl3t64 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /a.tar.bz2 https://github.com/anza-xyz/agave/releases/download/v4.3.2/solana-release-x86_64-unknown-linux-gnu.tar.bz2 \
 && echo "5c9599d7fa397375df69d58e8d4f550ee45463dd6d1ecad9e5a1f053ce8e0933  /a.tar.bz2" | sha256sum -c - && mkdir /agave && tar xjf /a.tar.bz2 -C /agave --strip-components=1 && rm /a.tar.bz2 \
 && find /agave/bin -maxdepth 1 -type f ! -name solana-test-validator -delete
RUN curl -fsSL -o /s.tar.gz https://github.com/solana-foundation/surfpool/releases/download/v1.12.0/surfpool-linux-x64.tar.gz \
 && echo "a575087a7e8c432510dd7bdd4b53fb4dcfc7a5dc28ae48420c21534ea689f306  /s.tar.gz" | sha256sum -c - && mkdir /surf && tar xzf /s.tar.gz -C /surf && rm /s.tar.gz
RUN pip install --break-system-packages --no-cache-dir solders==0.27.1
RUN useradd -m probe
USER probe
WORKDIR /home/probe
ENV AGAVE=/agave/bin/solana-test-validator SURFPOOL=/surf/surfpool PYTHONDONTWRITEBYTECODE=1
