# syntax=docker/dockerfile:1

FROM golang:bookworm AS builder

ARG TARGETARCH
ENV GOTOOLCHAIN=auto \
    CGO_ENABLED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    g++ \
    gcc \
    git \
    gzip \
    libpcap-dev \
    libssl-dev \
    make \
    pkg-config \
    tar \
    && rm -rf /var/lib/apt/lists/*

# ProjectDiscovery DNS & subdomain tools
RUN go install -v github.com/projectdiscovery/asnmap/cmd/asnmap@latest && \
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/chaos-client/cmd/chaos@latest && \
    go install -v github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest && \
    go install -v github.com/projectdiscovery/alterx/cmd/alterx@latest && \
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest

# ProjectDiscovery network, web, crawling & scanning tools
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    for pkg in \
        github.com/projectdiscovery/naabu/v2/cmd/naabu@latest \
        github.com/projectdiscovery/httpx/cmd/httpx@latest \
        github.com/projectdiscovery/katana/cmd/katana@latest \
        github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest \
        github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest; do \
        go install -v "$pkg" || go install -v "$pkg" || exit 1; \
    done

# Additional Go recon, fuzzing, JS & secret tools
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    for pkg in \
        github.com/owasp-amass/amass/v4/...@v4.2.0 \
        github.com/tomnomnom/assetfinder@latest \
        github.com/gwen001/github-subdomains@latest \
        github.com/tomnomnom/anew@latest \
        github.com/PentestPad/subzy@latest \
        github.com/lc/gau/v2/cmd/gau@latest \
        github.com/ffuf/ffuf/v2@latest \
        github.com/BishopFox/jsluice/cmd/jsluice@latest \
        github.com/zricethezav/gitleaks/v8@latest; do \
        go install -v "$pkg" || go install -v "$pkg" || exit 1; \
    done

# massdns (required by shuffledns)
RUN git clone --depth 1 https://github.com/blechschmidt/massdns.git /tmp/massdns && \
    make -C /tmp/massdns && \
    cp /tmp/massdns/bin/massdns /go/bin/massdns && \
    rm -rf /tmp/massdns

# kiterunner (kr), gowitness & trufflehog from source (avoids GitHub release CDN resets)
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    (go install -v github.com/sensepost/gowitness@latest || go install -v github.com/sensepost/gowitness@latest) && \
    git clone --depth 1 https://github.com/assetnote/kiterunner.git /tmp/kiterunner && \
    (cd /tmp/kiterunner && go build -o /go/bin/kr ./cmd/kiterunner) && \
    rm -rf /tmp/kiterunner && \
    git clone --depth 1 https://github.com/trufflesecurity/trufflehog.git /tmp/trufflehog && \
    (cd /tmp/trufflehog && go build -o /go/bin/trufflehog .) && \
    rm -rf /tmp/trufflehog

FROM rust:bookworm AS rust-builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    git clone --depth 1 https://github.com/Sh1Yo/x8.git /tmp/x8 && \
    cargo build --release --locked --manifest-path /tmp/x8/Cargo.toml && \
    cp /tmp/x8/target/release/x8 /usr/local/bin/x8 && \
    rm -rf /tmp/x8

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    KARTOOS_WORDLISTS=/opt/kartoos/wordlists \
    KARTOOS_KITERUNNER_WORDLIST=/opt/kiterunner/routes-small.kite \
    PATH="/opt/venv/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    bsdextrautils \
    ca-certificates \
    chromium \
    coreutils \
    curl \
    findutils \
    fonts-liberation \
    gawk \
    git \
    grep \
    gzip \
    jq \
    libnet-ssleay-perl \
    libpcap0.8 \
    libxml-writer-perl \
    nmap \
    perl \
    poppler-utils \
    python3 \
    python3-pip \
    python3-venv \
    sed \
    tar \
    unzip \
    wget \
    && ln -sf /usr/bin/chromium /usr/bin/google-chrome \
    && rm -rf /var/lib/apt/lists/*

# Compiled Go / C / Rust binaries
COPY --from=builder /go/bin/ /usr/local/bin/
COPY --from=rust-builder /usr/local/bin/x8 /usr/local/bin/x8

# Python recon tools (uro, xnLinkFinder, cloud_enum in /opt/venv; graphql-cop isolated due to pinned deps)
RUN python3 -m venv /opt/venv && \
    /opt/venv/bin/pip install --no-cache-dir uro xnLinkFinder git+https://github.com/initstring/cloud_enum.git && \
    ln -sf /opt/venv/bin/xnLinkFinder /usr/local/bin/xnlinkfinder && \
    git clone --depth 1 https://github.com/dolevf/graphql-cop.git /opt/graphql-cop && \
    python3 -m venv /opt/graphql-cop/.venv && \
    /opt/graphql-cop/.venv/bin/pip install --no-cache-dir -r /opt/graphql-cop/requirements.txt && \
    printf '#!/usr/bin/env bash\nexec /opt/graphql-cop/.venv/bin/python /opt/graphql-cop/graphql-cop.py "$@"\n' > /usr/local/bin/graphql-cop && \
    chmod +x /usr/local/bin/graphql-cop

# nikto
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto && \
    printf '#!/usr/bin/env bash\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto && \
    chmod +x /usr/local/bin/nikto

# Kiterunner dataset & Nuclei templates
RUN mkdir -p /opt/kiterunner && \
    curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors \
        "https://wordlists-cdn.assetnote.io/data/kiterunner/routes-small.kite.tar.gz" \
        -o /tmp/routes-small.kite.tar.gz && \
    tar -xzf /tmp/routes-small.kite.tar.gz -C /opt/kiterunner && \
    rm -f /tmp/routes-small.kite.tar.gz && \
    git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git /root/nuclei-templates && \
    rm -rf /root/nuclei-templates/.git

# Kartoos wordlists & CLI entrypoint
COPY wordlists/ /opt/kartoos/wordlists/
COPY --chmod=755 src/ /opt/kartoos/src/
RUN set -eu; \
    seclists_base="https://raw.githubusercontent.com/danielmiessler/SecLists/61060549893d61b428d2184bb719abf23b4b3f13"; \
    curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors \
        "$seclists_base/Discovery/DNS/subdomains-top1million-110000.txt" \
        -o /tmp/kartoos_subdomain_words.txt && \
    tr -d '\r' < /tmp/kartoos_subdomain_words.txt | sed '/^[[:space:]]*$/d; /^[[:space:]]*#/d' | awk '!seen[$0]++' \
        > "/opt/kartoos/wordlists/subdomain discovery.txt" && \
    curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors \
        "$seclists_base/Discovery/Web-Content/raft-medium-directories.txt" \
        -o /tmp/kartoos_directory_words.txt && \
    tr -d '\r' < /tmp/kartoos_directory_words.txt | sed '/^[[:space:]]*$/d; /^[[:space:]]*#/d' | awk '!seen[$0]++' \
        > "/opt/kartoos/wordlists/web directory discovery.txt" && \
    curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors \
        "$seclists_base/Discovery/Web-Content/burp-parameter-names.txt" \
        -o /tmp/kartoos_parameter_words.txt && \
    tr -d '\r' < /tmp/kartoos_parameter_words.txt | sed '/^[[:space:]]*$/d; /^[[:space:]]*#/d' | awk '!seen[$0]++' \
        > "/opt/kartoos/wordlists/hidden parameters.txt" && \
    test -s "/opt/kartoos/wordlists/subdomain discovery.txt" && \
    test -s "/opt/kartoos/wordlists/web directory discovery.txt" && \
    test -s "/opt/kartoos/wordlists/hidden parameters.txt" && \
    rm -f /tmp/kartoos_subdomain_words.txt /tmp/kartoos_directory_words.txt /tmp/kartoos_parameter_words.txt && \
    find /opt/kartoos/src -type f -name '*.sh' -exec sed -i 's/\r$//' {} + && \
    printf '#!/usr/bin/env bash\nexec /opt/kartoos/src/orchestrator.sh "$@"\n' > /usr/local/bin/kartoos && \
    chmod +x /usr/local/bin/kartoos

WORKDIR /workspace

ENTRYPOINT ["/opt/kartoos/src/orchestrator.sh"]
