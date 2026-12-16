# Builds an image for directories that start `x0x mcp` to read `tools/list`.
# Starts no daemon; do not use this image to run x0x.
FROM ubuntu:24.04

ARG TARGETARCH
ARG X0X_TAG
ARG X0X_RELEASE_BASE=https://github.com/saorsa-labs/x0x/releases/download

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/sh x0x

RUN set -eu; \
    printf '%s\n' "${X0X_TAG:-}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' \
        || { echo "X0X_TAG must match vX.Y.Z" >&2; exit 1; }; \
    arch="${TARGETARCH:-$(uname -m)}"; \
    case "$arch" in \
        amd64|x86_64)  platform="linux-x64-musl" ;; \
        arm64|aarch64) platform="linux-arm64-gnu" ;; \
        *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    archive="x0x-${platform}.tar.gz"; \
    tmpdir="$(mktemp -d)"; \
    trap 'rm -rf "$tmpdir"' EXIT; \
    cd "$tmpdir"; \
    curl -fsSLO "${X0X_RELEASE_BASE}/${X0X_TAG}/${archive}"; \
    curl -fsSLO "${X0X_RELEASE_BASE}/${X0X_TAG}/${archive}.sha256"; \
    sha256sum -c "${archive}.sha256"; \
    tar -xzf "${archive}" "x0x-${platform}/x0x"; \
    install -m 0755 "x0x-${platform}/x0x" /usr/local/bin/x0x

USER x0x
WORKDIR /home/x0x

ENTRYPOINT ["/usr/local/bin/x0x", "mcp"]
CMD ["--as", "claude"]
