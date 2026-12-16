# Builds an image for directories that start `x0x mcp` to read `tools/list`.
# Starts no daemon; do not use this image to run x0x.
FROM ubuntu:24.04

ARG X0X_TAG
ARG X0X_RELEASE_BASE=https://github.com/saorsa-labs/x0x/releases/download

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gnupg \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/sh x0x

USER x0x
WORKDIR /home/x0x

RUN test -n "$X0X_TAG" \
    && curl -fsSLO "$X0X_RELEASE_BASE/$X0X_TAG/install.sh" \
    && curl -fsSLO "$X0X_RELEASE_BASE/$X0X_TAG/install.sh.sha256" \
    && sha256sum -c install.sh.sha256 \
    && sh install.sh --no-start \
    && rm -f install.sh install.sh.sha256

ENTRYPOINT ["/home/x0x/.local/bin/x0x", "mcp", "--as", "claude"]
