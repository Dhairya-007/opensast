# OpenSAST in a container.
#
# It orchestrates other containers, so it needs a Docker socket:
#
#   docker run --rm -p 127.0.0.1:7878:7878 \
#     -v /var/run/docker.sock:/var/run/docker.sock \
#     -v "$PWD":/scan:ro \
#     -v opensast-state:/state \
#     -e OPENSAST_HOME=/state \
#     ghcr.io/Dhairya-007/opensast serve --bind 0.0.0.0:7878 --allow-remote
#
# Mounting the Docker socket grants control of the host's Docker daemon, which
# is root-equivalent. Only do this on a machine you would trust with that, and
# note that paths you scan must be visible to the *daemon*, not just this
# container.

FROM rust:1.83-slim-bookworm AS build
WORKDIR /src

# Cache dependencies separately from the source.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked 2>/dev/null || true \
    && rm -rf src

COPY src ./src
COPY web ./web
COPY docker-compose.yml ./
# Touch so cargo does not reuse the stub's fingerprint.
RUN touch src/main.rs && cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates docker.io \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /src/target/release/opensast /usr/local/bin/opensast

ENV OPENSAST_HOME=/state
VOLUME /state
EXPOSE 7878

ENTRYPOINT ["opensast"]
CMD ["serve", "--bind", "0.0.0.0:7878", "--allow-remote"]
