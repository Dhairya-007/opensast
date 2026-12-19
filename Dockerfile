# OpenSAST in a container.
#
# It orchestrates other containers, so it needs a Docker socket:
#
#   docker run --rm -p 127.0.0.1:7878:7878 \
#     -v /var/run/docker.sock:/var/run/docker.sock \
#     --group-add "$(stat -c '%g' /var/run/docker.sock)" \
#     -v "$PWD":/scan:ro \
#     -v opensast-state:/state \
#     ghcr.io/Dhairya-007/opensast
#
# The container runs as an unprivileged user, so --group-add is what lets it
# reach the mounted Docker socket; the socket's group id differs per host.
#
# Mounting the Docker socket grants control of the host's Docker daemon, which
# is root-equivalent. Only do this on a machine you would trust with that, and
# note that paths you scan must be visible to the *daemon*, not just this
# container.

FROM rust:1.100-slim-bookworm AS build
WORKDIR /src

# Cache dependencies separately from the source.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked 2>/dev/null || true \
    && rm -rf src

COPY src ./src
COPY web ./web
# Rules baked into the binary with include_str!; the build fails without them.
COPY rules ./rules
# Touch so cargo does not reuse the stub's fingerprint.
RUN touch src/main.rs && cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl docker.io \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /src/target/release/opensast /usr/local/bin/opensast

# Run as a normal user, not root. OpenSAST's own scan flagged the previous
# image for this. The uid is fixed so a mounted /state keeps its ownership
# across upgrades.
RUN useradd --system --uid 10001 --create-home --home-dir /home/opensast opensast \
    && mkdir -p /state \
    && chown opensast:opensast /state

ENV OPENSAST_HOME=/state
# Tells `serve` it is in a container, where 0.0.0.0 is the only address a
# published port can reach. It does NOT relax the check for any other address,
# and it is not --allow-remote: what controls exposure here is the host side of
# `-p`, which this process cannot see. Publish to 127.0.0.1.
ENV OPENSAST_CONTAINER=1
VOLUME /state
EXPOSE 7878

# Reaching the Docker socket needs membership of the group that owns it on the
# host, and that gid differs per machine. Pass it at run time:
#   --group-add "$(stat -c '%g' /var/run/docker.sock)"
USER opensast

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://localhost:7878/api/health || exit 1

ENTRYPOINT ["opensast"]
# Deliberately NOT --allow-remote. The scan API mounts host paths and has no
# authentication; the only thing standing between it and the network is the
# refusal to bind a non-loopback address. Baking the opt-out into the image
# would make that refusal unreachable for every container user, who never made
# the choice. Publish the port as 127.0.0.1:7878:7878, or set
# OPENSAST_ALLOW_REMOTE=1 deliberately after reading why it exists.
CMD ["serve", "--bind", "0.0.0.0:7878"]
