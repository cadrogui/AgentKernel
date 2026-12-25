# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e
# check=skip=InvalidDefaultArgInFrom
#
# Proxy de egress propio del sandbox (ADR-0076 §5): `ak-egress-proxy` con lista blanca exacta.
# Es la única salida de la red interna `ak-sandbox` (sin gateway): solo admite `CONNECT` al
# puerto 443 hacia los hosts listados en `allowlist`, validando el SNI del primer `ClientHello`
# TLS y la guarda anti-SSRF antes de abrir conexión al destino.
#
# Las imágenes base y de compilación vienen de infra/versions.toml a través de
# scripts/egress-build.sh; no se escriben digests a mano aquí.
# Contexto: la raíz del repo, filtrada por infra/egress/Dockerfile.dockerignore.

ARG BASE_IMAGE
ARG RUST_IMAGE

FROM ${RUST_IMAGE} AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
ENV CARGO_PROFILE_RELEASE_STRIP=symbols \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/src=ak --remap-path-prefix=/usr/local/cargo=cargo --remap-path-prefix=/usr/local/rustup=rustup"
RUN --mount=type=cache,id=ak-egress-cargo-registry,target=/usr/local/cargo/registry \
    cargo build --release --locked -p ak-egress-proxy --bin ak-egress-proxy \
 && mkdir /out \
 && install -m 0755 target/release/ak-egress-proxy /out/ak-egress-proxy

FROM ${BASE_IMAGE}
RUN useradd --no-create-home --uid 10001 --user-group --shell /usr/sbin/nologin egress \
 && install -d -o root -g root -m 0755 /etc/egress
COPY --from=builder --chown=root:root --chmod=0555 /out/ak-egress-proxy /usr/local/bin/ak-egress-proxy
COPY --chown=root:root --chmod=0444 infra/egress/allowlist /etc/egress/allowlist
ENV AK_EGRESS_ALLOWLIST_FILE=/etc/egress/allowlist
USER egress
EXPOSE 3128
ENTRYPOINT ["/usr/local/bin/ak-egress-proxy"]
