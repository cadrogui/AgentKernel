# Imagen de TEST del sandbox (E3-S1, ADR-0019): la base de E0-S6 con el `claude` FALSO de
# crates/drivers/tests/fixtures en /opt/fake-claude. Nunca se usa para corridas reales: los
# tests de Docker la usan para probar el runner sin llamar a un modelo.
# Construir con `just sandbox-test-image` (contexto: la raíz del repo, filtrada por
# test.Dockerfile.dockerignore).
#
# E6-S5 (ADR-0045): también trae el PEP (`ak-pep`) compilado del árbol, en /usr/local/bin y de
# root. La imagen de Rust queda fijada acá por digest solo para la imagen de test; llevarla a la
# imagen real exige fijarla en infra/versions.toml (revisión humana, ADR-0045).

ARG BASE_IMAGE=ak-sandbox:dev
ARG RUST_IMAGE=rust:1.92-slim-trixie@sha256:bf3368a992915f128293ac76917ab6e561e4dda883273c8f5c9f6f8ea37a378e

FROM ${RUST_IMAGE} AS pep
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p ak-policy --bin ak-pep \
 && install -m 0755 target/release/ak-pep /ak-pep

FROM ${BASE_IMAGE}
COPY --from=pep --chown=root:root --chmod=0755 /ak-pep /usr/local/bin/ak-pep
COPY --chmod=0755 crates/drivers/tests/fixtures/fake-claude /opt/fake-claude/fake-claude
COPY --chmod=0755 crates/drivers/tests/fixtures/stream/ /opt/fake-claude/stream/
