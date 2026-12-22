# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e
# check=skip=InvalidDefaultArgInFrom
#
# Imagen base del sandbox (E0-S6, ADR-0015). Las versiones y los sha256 vienen de
# infra/versions.toml a través de scripts/sandbox-build-args.sh; no se escriben
# aquí. Construir con `just sandbox-build`, verificar con `just sandbox-verify`.
# Contexto: la raíz del repo, filtrada por Dockerfile.dockerignore (la etapa `pep` necesita el
# workspace de Cargo).

ARG BASE_IMAGE
ARG RUST_IMAGE

FROM ${BASE_IMAGE} AS base
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
# La imagen oficial de Debian declara en un comentario el snapshot del que salió.
# apt apunta a ese snapshot: el digest de la base fija también los paquetes.
RUN f=/etc/apt/sources.list.d/debian.sources; \
    grep -q '^# http://snapshot.debian.org/' "$f"; \
    sed -i -e '/^URIs: /d' \
           -e 's|^# \(http://snapshot.debian.org/.*\)$|URIs: \1|' \
           -e '/^Signed-By: /a Check-Valid-Until: no' "$f"; \
    ! grep -q 'deb.debian.org' "$f"

FROM base AS fetch
ARG TARGETARCH
ARG CLAUDE_CODE_VERSION CLAUDE_CODE_SHA256
ARG RTK_VERSION RTK_SHA256
ARG GH_VERSION GH_SHA256
ARG TERRAFORM_VERSION TERRAFORM_SHA256
ARG KUBECTL_VERSION KUBECTL_SHA256
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN : "${CLAUDE_CODE_VERSION:?}" "${CLAUDE_CODE_SHA256:?}" "${RTK_VERSION:?}" "${RTK_SHA256:?}" \
      "${GH_VERSION:?}" "${GH_SHA256:?}" "${TERRAFORM_VERSION:?}" "${TERRAFORM_SHA256:?}" \
      "${KUBECTL_VERSION:?}" "${KUBECTL_SHA256:?}"; \
    case "$TARGETARCH" in \
      amd64) claude_platform=linux-x64;   rtk_target=x86_64-unknown-linux-musl ;; \
      arm64) claude_platform=linux-arm64; rtk_target=aarch64-unknown-linux-gnu ;; \
      *) echo "arquitectura no soportada: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    fetch() { curl -fsSL --retry 3 -o "$1" "$2"; echo "$3  $1" | sha256sum -c -; }; \
    fetch claude "https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases/${CLAUDE_CODE_VERSION}/${claude_platform}/claude" "$CLAUDE_CODE_SHA256"; \
    fetch rtk.tar.gz "https://github.com/rtk-ai/rtk/releases/download/v${RTK_VERSION}/rtk-oss-${rtk_target}.tar.gz" "$RTK_SHA256"; \
    fetch gh.tar.gz "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_${TARGETARCH}.tar.gz" "$GH_SHA256"; \
    fetch terraform.zip "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_${TARGETARCH}.zip" "$TERRAFORM_SHA256"; \
    fetch kubectl "https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl" "$KUBECTL_SHA256"; \
    mkdir out; \
    install -m 0755 kubectl out/kubectl; \
    tar --no-same-owner -xzf rtk.tar.gz -C out rtk; \
    tar --no-same-owner -xzf gh.tar.gz -C out --strip-components=2 "gh_${GH_VERSION}_linux_${TARGETARCH}/bin/gh"; \
    unzip -q terraform.zip terraform -d out; \
    chmod 0755 out/*

# Ejecutable de hooks del sandbox (E3-S6, ADR-0046): solo std, compilado con el rustc del
# snapshot de Debian (lo fija el digest de la base, sin crates.io) y enlazado estático, para
# que no dependa de PATH, HOME ni bibliotecas del contenedor (L-210).
FROM base AS hook
RUN apt-get update \
 && apt-get install -y --no-install-recommends rustc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
COPY infra/sandbox/hook/ak-sandbox-hook.rs /src/ak-sandbox-hook.rs
RUN mkdir /out \
 && rustc --edition 2021 -C opt-level=2 -C codegen-units=1 -C debuginfo=0 -C strip=symbols \
      -C target-feature=+crt-static --remap-path-prefix=/src=hook \
      -o /out/ak-sandbox-hook /src/ak-sandbox-hook.rs \
 && { ldd /out/ak-sandbox-hook 2>&1 || true; } | grep -Eq 'not a dynamic executable|statically linked' \
 && env -i /out/ak-sandbox-hook version

# PEP del sandbox (E6-S5, ADR-0045): `ak-pep` necesita Cedar (crates.io), así que no entra en el
# binario solo std de arriba. Lo compila la imagen de Rust fijada en versions.toml
# (`rust-builder-image`), con Cargo.lock (--locked) y rutas reescritas para que dos builds den el
# mismo sha256 (sandbox-verify). El glibc de esa imagen es el de trixie, el mismo de la base.
FROM ${RUST_IMAGE} AS pep
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY infra/sandbox/hook/ak-sandbox-hook.rs ./infra/sandbox/hook/ak-sandbox-hook.rs
ENV CARGO_PROFILE_RELEASE_STRIP=symbols \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/src=ak --remap-path-prefix=/usr/local/cargo=cargo --remap-path-prefix=/usr/local/rustup=rustup"
RUN --mount=type=cache,id=ak-pep-cargo-registry,target=/usr/local/cargo/registry \
    cargo build --release --locked -p ak-policy --bin ak-pep \
 && mkdir /out \
 && install -m 0755 target/release/ak-pep /out/ak-pep \
 && /out/ak-pep version

FROM base
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git make gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 --user-group --shell /bin/bash agent \
 && install -d -o agent -g agent /workspace
COPY --from=fetch /dl/out/ /usr/local/bin/
COPY --from=fetch --chown=root:root --chmod=0711 /dl/claude /usr/local/bin/claude
COPY --from=hook --chmod=0755 /out/ak-sandbox-hook /usr/local/bin/ak-sandbox-hook
COPY --from=pep --chmod=0755 /out/ak-pep /usr/local/bin/ak-pep
COPY --chmod=0444 infra/sandbox/rtk/terraform-plan.toml /home/agent/.config/rtk/filters.toml

# Sin autoupdate (la versión la fija versions.toml) ni tráfico no esencial: el
# sandbox sale por allowlist (E3-S1). Lo que RTK escribe en ejecución (historial
# y tee) va a ~/.cache; su directorio de datos queda solo para la confianza. La base de
# `rtk recall` también: por defecto va al directorio de datos, que es de root, y sin escritura RTK
# deja de guardar las salidas recortadas sin avisar (E3-S4, L-620).
ENV DISABLE_AUTOUPDATER=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    RTK_TELEMETRY_DISABLED=1 \
    RTK_DB_PATH=/home/agent/.cache/rtk/history.db \
    RTK_TEE_DIR=/home/agent/.cache/rtk/tee \
    RTK_RECALL_DB=/home/agent/.cache/rtk/recall.db \
    CHECKPOINT_DISABLE=1

# rtk >= 1.0 crea la base de historial en RTK_DB_PATH durante `rtk init` (como root, 0600):
# se borra ~/.cache entero y se recrea abajo como de `agent`, o `rtk gain` no la puede abrir.
#
# `rtk init` en modo hook-only: registra el hook en ~/.claude/settings.json sin
# escribir RTK.md ni tocar CLAUDE.md, para no agrandar L0 (L-001). El arnés corre
# con --setting-sources "" y pasa el hook por --settings explícito (E3-S3).
# --trust-filters habilita el filtro propio: RTK ignora filtros globales sin confiar.
#
# El filtro y su confianza son inmutables para `agent`: si pudiera borrar o
# reemplazar el filtro, RTK volvería en silencio al filtro incluido, que corta el
# plan. Los archivos y sus directorios son de root, y cada ancestro hasta $HOME
# es de root con sticky bit (1775, grupo agent): `agent` puede crear entradas
# nuevas (~/.claude.json, ~/.config/gh, ~/.gitconfig) pero no renombrar ni borrar
# las de root. `sandbox-verify` lo prueba.
RUN mkdir -p /home/agent/.claude /home/agent/.local/share/rtk \
 && HOME=/home/agent rtk init -g --hook-only --auto-patch --trust-filters \
 && rm -f /home/agent/.local/share/rtk/history.db /home/agent/.local/share/rtk/.hook_warn_last \
 && rm -rf /home/agent/.cache \
 && test -f /home/agent/.local/share/rtk/trusted_filters.json \
 && chown -R root:root /home/agent/.config/rtk /home/agent/.local/share/rtk \
 && chmod 0755 /home/agent/.config/rtk /home/agent/.local/share/rtk \
 && chmod 0444 /home/agent/.config/rtk/filters.toml /home/agent/.local/share/rtk/trusted_filters.json \
 && chown root:agent /home/agent /home/agent/.config /home/agent/.local /home/agent/.local/share \
 && chmod 1775 /home/agent /home/agent/.config /home/agent/.local /home/agent/.local/share \
 && chown -R agent:agent /home/agent/.claude \
 && install -d -o agent -g agent /home/agent/.cache /home/agent/.cache/rtk

USER agent
WORKDIR /workspace
CMD ["bash"]
