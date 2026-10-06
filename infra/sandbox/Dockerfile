# syntax=docker/dockerfile:1
# check=skip=InvalidDefaultArgInFrom
#
# Imagen base del sandbox (E0-S6, ADR-0015). Las versiones y los sha256 vienen de
# infra/versions.toml a través de scripts/sandbox-build-args.sh; no se escriben
# aquí. Construir con `just sandbox-build`, verificar con `just sandbox-verify`.
#
# TODO(E0-S6): kubectl sin versión aprobada en infra/versions.toml. Se agrega
# cuando el usuario la fije, con el mismo esquema (versión + sha256 por arch).

ARG BASE_IMAGE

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
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN : "${CLAUDE_CODE_VERSION:?}" "${CLAUDE_CODE_SHA256:?}" "${RTK_VERSION:?}" "${RTK_SHA256:?}" \
      "${GH_VERSION:?}" "${GH_SHA256:?}" "${TERRAFORM_VERSION:?}" "${TERRAFORM_SHA256:?}"; \
    case "$TARGETARCH" in \
      amd64) claude_platform=linux-x64;   rtk_target=x86_64-unknown-linux-musl ;; \
      arm64) claude_platform=linux-arm64; rtk_target=aarch64-unknown-linux-gnu ;; \
      *) echo "arquitectura no soportada: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    fetch() { curl -fsSL --retry 3 -o "$1" "$2"; echo "$3  $1" | sha256sum -c -; }; \
    fetch claude "https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases/${CLAUDE_CODE_VERSION}/${claude_platform}/claude" "$CLAUDE_CODE_SHA256"; \
    fetch rtk.tar.gz "https://github.com/rtk-ai/rtk/releases/download/v${RTK_VERSION}/rtk-${rtk_target}.tar.gz" "$RTK_SHA256"; \
    fetch gh.tar.gz "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_${TARGETARCH}.tar.gz" "$GH_SHA256"; \
    fetch terraform.zip "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_${TARGETARCH}.zip" "$TERRAFORM_SHA256"; \
    mkdir out; \
    install -m 0755 claude out/claude; \
    tar -xzf rtk.tar.gz -C out rtk; \
    tar -xzf gh.tar.gz -C out --strip-components=2 "gh_${GH_VERSION}_linux_${TARGETARCH}/bin/gh"; \
    unzip -q terraform.zip terraform -d out; \
    chmod 0755 out/*

FROM base
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 --user-group --shell /bin/bash agent \
 && install -d -o agent -g agent /workspace /home/agent/.config /home/agent/.config/rtk
COPY --from=fetch /dl/out/ /usr/local/bin/
# El filtro queda de root y de solo lectura: si el agente lo editara, RTK lo
# trataría como no confiado y volvería al filtro incluido, que corta el plan.
COPY --chmod=0444 rtk/terraform-plan.toml /home/agent/.config/rtk/filters.toml

# Sin autoupdate (la versión la fija versions.toml) ni tráfico no esencial: el
# sandbox sale por allowlist (E3-S1).
ENV DISABLE_AUTOUPDATER=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    RTK_TELEMETRY_DISABLED=1 \
    CHECKPOINT_DISABLE=1

USER agent
WORKDIR /workspace
# `rtk init` en modo hook-only: registra el hook en ~/.claude/settings.json sin
# escribir RTK.md ni tocar CLAUDE.md, para no agrandar L0 (L-001). El arnés corre
# con --setting-sources "" y pasa el hook por --settings explícito (E3-S3); esto
# deja el binario y los filtros listos y confiados. --trust-filters habilita el
# filtro propio: RTK ignora filtros globales sin confiar.
RUN mkdir -p /home/agent/.claude \
 && rtk init -g --hook-only --auto-patch --trust-filters \
 && rm -rf /home/agent/.local/share/rtk/history.db /home/agent/.local/share/rtk/.hook_warn_last

CMD ["bash"]
