# Proxy de egress del sandbox (E3-S1, ADR-0019): tinyproxy con lista blanca de dominios.
# Es la única salida de la red interna `ak-sandbox` (sin gateway): lo que no pasa por acá
# no sale, y acá solo pasan los dominios de `allowlist`.
#
# PENDIENTE DE REVISIÓN HUMANA: la base va fijada por digest aquí y no en
# infra/versions.toml (la historia no podía tocar ese archivo, invariante 7). Moverla allí y
# fijar también la versión de tinyproxy en el mismo PR.
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache tinyproxy
COPY --chmod=0444 tinyproxy.conf /etc/tinyproxy/tinyproxy.conf
COPY --chmod=0444 allowlist /etc/tinyproxy/allowlist
USER tinyproxy
EXPOSE 3128
ENTRYPOINT ["tinyproxy", "-d", "-c", "/etc/tinyproxy/tinyproxy.conf"]
