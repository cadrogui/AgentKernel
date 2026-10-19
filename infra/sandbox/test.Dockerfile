# Imagen de TEST del sandbox (E3-S1, ADR-0019): la base de E0-S6 con el `claude` FALSO de
# crates/drivers/tests/fixtures en /opt/fake-claude. Nunca se usa para corridas reales: los
# tests de Docker la usan para probar el runner sin llamar a un modelo. El PEP (`ak-pep`, E6-S5)
# y `ak-sandbox-hook` vienen de la base: con un cambio en ellos, reconstruir la base.
# Construir con `just sandbox-test-image` (contexto: crates/drivers/tests/fixtures; el contexto
# `kubectl` es crates/verifiers/tests/fixtures).
#
# El `kubectl` FALSO del canary (E8-S2) va primero en el PATH: el verificador corre en un
# contenedor sin variables y usa el PATH de la imagen. Su estado vive en /workspace/.fake-kubectl.

ARG BASE_IMAGE=ak-sandbox:dev
FROM ${BASE_IMAGE}
COPY --chmod=0755 fake-claude /opt/fake-claude/fake-claude
COPY --chmod=0755 stream/ /opt/fake-claude/stream/
# Herramienta larga falsa (E3-S4): una suite que tarda, imprime mucho y falla.
COPY --chmod=0755 fake-suite /opt/fake-claude/fake-suite
COPY --from=kubectl --chmod=0755 fake-kubectl /opt/fake-kubectl/bin/kubectl
COPY --from=kubectl kubectl-docker/ /opt/fake-kubectl/
ENV PATH=/opt/fake-kubectl/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
