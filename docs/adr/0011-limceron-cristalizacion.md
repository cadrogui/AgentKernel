# ADR-0011 · Limceron como destino de la cristalización

Estado: aceptada · Fecha: 2026-10-05

## Contexto
El trabajo recurrente (alertas, fallos de CI, actualizaciones) no debería pagar un LLM cada vez. Limceron compila agentes con capacidades, presupuesto y `entropy_budget` a binarios nativos sin runtime.

## Decisión
Las trazas exitosas repetidas se cristalizan en `.lceron.md` con tests. El pipeline es candidate → shadow → canary → promoted, con desoptimización automática ante fallo de verificador o `entropy halt`. `ask()` apunta al gateway de la plataforma; los binarios no tienen llaves de proveedor. La plataforma manda sobre el qué y el cuándo; Limceron hace cumplir las reglas dentro de cada procedimiento.

## Consecuencias
- Dos kernels con responsabilidades separadas: capacidades → credenciales, budget compilado como techo, eventos de vuelta al ledger.
- La confianza por entropía necesita logprobs: funciona con ONNX y modelos que los exponen; para decisiones inciertas conviene un clasificador local.
- Prioridad para el proyecto Limceron: cerrar el bypass de llamadas estáticas, conectar el fence en MCP y completar deterministic replay.
