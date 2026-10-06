# ADR-0005 · Política de TTL de cache y agrupación de wakes por rol

Estado: aceptada · Fecha: 2026-10-05

## Contexto
El cache de prompts de Anthropic dura 5 minutos (escritura a 1,25×) o 1 hora (escritura a 2×) y se renueva con cada uso. Un wake en frío reescribe el prefijo completo.

## Decisión
La unidad de cache es el rol. El scheduler mide la separación entre wakes por rol y elige TTL (`auto`: < 60 min → 1 h). El trabajo no urgente espera para salir en ráfaga con el rol caliente; incidentes y menciones humanas pasan directo. Resume solo dentro del TTL; si no, sesión nueva con handoff. Herramientas largas corren en background. Sin pings de keep-warm.

## Consecuencias
- Primero se achica el prefijo (ADR-0004); después se alinea el TTL. Con prefijos grandes el TTL de 1 h penaliza más de lo que ahorra.
- En el arnés CLI el control de breakpoints es limitado; ahí solo ayuda la agrupación.
