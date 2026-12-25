# ak-net-guard

Guarda pura anti-SSRF compartida por `ak-hooks` y `ak-egress-proxy` (ADR-0032 y ADR-0076 §5).
Verifica que todas las direcciones IPv4/IPv6 resueltas de un destino sean públicas en Internet (salvo rangos habilitados explícitamente en `allow: &[IpNet]`).
Solo depende de `std` e `ipnet`, sin red, TLS ni SQL.
