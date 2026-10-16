-- E3-S2 (ADR-0048): un issue bloqueado porque el broker no entregó una credencial que el rol
-- declara (Cedar la niega, no está en el catálogo, el proveedor no la tiene...). Reintentar no
-- lo arregla: es configuración. Va sola: un valor nuevo de enum no se puede usar en la misma
-- transacción.
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'credential_denied';
