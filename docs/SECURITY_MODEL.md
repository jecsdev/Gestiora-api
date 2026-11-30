# Modelo de seguridad

## Fronteras de confianza

La prueba P-256 cubre ruta, método, instalación, nonce y bytes del body. D1 consume el nonce atómicamente. Play Integrity agrega evidencia ligada a la operación sensible. La Developer API es fuente de estado, plan y vencimiento. El binding estable del titular o un linaje validado liga la compra. Emparejamiento o código validado por D1 autoriza una clave nueva. Cada mecanismo prueba una parte distinta de la decisión. [Play Integrity](PLAY_INTEGRITY.md) · [Recuperación](PREMIUM_RECOVERY.md).

## Concurrencia y revocación

Los tokens y el ancla del titular tienen leases independientes. El batch de escritura revisa el lease y el marcador de reemplazo. El sucesor efectivo desactiva el predecesor y el pendiente conserva el derecho anterior. Los workers de acknowledgment y RTDN reclaman jobs con leases. RTDN consulta Google aunque llegue repetido o desordenado. Se conserva el contexto de reembolso y el token cifrado mientras el evento siga pendiente. Un evento sin binding se reintenta, y los chargebacks pendientes requieren intervención operativa. No usar cambios de orden de RTDN para revocar una compra que Play sigue presentando como vigente.

El JWS ES256 usa un kid fijado por entorno y limita la compra al vencimiento efectivo y a 72 horas. El alta del grant revalida la membresía activa en SQL. Revocar una clave evita futuras concesiones y refresh. Grants cacheados offline expiran por tiempo. Android tiene que volver a comprobarlos al reconectar y protegerse de cambios del reloj. [Integración KMP](ANDROID_INTEGRATION.md).

## Almacenamiento y retención

Los purchase tokens se cifran con AES-256-GCM, IV aleatorio y AAD ligada al registro y a la versión de cifrado. Los identificadores HMAC separan propósitos. Las operaciones de recuperación guardan un fingerprint del body, sin body ni código. La instalación, el JWS, los tokens y el código de recuperación quedan fuera del backup clínico. Los logs usan códigos operativos y no deben capturar headers, cuerpos o URLs salientes de Billing.

Cada 15 minutos, limpieza acotada de nonces, rate buckets, grants expirados, recibos con más de siete días y challenges de emparejamiento expirados. Los RTDN cerrados se conservan 30 días. Los pendientes se conservan para resolución. Los tokens de compras vencidas se depuran después de 90 días sin comprobación cuando no hay acknowledgment. Revisar datos de conciliación y el período de Time Travel de D1 al atender una solicitud de eliminación.

## Rotación

El Worker escribe AES con kid activo y lee formatos históricos, incluido el formato previo sin kid. Para HMAC puede consultar la huella activa y una anterior y registrar alias a IDs durables. El binding suministrado previamente a Play permanece almacenado. El cron de migración puede reindexar y recifrar tokens retenidos por lotes. Los marcadores sin token se conservan dentro de su ventana de retención. Los códigos de revisión antiguos se aceptan con la clave HMAC anterior durante la transición. [Runbook](DEPLOYMENT.md).

El cliente distribuye un conjunto de claves ES256 confiables por entorno mediante actualización firmada y admite el kid anterior durante la vida de los grants. Cambiar el signer requiere confirmar que el cliente ya conoce el nuevo kid. Un dispositivo aislado no recibe la retirada de una clave comprometida hasta reconectar o actualizar. La expiración de un JWS legítimo se mantiene acotada.

## Revisión y sandbox

El acceso de review usa su propio origen y códigos revocables sin cuenta. Cada concesión vive hasta 24 horas y se puede renovar durante la campaña. La ruta de registro para review conserva la prueba de clave y evita bloquear a un revisor por Integrity. Usar códigos aleatorios, IP y dispositivo rate limiting y un vencimiento de campaña. El código no habilita derechos comerciales.

`license_test` exige una compra de prueba de Play y emite env sandbox y test true. `commercial` exige entorno production y una compra real. El cliente de producción rechaza firmas, issuer, entorno y claims de prueba ajenos a su configuración normal.
