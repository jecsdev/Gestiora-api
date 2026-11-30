# Contrato HTTP v1

JSON UTF-8 con v igual a 1. Los campos desconocidos de los mensajes móviles se rechazan. Los timestamps de la API son segundos Unix. HTTPS, límite de body de 16 KiB, X-Request-ID y Cache-Control no-store. Las rutas firmadas usan X-Gestiora-Installation, X-Gestiora-Nonce y X-Gestiora-Signature. Las comerciales sensibles agregan X-Gestiora-Integrity. El package de Play se fija en com.jecsdev.gestiora. [Firma móvil](ANDROID_INTEGRATION.md) · [Request hash](PLAY_INTEGRITY.md).

| Ruta | Body además de `v` | Respuesta 200 |
| --- | --- | --- |
| GET /health | Sin body | `{v,status:"ok"}` |
| POST /v1/installations/register | `{action:"challenge",installationId}` | `{v,nonce,expiresAt}` |
| POST /v1/installations/register | `{action:"register",publicKey}` con prueba e Integrity cuando está configurado | `{v,installationId}` |
| POST /v1/installations/register | `{action:"register_review",publicKey}` con prueba | `{v,installationId}` |
| POST /v1/billing/google/verify | `{productId:"gestiora_premium",purchaseToken}` con prueba e Integrity | Decisión Premium |
| POST /v1/premium/refresh | `{}` con prueba | Decisión Premium |
| POST /v1/review/activate | `{code}` con prueba | Decisión Premium |
| POST /v1/billing/google/notifications | Envelope Pub/Sub con Authorization Bearer autenticado | 204 tras persistencia durable del evento relevante o descarte de eventos fuera de alcance |

## POST /v1/premium/devices

La ruta requiere prueba. Todas las acciones salvo list requieren Integrity. Billing debe estar activo en el entorno correspondiente.

| Acción | Campos además de `v` y `action` | Respuesta 200 |
| --- | --- | --- |
| prepare | Ninguno | `{v,playAccountBinding}` para setObfuscatedAccountId |
| list | Ninguno | `{v,devices:[{installationId,authorizedAt}]}` activos |
| pair | `targetInstallation,operationId` | `{v,challenge,expiresAt}` |
| rotate_code | `operationId` | `{v,status:"ok",recoveryCode}` |
| revoke_code | `operationId` | `{v,status:"ok"}` |
| revoke_device | `targetInstallation` | `{v,status:"ok"}` |
| restore | `operationId,purchaseToken,authorization` y opcional `replaceInstallation` | Grant Verified y `recoveryCode` si se consumió código |

Authorization admite `{type:"pairing",challenge}` o `{type:"code",code}`. installationId y targetInstallation son thumbprints RFC 7638 de 43 caracteres. operationId usa 24 bytes aleatorios codificados en 32 caracteres base64url. El challenge de emparejamiento y el código usan 43 caracteres. El binding nuevo tiene 32 caracteres y uno migrado de Fase 1 puede tener 43. [Semántica de recuperación y reintentos](PREMIUM_RECOVERY.md).

## Decisión Premium y errores

```json
{"v":1,"result":"Verified","entitlement":"<compact JWS>","expiresAt":1790003600}
{"v":1,"result":"Rejected","code":"subscription_inactive"}
{"v":1,"result":"Unavailable","code":"provider_unavailable","requestId":"<uuid>"}
```

Verified y Rejected usan HTTP 200. Unavailable usa 503. El envelope para errores de transporte es `{v:1,error,requestId}`. 400 corresponde a JSON o schema inválido, 401 a prueba o JWT de Pub/Sub inválido, 403 a Integrity, dispositivo o recuperación rechazados, 409 a conflictos de estado o idempotencia, 413 al tamaño, 415 a Content-Type y 429 al límite de solicitudes. Renovar nonce y token de Integrity en reintentos de operaciones sensibles. HTTP 503 y fallos de transporte permiten conservar un grant previo dentro de su vigencia firmada.

El JWS compacto usa encabezado ES256/JWT con kid y claims v, iss, aud, sub, env, product, source, jti, iat, exp, cnf.jkt, test y scopes. aud es com.jecsdev.gestiora. sub y cnf.jkt coinciden con el thumbprint de instalación. La firma usa 64 bytes P1363. expiresAt coincide con exp.

Scopes de compra y revisión. advanced_records, advanced_statistics, journal, pdf_export y clinical_attachments. VerifiedPurchase dura hasta 72 horas y hasta la expiración real. AuthorizedReview dura hasta 24 horas y se puede renovar por separado mediante refresh.
