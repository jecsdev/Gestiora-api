# Configuración y operación

Para producción seguir [Preparación aislada de Premium](PRODUCTION.md). El preparador resuelve los IDs desde el inventario de D1 y mantiene intacta la plantilla versionada.

## Recursos y credenciales

Los perfiles versionados conservan BILLING_MODE=disabled y usan IDs D1 de ejemplo. Provisionar D1 independiente por ambiente, resolver los IDs fuera de Git y aplicar 0001, 0002 y 0003 en orden con Wrangler antes de cualquier ejecución autorizada. Probar por separado una base vacía y una base con datos históricos. La copia de Secrets de cada entorno debe venir de un almacén autorizado. No reutilizar bases, credenciales Google, claves y trust sets entre ambientes.

- Google Play Developer API para Android Publisher. Dar a su service account acceso a la app y permisos de lectura y gestión de órdenes/suscripciones necesarios para consultar y reconocer. Usar GOOGLE_PLAY_SERVICE_ACCOUNT_JSON. Confirmar gestiora_premium y los planes monthly, prepaid-1m, prepaid-2m, prepaid-3m, prepaid-4m, prepaid-6m y prepaid-8m en Play Console.
- Configurar PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON y el proyecto vinculado. Establecer certificado, versión y política. [Play Integrity](PLAY_INTEGRITY.md).
- Configurar Pub/Sub push autenticado con cuenta dedicada, topic autorizado para el publicador de Play, audiencia exclusiva del endpoint y nombre completo de suscripción. En producción usar variables públicas para PUBSUB_PUSH_EMAIL, PUBSUB_PUSH_AUDIENCE y PUBSUB_SUBSCRIPTION. Activar entrega de prueba y revisar retries, retención y dead lettering del push. [Push autenticado](https://cloud.google.com/pubsub/docs/authenticate-push-subscriptions) · [RTDN](https://developer.android.com/google/play/billing/rtdn-reference).
- Guardar ENTITLEMENT_PRIVATE_JWK como secreto. En producción declarar ENTITLEMENT_ISSUER y ENTITLEMENT_KID como variables públicas. Usar PURCHASE_ENCRYPTION_KEY, IDENTIFIER_HMAC_KEY y RECOVERY_CODE_KEY independientes, 32 bytes aleatorios codificados en base64url. Los dos últimos protegen huellas comerciales y generación idempotente de códigos respectivamente. No usar los valores de fixtures.
- Validar el cron efectivo de cada ambiente. Para el flujo de revisión, generar un código aleatorio, insertar su HMAC base64url con propósito review en review_codes y asignar vencimiento de campaña. Retirar renovaciones mediante revoked_at. Comunicar el código solo en App access. [Instrucciones en inglés](ANDROID_INTEGRATION.md#google-play-console-app-access).

## Jobs y observabilidad

El camino HTTP comercial intenta acknowledgment inmediatamente después de guardar compra y job. D1 selecciona por deadline, y el cron reclama acknowledgment y RTDN con leases. Cada minuto procesa hasta un ack y un RTDN. El backoff de acknowledgment se acorta al acercarse el vencimiento. Verificar el plazo real de las compras de prueba y de recargas. Google publica el plazo ordinario de tres días y la regla de media duración para prepagos de menos de una semana. [Ciclo de vida](https://developer.android.com/google/play/billing/lifecycle/subscriptions).

Vincular alertas a ack_deadline_at_risk, ack_deferred, rtdn_deferred, rtdn_unresolved, billing_backlog, scheduled_failed y play_refund_review_pending. Revisar edad de RTDN pendientes, primera escritura, primer intento, éxito de confirmación y tiempo hasta el deadline. La app y el backend necesitan un único responsable del acknowledgment. Los pedidos de revisión de reembolso se conservan cifrados para manejo operativo. No se envían decisiones automáticamente al endpoint ReviewRefund.

## Rotación planificada

1. **AES**. Asignar nuevo PURCHASE_ENCRYPTION_KID, cargar clave activa nueva y preservar claves viejas por kid en PURCHASE_ENCRYPTION_PREVIOUS como JSON. El ciphertext previo sin versión es v1. Probar lectura antes de adoptar el nuevo escritor.
2. **HMAC**. Cargar IDENTIFIER_HMAC_PREVIOUS junto al nuevo secreto. La lectura comprueba huellas activas y previas. La compra histórica mantiene su ID durable, su binding y referencias en las colas. Establecer un CRYPTO_ROTATION_ID único. En minutos 05, 20, 35 y 50 de cada hora el cron recifra tokens y crea alias por lotes de hasta dos filas. Consultar key_migrations para observar progreso. Evitar rollouts con dos escritores de distinta configuración y ejecutar con el cron efectivo de la versión nueva.
3. **Retirada**. Confirmar que ambos cursores están completos y comprobar alias, formatos de ciphertext e historial retenido. Conservar HMAC previo mientras existan tombstones históricos sin token con posibilidad de consulta y mientras haya códigos de review emitidos con esa clave, o expirar/reemitir esos códigos. Conservar AES previo mientras existan filas que lo requieran o se necesite restaurar un backup previo. Mantener RECOVERY_CODE_KEY estable para la ventana de reintentos de siete días. Si se cambia durante esa ventana, pedir rotación desde una clave autorizada cuando haga falta recuperar el código de salida.
4. **ES256**. Publicar un AAB que fije el JWK público nuevo y previo por issuer/entorno/kid. Validar ambos con fixtures Kotlin. Tras confirmar adopción, cambiar el signer y retirar el anterior cuando hayan pasado 72 horas más el margen permitido de reloj. Los clientes antiguos que desconocen el kid nuevo necesitan actualización.

## Incidente criptográfico

Contener emisión comercial y limitar acceso administrativo. Rotar la credencial expuesta y validar operaciones y entornos. Si se compromete AES, evaluar qué tokens pudieron quedar expuestos y conservar la evidencia necesaria según operación y retención. Si se compromete HMAC, mantener las comprobaciones de vínculo durante el reindexado y planear retiro de códigos de revisión afectados. Si se compromete RECOVERY_CODE_KEY, revocar códigos vigentes, pausar recuperación y emitir nuevos códigos desde claves autorizadas. Si se compromete el signer, retirar su kid del trust set del cliente y distribuir actualización. Un dispositivo offline que todavía confíe en esa clave no recibe revocación instantánea. No extender expiraciones para compensar una rotación.

## Presupuesto aproximado y verificación

| Operación con nonce ya emitido | Calls D1 aproximadas | Google |
| --- | --- | --- |
| Challenge | 2 | 0 |
| Registro inicial | 4–5 | 1 decode Standard, más OAuth en frío |
| Registro / activación de review | 4–7 cada uno | 0 |
| Prepare, list, pair, cambio de código o revocación | 5–8 cada uno | 0 para list, 1 decode para mutaciones |
| Verify con acknowledgment inmediato | 15–25 | 1 decode, 1–3 consultas/ack de Play antes de retries |
| Restore con emparejamiento o código | 19–29 | 1 decode, 1–3 consultas/ack de Play antes de retries |
| Refresh con una compra candidata | 15–23 | 1 consulta Play antes de retries. Hasta dos candidatos en fallback |
| Cron con un ack y un RTDN | 20–39 | Hasta 6 consultas/ack de Play antes de retries |
| Evento RTDN entrante | 1 | JWKS en frío o rotación. 0 consultas Play inline |

Estimación por lectura estática para rutas típicas y rutas con linaje. Excluye CPU, OAuth en frío, reintentos, costo de índice y mantenimiento de 15 minutos. Un batch cuenta como una llamada para el límite de invocación. Medir CPU real, subrequests, D1 rows_read y rows_written, cuotas de Google, edad de cola y tasas de error antes de un lanzamiento. Separar rate limit comercial en el edge, proteger los endpoints públicos y reservar capacidad de D1 para acknowledgment y RTDN. Configurar alertas de gasto y cuota antes de evaluar Paid. Los costos potenciales incluyen Worker, D1 por uso y Pub/Sub según el plan, región y volumen. No se contrató ningún recurso.

Workers Free publica 10 ms CPU HTTP y cron, 100.000 requests HTTP/día, 50 subrequests externos, cinco crons por cuenta y 15 minutos de tiempo total por invocación programada. D1 Free publica 50 consultas por invocación, cinco millones de filas leídas y 100.000 escritas al día, 500 MB por base y 5 GB por cuenta. Al agotarse D1 rechaza operaciones hasta medianoche UTC. Play Integrity publica cuotas diarias iniciales de 10.000 de token requests y 10.000 de decodificaciones. La carga real de Play y el AAB con license testers quedan pendientes de una ejecución autorizada.

[Límites de Workers](https://developers.cloudflare.com/workers/platform/limits/) · [D1 límites](https://developers.cloudflare.com/d1/platform/limits/) · [D1 precios](https://developers.cloudflare.com/d1/platform/pricing/) · [Cron Triggers](https://developers.cloudflare.com/workers/configuration/cron-triggers/) · [Cuotas Integrity](https://developer.android.com/google/play/integrity/setup)
