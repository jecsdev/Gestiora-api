# Premium en producción

El perfil production comparte código, cron, migraciones y política inicial de Integrity con sandbox (staging). El Worker y D1 se llaman gestiora-api-production. El binding DB es local a cada Worker. Los perfiles versionados mantienen BILLING_MODE=disabled incluso si el sandbox remoto usa license_test. No redesplegar sandbox desde la plantilla para preparar producción.

## Comprobar sin desplegar

1. Con Node 24 y dependencias instaladas ejecutar `npm run check:production`. CI repite este empaquetado local. El UUID nulo es un marcador. El dry-run no comprueba permisos, secretos ni conectividad.
2. `npm run prepare:production` consulta exclusivamente `wrangler d1 list --json` en la cuenta activa. Requiere lectura D1. Exige encontrar gestiora-api-sandbox y gestiora-api-production con UUID válidos y distintos. Si falta una, detenerse. No usar una salida antigua de una ejecución anterior.
3. Cuando ambas existan, el comando genera `.wrangler/production.json` ignorado por Git con un único Worker, sin valores secretos, con el dominio existente api.gestiora.jecsdev.com y sin herencia de variables de sandbox. Validar con `npx wrangler deploy --config .wrangler/production.json --minify --dry-run`. Es un perfil plano, sin --env. No usar npm run deploy genérico.
4. `npm test` usa datos sintéticos. El endpoint /health solo prueba disponibilidad HTTP. Para demostrar configuración efectiva comprobar también challenge, registro e Integrity con el AAB de Play tras aprobar el despliegue.

## API completa desplegada

El Worker gestiora-api-production usa src/index.ts en api.gestiora.jecsdev.com con BILLING_MODE=disabled y cron cada minuto. D1 gestiora-api-production en ENAM tiene aplicadas 0001 a 0003. La versión activa al desplegar y el procedimiento de reversión están en el [handoff](HANDOFF_PREMIUM_2026-12-16.md).

Antes de otro despliegue, verificar los nombres y tipos de los siete secretos en Cloudflare sin exportar sus valores. Comparar las cinco variables públicas con la plantilla. Confirmar la D1, la ruta y el cron. Cada despliegue y la activación comercial requieren autorizaciones separadas.

## Referencia de aprovisionamiento inicial

- En la cuenta correcta, crear D1 gestiora-api-production vacía (D1 Write), volver a preparar y comprobar el perfil. Aplicar 0001, 0002 y 0003 con Wrangler D1 migrations apply sobre DB, --remote y --config .wrangler/production.json solo tras verificar su UUID. Confirmar con migrations list. Nunca copiar filas ni tokens de staging.
- Para crear el Worker se requiere Workers Scripts Write. Usar los secretos ya introducidos en el panel de Cloudflare y confirmar que el despliegue los conserva. Sin --keep-vars. No usar secret put para preparar en seco, crea versiones y puede desplegarlas. Comprobar los siete nombres con secret list y las cinco variables públicas en la versión activa del Worker. Revisar el cron de un minuto y los logs sin diagnósticos de sandbox.
- El perfil desactiva workers.dev y URLs de vista previa. Confirmar que api.gestiora.jecsdev.com sigue vinculado a gestiora-api-production en la zona jecsdev.com. Detenerse ante un conflicto de dominio. Verificar DNS y TLS. No cambiar registros existentes a ciegas.
- Mantener el modo disabled. La activación comercial, la entrega de RTDN reales y el checkout Android requieren aprobación aparte. Con disabled, las notificaciones con token reciben 503 billing_disabled. Revisar el topic actual del paquete compartido antes de cambiarlo y evitar interrumpir staging.

## Doce bindings de producción

En wrangler.jsonc, env.production.vars define ENTITLEMENT_ISSUER, ENTITLEMENT_KID y las tres variables PUBSUB junto a las opciones operativas. El generador valida esos cinco valores y exige exactamente siete nombres en env.production.secrets.required. La suscripción se administra en Google Cloud por separado. Crear valores independientes. Nunca copiar .dev.vars ni exportar credenciales de sandbox. Los certificados públicos de la misma app pueden coincidir tras verificarlos.

| Binding | Ajuste |
| --- | --- |
| ENTITLEMENT_ISSUER, ENTITLEMENT_KID | Variables públicas https://api.gestiora.jecsdev.com y gestiora-prod-v1. |
| ENTITLEMENT_PRIVATE_JWK | Secreto con la clave privada ES256 P-256 en JWK serializado. |
| PURCHASE_ENCRYPTION_KEY, IDENTIFIER_HMAC_KEY, RECOVERY_CODE_KEY | Generar por separado 32 bytes aleatorios por clave en base64url sin padding. Conservarlos en el almacén seguro. |
| GOOGLE_PLAY_SERVICE_ACCOUNT_JSON | Habilitar Google Play Android Developer API. Invitar la cuenta productiva en Play Console para com.jecsdev.gestiora con “View financial data, orders, and cancellation survey responses” y “Manage orders and subscriptions”. |
| PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON, PLAY_INTEGRITY_CERTIFICATES | Vincular el proyecto productivo en Play Console y habilitar Play Integrity API. Usar una cuenta de ese proyecto. Verificar en App signing todas las huellas SHA-256 aplicables (en la prueba fueron tres), convertir cada una a base64url sin padding y unir con comas sin espacios. Excluir la Upload key. Revisar MIN_VERSION antes del lanzamiento. |
| PUBSUB_PUSH_EMAIL, PUBSUB_PUSH_AUDIENCE, PUBSUB_SUBSCRIPTION | Cuenta dedicada de push OIDC, audiencia exacta https://api.gestiora.jecsdev.com/v1/billing/google/notifications y nombre completo projects/gestiora-production/subscriptions/gestiora-rtdn-push de producción. |

En el topic RTDN conceder roles/pubsub.publisher a google-play-developer-notifications@system.gserviceaccount.com. El operador de la suscripción necesita iam.serviceAccounts.actAs sobre la cuenta push. Verificar que service-PROJECT_NUMBER@gcp-sa-pubsub.iam.gserviceaccount.com puede emitir tokens con roles/iam.serviceAccountTokenCreator sobre esa cuenta. Probar testNotification y verificar autenticación antes de habilitar tráfico comercial.

## Entrega autenticada de Pub/Sub

El tema gestiora-rtdn entrega a gestiora-rtdn-push en gestiora-production. El endpoint coincide con PUBSUB_PUSH_AUDIENCE. Usar la cuenta gestiora-rtdn-push@gestiora-production.iam.gserviceaccount.com y mantener la envoltura de Pub/Sub. La suscripción no caduca. Retención de siete días, plazo de confirmación de 30 segundos y reintentos exponenciales entre 10 y 600 segundos.

Para repetir la prueba autorizada, publicar una sola vez en el tema el mensaje siguiente como texto sin atributos. Comprobar HTTP 204 en la ruta del Worker y HTTP 401 al omitir autenticación. Evitar capturar cabeceras o cuerpos en logs. El envío desde el tema comprueba el tramo Pub/Sub → Worker. La publicación desde Google Play se valida por separado.

```json
{"version":"1.0","packageName":"com.jecsdev.gestiora","testNotification":{"version":"1.0"}}
```

## Android

En gestiora.properties usar el prefijo gestiora.production. Fijar origin e issuer al origen HTTPS anterior, audience a com.jecsdev.gestiora y projectNumber al número del proyecto de Integrity productivo. publicKeys es un mapa JSON por kid con solo kty, crv, x e y de la clave pública. Mantener remote=false y checkout=false mientras se prepara. Verificar overrides de Gradle antes de firmar productionRelease. Nunca colocar el JWK privado en el cliente.

[Secretos de Workers](https://developers.cloudflare.com/workers/configuration/secrets/) · [Google Play Developer API](https://developers.google.com/android-publisher/getting_started) · [RTDN](https://developer.android.com/google/play/billing/getting-ready) · [Push OIDC](https://docs.cloud.google.com/pubsub/docs/authenticate-push-subscriptions) · [Operación y rotación](DEPLOYMENT.md)
