# Gestiora Premium · Producción con cobros desactivados

El usuario autorizó sustituir mantenimiento por la API completa. Cloudflare dirige el 100 % del tráfico a la versión 4ed349b4-d8e0-4c25-9c32-8a6ce19a7bbb. El despliegue incluyó el dominio existente y el cron de cada minuto. BILLING_MODE=disabled. Sin cambios en staging, Android, RTDN ni Google Play durante el despliegue.

- Pasaron typecheck, lint, 78 pruebas y el dry-run del perfil generado. Las cinco variables públicas coinciden con Cloudflare. Se verificaron los siete secretos por nombre y tipo. No se leyeron valores secretos.
- GET /health devolvió 200 ok. POST vacío a /v1/premium/devices devolvió 503 billing_disabled. POST sin autenticación a /v1/billing/google/notifications devolvió 401 push_unauthorized. D1 sin migraciones pendientes, compras, acknowledgments ni notificaciones. No se probó una ejecución del cron ni la autenticación con Google.
- Para revertir con autorización, comprobar que la versión de mantenimiento 293501c4-ece8-4b04-ae36-dce54dc84de5 conserva los bindings. Revisar y retirar el cron por separado al volver a mantenimiento, que carece de scheduled. Comprobar /health y el bloqueo de rutas. Evitar redesplegar el TOML inicial.
- El usuario confirmó la restauración de la política de creación de claves. El diagnóstico IAM mostró permisos concedidos para actAs y getOpenIdToken, con resultado global Unknown. La prueba posterior confirmó la entrega OIDC sin añadir roles. La clave pública de producción se incorporó al perfil local Android y se verificó la generación de BuildConfig con remote=false y checkout=false.

## Pub/Sub verificado el 19 de diciembre de 2026 UTC

La suscripción gestiora-rtdn-push quedó activa con OIDC. Se verificaron la identidad, la audiencia, el endpoint y la configuración de entrega de [PRODUCTION.md](PRODUCTION.md). Sin cambios de IAM ni de enrutamiento en Google Play.

- A las 01:48:40 UTC el Worker rechazó un POST sin autenticación con HTTP 401 push_unauthorized.
- Se publicó una única testNotification sintética desde el tema gestiora-rtdn para com.jecsdev.gestiora. A las 01:48:56 UTC el Worker respondió HTTP 204 en /v1/billing/google/notifications.
- Después de la entrega, Premium devolvió HTTP 503 billing_disabled. D1 registró cero compras, confirmaciones y notificaciones. Falta probar el origen Google Play y el ciclo de compra real con autorización.

## Actualización del 17 de diciembre de 2026

- Con aprobación del usuario se vinculó Gestiora production (313495979223) a Play Integrity aceptando [los términos](https://developer.android.com/google/play/integrity/terms). Se verificaron ambas filas, incluida Gestiora staging (523753653735). Play Console muestra gestiora-publisher@gestiora-production.iam.gserviceaccount.com Active solo para com.jecsdev.gestiora. Se seleccionaron View financial data y Manage orders and subscriptions. Play incluyó lectura de información y calidad de la app. Sin permisos de administración ni de cuenta global.
- En Monetization setup, RTDN está apagado y el campo de topic predeterminado está deshabilitado. Existe una opción de [ruta separada para compras de prueba](https://developer.android.com/google/play/billing/getting-ready). No activar hasta preparar los destinos y autorizar el tráfico.
- IAM confirmó la actualización y se verificó google-play-developer-notifications@system.gserviceaccount.com como Pub/Sub Publisher únicamente en projects/gestiora-production/topics/gestiora-rtdn. El 17 de diciembre aún no había suscripciones. No se probó la entrega ni se verificaron llamadas autenticadas a Google Play. El agente de Pub/Sub ya tiene Cloud Pub/Sub Service Agent a nivel de proyecto. Comprobar iam.serviceAccounts.getOpenIdToken efectivo antes de conceder permisos adicionales. La prueba OIDC se completó después.
- La plantilla y el generador locales conservan el dominio existente como única ruta de producción. El endpoint /health sigue en mantenimiento con HTTP 200. Pasaron typecheck, lint, dry-run y 72 pruebas locales. Se repitió la suite fuera del sandbox por EPERM en el registro local de Miniflare.
- En el gestiora.properties local ignorado se añadieron projectNumber=313495979223, issuer=https://api.gestiora.jecsdev.com y audience=com.jecsdev.gestiora para producción. Se verificó generateProductionReleaseBuildConfig con remote=false y checkout=false. En esa fecha faltaba publicKeys, incorporada posteriormente.



## Límites para la siguiente sesión

- El usuario se encarga de los JSON de credenciales y los secretos. No pedir sus valores en el chat, generarlos, descargarlos, guardarlos, imprimirlos ni copiarlos de sandbox. Verificar solo nombres y metadatos.
- La autorización cubrió el despliegue completo con cobros desactivados. Pedir aprobación explícita para nuevos despliegues, activar RTDN reales, habilitar checkout o cobros, publicar, generar costos, hacer commit o push. No tocar staging para preparar producción.
- Leer AGENTS.md y consultar con Atlas antes de cambios significativos de infraestructura, permisos o pagos. Atlas revisó la preparación inicial. Seguir [PRODUCTION.md](PRODUCTION.md) para los 12 bindings y [DEPLOYMENT.md](DEPLOYMENT.md) para operación.

## Punto de partida local

- Backend en $HOME/Downloads/Gestiora api/gestiora-api, rama main. La preparación de producción parte de 11b04a6. Revisar git status -sb y git diff, incluidos los archivos nuevos.
- Cambios en wrangler.jsonc, package.json, scripts/prepare-production.ts, worker-configuration.d.ts, .github/workflows/ci.yml, .gitignore, src/maintenance.ts, tests/maintenance.test.ts, tests/production.test.ts y documentación. No incluir los archivos preexistentes docs/Gestiora_backend_integration.md ni docs/PREMIUM_BILLING_INTEGRATION.
- Android en $HOME/StudioProjects/Gestiora, rama fix/play_integrity limpia. La carpeta AndroidStudioProjects/Gestiora no es el checkout. Solo se modificó la configuración local ignorada de Android.
- Validaciones de la preparación inicial con typecheck, lint, 72/72 pruebas locales y empaquetados en seco de mantenimiento y producción con datos sintéticos. Sin CI remota para estos cambios. Con Node 24 se puede repetir npm run typecheck, npm run lint, npm test y npm run check:production. Las pruebas locales no cubren permisos reales.

## Cloudflare

| Recurso | Estado tras el despliegue |
| --- | --- |
| Worker gestiora-api-production | src/index.ts, APP_ENV=production, BILLING_MODE=disabled, cron cada minuto |
| D1 gestiora-api-production | 3b2f69b9-6c71-4561-a5a0-994010b006d3, ENAM, migraciones 0001–0003 aplicadas, sin compras ni instalaciones en la comprobación inicial |
| Dominio | https://api.gestiora.jecsdev.com vinculado. La API completa responde 200 ok en /health sin consultar D1. |
| D1 gestiora-api-sandbox | 0e9fc93a-545c-4444-91cb-671749dc2683, separada de producción |

El perfil temporal .wrangler/maintenance.toml queda fuera de Git. Las plantillas versionadas tienen UUID de marcador y billing desactivado. El sandbox remoto operaba en license_test. No ejecutar un deploy genérico ni reutilizar una salida anterior. npm run prepare:production consulta D1 y genera un perfil local ignorado sin secretos. La plantilla y el generador ya incluyen el dominio. Antes del despliegue autorizado, verificar la ruta en el perfil generado y revisar el cron de cada minuto. Evitar redesplegar mantenimiento después de cargar secretos.

## Google Cloud

Proyecto [gestiora-production](https://console.cloud.google.com/home/dashboard?project=gestiora-production), organización Jecsdev, número 313495979223. Se verificaron las APIs androidpublisher.googleapis.com, playintegrity.googleapis.com y pubsub.googleapis.com. Se crearon tres cuentas habilitadas sin claves ni roles de proyecto asignados durante la preparación.

- gestiora-publisher@gestiora-production.iam.gserviceaccount.com para Google Play Developer API.
- gestiora-integrity@gestiora-production.iam.gserviceaccount.com para Play Integrity.
- gestiora-rtdn-push@gestiora-production.iam.gserviceaccount.com para push OIDC.

Topic projects/gestiora-production/topics/gestiora-rtdn con suscripción activa gestiora-rtdn-push. No se vinculó facturación. Los permisos de Play y del topic se verificaron el 17 de diciembre. Revalidar el estado remoto antes de cambiar permisos.

## Orden recomendado para continuar

1. Con aprobación, validar registro e Integrity con un AAB de Play en canal privado, acceso remoto habilitado y checkout desactivado. Revisar MIN_VERSION y overrides. El usuario firma el AAB.
2. Con autorización, validar por separado el envío desde Play Console y su enrutamiento. Con disabled los eventos con token reciben 503 billing_disabled. Coordinar el cambio de RTDN y el modo comercial antes de enviar tráfico real. El backend productivo rechaza license_test. Solo con aprobación comercial explícita probar una compra real con cuenta fuera de license testing en canal cerrado. Validar ack, entitlement, restauración, renovación, cancelación y RTDN antes de publicar.

## Incidente previo en sandbox

El fallo OAuth por redirect error en workerd se corrigió bloqueando redirecciones manualmente (8fbac83). Los diagnósticos de sandbox se subieron a main en 11b04a6. Otro intento llegó a OAuth y decode 200, pero el veredicto certificate produjo 403. El usuario actualizó PLAY_INTEGRITY_CERTIFICATES con tres huellas de firma de Play en base64url sin padding separadas por comas. Se observaron registro y prepare 200 y coincidencias 3/3/3. El usuario confirmó el bottom sheet y la compra de prueba en Samsung con licenseTestRelease v5. No se verificaron independientemente ack, renovaciones, recuperación ni RTDN. La prueba de sandbox no valida producción.
