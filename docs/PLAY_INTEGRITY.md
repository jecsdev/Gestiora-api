# Play Integrity en el servidor

El Worker usa Standard Integrity Requests. Valida el veredicto decodificado por Google, el package de la solicitud y del binario, la frescura, el requestHash, el certificado de Play App Signing, la versión mínima, PLAY_RECOGNIZED y LICENSED. MEETS_DEVICE_INTEGRITY se puede exigir por ambiente y viene relajado en los perfiles entregados. MEETS_STRONG_INTEGRITY queda fuera de la política base. LICENSED refleja la licencia de la app. La autorización de una compra requiere además la validación de Billing y de la identidad Premium.

## Configuración

Vincular un proyecto de Google Cloud por ambiente en Protected with Play, habilitar Play Integrity API y crear una service account en el proyecto vinculado. Poner su JSON en el Secret PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON. El scope es https://www.googleapis.com/auth/playintegrity. Configurar en Android el número del mismo proyecto. Mantener credenciales, proyectos, D1 y signer separados entre producción y sandbox.

Configurar PLAY_INTEGRITY_CERTIFICATES como lista separada por comas de SHA-256 del certificado de firma de Play en base64url sin padding. Usar la clave de firma de Play, que puede diferir de la de subida. Para rotar el certificado permitir ambos digests durante la transición. PLAY_INTEGRITY_MIN_VERSION, PLAY_INTEGRITY_REQUIRE_DEVICE y PLAY_INTEGRITY_MAX_AGE_SECONDS se configuran por ambiente. Los defaults son 1, false y 90 segundos. El Worker tolera 30 segundos de adelanto en el reloj de Google.

[Standard Integrity Requests](https://developer.android.com/google/play/integrity/standard) · [Configuración y cuotas](https://developer.android.com/google/play/integrity/setup) · [Veredictos](https://developer.android.com/google/play/integrity/verdicts)

## Formato interoperable

Construir el JSON definitivo y calcular el SHA-256 de los bytes UTF-8 exactos del body. Aplicar base64url sin padding. Concatenar estas siete líneas UTF-8 con LF, sin LF final, y aplicar SHA-256 y base64url sin padding otra vez.

```text
GESTIORA-INTEGRITY-V1
com.jecsdev.gestiora
POST
/ruta/exacta
<installationId>
<nonce>
<base64url(SHA-256(raw request body))>
```

Enviar el token obtenido con ese requestHash en X-Gestiora-Integrity. El header evita la dependencia circular de incluir el token en el body que se hashea. La firma P-256 mantiene su propio dominio GESTIORA-PROOF-V1. El Worker consume el nonce de dos minutos antes de llamar a Google. Cada reintento necesita nonce, firma y token nuevos. Google también limita reutilizaciones del token de Integrity.

Fixture compartido con Vitest y para Kotlin. Body exacto `{"v":1,"action":"prepare"}`, ruta `/v1/premium/devices`, installationId de 43 caracteres A y nonce de 32 caracteres B.

```text
Ua2ULVj6Z6DG-K2_8yI8HPvuV1UCaYDEA_vNzB68BB4
```

```kotlin
fun hash(bytes: ByteArray): String = java.util.Base64.getUrlEncoder()
    .withoutPadding()
    .encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(bytes))

val body = """{"v":1,"action":"prepare"}""".toByteArray(Charsets.UTF_8)
val requestHash = hash(listOf(
    "GESTIORA-INTEGRITY-V1", "com.jecsdev.gestiora", "POST",
    "/v1/premium/devices", "A".repeat(43), "B".repeat(32), hash(body)
).joinToString("\n").toByteArray(Charsets.UTF_8))
check(requestHash == "Ua2ULVj6Z6DG-K2_8yI8HPvuV1UCaYDEA_vNzB68BB4")
```

El ejemplo usa java.util.Base64. Usar un encoder compatible con el minSdk o la API equivalente de Kotlin con la misma salida.

## Frecuencia y fallos

Requerir veredicto al registrar para Premium, preparar checkout, verificar la compra, restaurar, emparejar, transferir, revocar y cambiar el código. El listado y refresh usan firma de instalación. El refresh solo emite cuando se mantiene autorización comercial y Play confirma vigencia. Los flujos clínicos, bibliotecas, uso offline y acceso de revisión no dependen de Integrity. El registro de revisión tampoco habilita una operación comercial sin Integrity.

Google publica 10.000 preparaciones/solicitudes según su métrica y 10.000 decodificaciones diarias por defecto. Preparar y reutilizar el proveedor Standard Android, generar un token por operación y pedir refresh según la ventana del grant, no en cada pantalla. El Worker cachea el access token OAuth por aislado y usa timeout configurable. Un 403 indica que falta la evidencia o fue rechazada. Un timeout, cuota, OAuth fallido o payload inesperado devuelve 503. No reenviar el mismo token Standard a Google ante/tras un timeout. Validación real con dispositivos y AAB queda pendiente.
