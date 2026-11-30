# Integración Gestiora KMP y Android

El Worker implementa el contrato comercial y de revisión. Android aún tiene PurchaseVerification, PurchaseProof(productId, token), resultados Verified/Rejected/Unavailable y PremiumEntitlement(source, validForMillis), con el verificador de producción pendiente. No se modificó el cliente en esta fase.

## Inscripción y prueba criptográfica

Generar P-256 en Android Keystore con clave privada no exportable. Derivar installationId aplicando SHA-256 y base64url sin padding a un JWK público RFC 7638 UTF-8 y sin espacios, con orden exacto `{"crv":"P-256","kty":"EC","x":"...","y":"..."}`. Pedir un challenge y firmar los bytes definitivos con SHA256withECDSA, convirtiendo DER a P1363 de 64 bytes.

```text
GESTIORA-PROOF-V1
POST
/ruta/exacta
<installationId>
<nonce>
<base64url(SHA-256(raw request body))>
```

Usar LF sin LF final. Enviar X-Gestiora-Installation, X-Gestiora-Nonce y X-Gestiora-Signature en base64url sin padding. Usar X-Gestiora-Integrity en rutas sensibles. El [formato con fixture Kotlin](PLAY_INTEGRITY.md) detalla cómo obtener el segundo hash y el token. Cada reintento requiere challenge, prueba y token frescos.

## Checkout, recuperación y acceso

- Preparar el titular con `prepare` antes de iniciar la compra. Pasar el binding que devuelve a BillingFlowParams.Builder.setObfuscatedAccountId. En una instalación nueva, ofrecer Restaurar primero y consultar queryPurchasesAsync antes de preparar checkout si la persona quiere recuperar su compra.
- Adaptar PurchaseVerification al backend. Cuando Android entre en esta integración, quitar acknowledgePurchase local. El Worker persistirá compra y job y hará el primer intento de acknowledgment inmediatamente.
- Implementar emparejamiento y recuperación mediante código, listado, transferencia y revocación. Los reintentos de una mutación deben conservar operationId y body exacto. Mostrar claramente el código de reemplazo. [Recuperación Premium](PREMIUM_RECOVERY.md).
- Consultar refresh al volver online y cuando el grant se aproxime a su expiración, usando backoff ante indisponibilidad. Una denegación confirmada termina el acceso del dispositivo. Una indisponibilidad transitoria permite seguir usando un JWS vigente. Distinguir una compra pendiente de una compra confirmada y dejar que Play informe la expiración efectiva.

## Validación offline

Verificar ES256 con una clave pública fijada para issuer, kid y ambiente. Validar audiencia, producto, origen, versión, test, scopes, thumbprint de la clave local, jti, iat y exp. Verificar que el envelope coincida con exp. Guardar el JWS, el thumbprint y la referencia de tiempo fuera del backup clínico. Calcular el tiempo restante con el par de tiempo de servidor corroborado y elapsedRealtime al verificar. Si el monotónico retrocede por reinicio, si el reloj avanza o retrocede en forma incompatible o si la referencia se pierde, volver a consultar antes de extender acceso. Mantener intactos los registros clínicos al vencer Premium.

La app debe aceptar AuthorizedReview en productionRelease exclusivamente desde el contrato de review, con su propia ruta de UI y las mismas validaciones criptográficas. El modo normal de producción no confía en firmas sandbox. Validar el AAB del track interno con configuración QA segregada. iOS queda fuera de este contrato Play.

## Google Play Console App access

Usar una vez integrada y verificada la UI en productionRelease. Sustituir el placeholder por el código real directamente en Play Console.

> Open Gestiora and complete the initial setup. Go to Settings, select Reviewer access and enter the review access code below. Tap Activate, then open Premium to inspect the paid features. Reviewer access is free, requires no Gestiora account and can be activated again on another review device during the review period. An internet connection is required for activation. Review access code: [provide active code].
