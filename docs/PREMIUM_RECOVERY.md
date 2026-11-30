# Titular Premium y recuperación

La identidad seudónima se prepara solo al solicitar checkout. El ID y binding nuevos se generan con CSPRNG. Los bindings previamente registrados para compras existentes se conservan al migrar. Cada clave P-256 identifica un dispositivo lógico. El esquema conserva la instalación original como ancla inmutable de compras históricas y usa una relación separada de dispositivos autorizados. El titular no contiene identidad civil ni datos clínicos. El límite inicial configurable es tres dispositivos activos.

## Emparejar

La instalación nueva se registra y muestra su installationId, por ejemplo en un QR. El titular inicia `pair` desde un dispositivo autorizado y confirma visualmente a qué dispositivo está dando acceso. El servidor recibe el target en el body firmado, verifica Integrity y emite un challenge vinculado al target, utilizable una vez durante cinco minutos. El dispositivo nuevo consulta sus compras en Play Billing y llama a `restore` con el challenge y el token que Play devuelve. La API consulta Play, exige que la compra corresponda al titular y valida de nuevo el challenge y la autorización del emisor en D1.

## Código de recuperación

Un dispositivo autorizado llama a `rotate_code` y muestra el código una sola vez en la UI. El servidor usa HMAC-SHA256 con una clave independiente de 256 bits generada por CSPRNG para producir un código de 32 bytes de salida. Ligarlo a la instalación, la operación y el fingerprint permite repetir la respuesta. D1 guarda solo el digest SHA-256 del código. El secreto operativo permanece en Workers Secrets. `revoke_code` retira el código vigente.

En una instalación nueva, consultar Play Billing y llamar a `restore` con el código y el purchase token. Una transacción compara el código vigente, incorpora la clave y sustituye el digest con el nuevo código. La app debe mostrar y guardar el reemplazo. El backend aplica límites por IP, clave y restauración. El código se debe guardar en un gestor o ubicación elegida por el comprador, separado de las credenciales de red y del backup clínico.

## Dispositivos, transferencias y reintentos

`list` muestra claves activas para que Android permita elegir cuál revocar. `revoke_device` impide futuras emisiones para el dispositivo. Una restauración puede incluir replaceInstallation para liberar un slot, con revocación y alta en la misma transacción. Un grant que ya está offline puede sobrevivir hasta su exp firmado. El dispositivo desconectado conserva sus registros clínicos.

Generar operationId aleatorio de 24 bytes en base64url. Guardar temporalmente el body exacto fuera del backup clínico hasta confirmar la recuperación. Si se pierde la respuesta, repetir los mismos bytes y operationId con nonce, firma y token de Integrity nuevos. El recibo en D1 permite reintentar durante la retención de siete días mientras la clave siga autorizada y el código de salida siga vigente. Un reintento firmado nunca consume el código otra vez. Si cambió el estado entre intentos, puede volver 403/409. Recuperar el estado con list/refresh y rotar el código desde un dispositivo autorizado cuando sea necesario.

En instalaciones nuevas, mostrar Restaurar antes de preparar una compra. Una clave que ya pertenece a otro titular no se fusiona automáticamente. Si se pierden todos los dispositivos autorizados y el código, no hay recuperación automática. Play Integrity, un token, una captura o el identificador de una orden no sustituyen la autorización independiente. No existe bypass de soporte.

## Datos y alcance

D1 recibe tokens comerciales y metadatos de autorización, sin acceso a archivos del dispositivo. Las operaciones transaccionales de identidad y los leases comerciales tienen pruebas contra D1 local. Falta probar reinstalación, reset y dos dispositivos reales con el AAB de Play, incluido un prepago con recarga y código recuperado fuera del dispositivo.
