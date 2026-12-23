# Gestiora API

- Usa TypeScript estricto, Hono y APIs compatibles con Cloudflare Workers.
- Mantén el dominio independiente de Hono, D1 y Google. Inyecta adapters en el punto de composición.
- Valida entradas y respuestas externas antes de tomar decisiones de autorización.
- Mantén datos clínicos, credenciales y purchase tokens sin cifrar fuera de almacenamiento y logs.
- Usa migraciones D1 explícitas y consultas parametrizadas. Los efectos externos requieren estado durable previo.
- Ejecuta typecheck, lint y pruebas con fixtures. Cualquier despliegue o activación de cobros requiere autorización explícita.

- Gestiora sigue siendo local-first y sin cuenta obligatoria. El titular Premium se crea en prepare y carece de datos clínicos.
- Integrity, firma de instalación y estado de compra son evidencias independientes. Recuperar o transferir siempre requiere una autorización separada del purchase token.
- Mantén las migraciones aditivas, los efectos comerciales con jobs durables, y el ack bajo responsabilidad del Worker al integrar Kotlin.
- Conserva los perfiles versionados en BILLING_MODE=disabled y prueba con fixtures. Mantén contrato, OpenAPI y documentación Kotlin en sincronía.
