# Gestiora API

Worker de monetización de Gestiora para Android. Hono recibe HTTP, el dominio decide acceso a partir de Play y D1 conserva la cola de reconocimiento, reconciliación y autorizaciones. Los registros de embarazo se mantienen fuera de la API.

## Desarrollo local

Usa Node 24 para las herramientas. Ejecuta `npm ci`, copia `.dev.vars.example` a `.dev.vars` y completa las claves locales sintéticas. [Despliegue y configuración](docs/DEPLOYMENT.md).

```sh
npx wrangler d1 migrations apply DB --local
npm run dev
npm run typecheck
npm run lint
npm test
```

`GET /health` comprueba que el Worker responde. Vitest utiliza un D1 efímero con Wrangler y respuestas de Google simuladas. El checkout y los cobros permanecen deshabilitados en la configuración incluida.

- [Contrato HTTP](docs/API_CONTRACT.md) y [OpenAPI](docs/openapi.yaml)
- [Modelo de seguridad](docs/SECURITY_MODEL.md)
- [Integración Android y KMP](docs/ANDROID_INTEGRATION.md)
- [Operación y despliegue](docs/DEPLOYMENT.md)

## Fase 2

- [Play Integrity, configuración y fixture Kotlin](docs/PLAY_INTEGRITY.md)
- [Identidad Premium y recuperación](docs/PREMIUM_RECOVERY.md)

La identidad Premium se prepara bajo demanda. Los dispositivos usan claves independientes y la recuperación requiere una autorización del titular además del purchase token. Los cambios KMP, la validación con Play y las métricas reales de Cloudflare quedan pendientes. Los perfiles versionados conservan BILLING_MODE=disabled.
