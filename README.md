# OryonX — Plataforma Oficial & Carnet Digital (Cloudflare Workers + D1)

## Estructura de la carpeta `oryonx/`
- `index.html`: Aplicación principal con sincronización global entre dispositivos, carnet digital sin QR (frente y reverso nítido sin letras traspasadas), consola privada del Owner con SHA-256 y exclusividad en línea.
- `assets/`: Coloca aquí tus 4 archivos oficiales:
  - `assets/carnet-referencia.png`
  - `assets/logo-3d.png`
  - `assets/logo-lineal.png`
  - `assets/favicon.png`
- `worker/wrangler.toml`: Configuración del Worker `oryonx-api` y base de datos `oryonx_db`.
- `worker/schema.sql`: Tablas de D1 (`system_config`, `users`, `platforms`, `announcements`, `announcement_comments`, `ideas`, `notifications`).
- `worker/src/index.js`: API completa para sincronizar usuarios, clave global del Owner, bloqueo de sesión activa, plataformas, anuncios e ideas entre todos los dispositivos.

## Pasos rápidos para desplegar el Worker y D1
1. Entra en `worker/` y ejecuta:
   ```bash
   npx wrangler d1 create oryonx_db
   ```
2. Copia el `database_id` generado dentro de `worker/wrangler.toml`.
3. Aplica las tablas en remoto:
   ```bash
   npx wrangler d1 execute oryonx_db --remote --file=./schema.sql
   ```
4. Despliega el Worker:
   ```bash
   npx wrangler deploy
   ```
5. Copia la URL de tu Worker (`https://oryonx-api.tu-subdominio.workers.dev`) en la constante `CLOUDFLARE_API_URL` al inicio del `<script>` en `index.html`.
