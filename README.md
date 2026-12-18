# `@don-yeyo/security-kit`

Módulo centralizado de seguridad corporativa para las aplicaciones **Node.js (CommonJS/ESM)**, **Frontend React + MSAL** y **Python (FastAPI)** de Don Yeyo S.A.

> **Repositorio diseñado para distribución pública sin secretos ni datos propietarios.**
> Permite instalarlo directamente desde GitHub con versión fijada en Netlify Functions, servidores Express o entornos locales sin requerir tokens privados en CI/CD.

---

## Instalación

### Backend Node.js (`server/package.json`)
Fijando el tag de release (recomendado):
```bash
npm install github:don-yeyo/dy-security-kit#v1.1.0
```
O manualmente en `server/package.json`:
```json
{
  "dependencies": {
    "@don-yeyo/security-kit": "github:don-yeyo/dy-security-kit#v1.1.0"
  }
}
```

### Frontend React + MSAL (`client/package.json`)
```js
import { createMsalTokenGetter, attachBearerInterceptor } from '@don-yeyo/security-kit/client';
import { LoginScreen } from '@don-yeyo/security-kit/login';
import '@don-yeyo/security-kit/login.css';
```

### Backend Python (`server/requirements.txt`)
```txt
dy-security @ git+https://github.com/don-yeyo/dy-security-kit.git@v1.1.0#subdirectory=python
```

---

## Uso rápido

### 1. Express + Microsoft Entra ID (JWKS RS256) + CORS estricto
```js
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const {
  createEntraAuthMiddleware,
  requireRole,
  createStrictCorsOptions
} = require('@don-yeyo/security-kit');

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet());
app.use(cors(createStrictCorsOptions()));

const requireAuth = createEntraAuthMiddleware({
  // Opcional: resolver rol/permisos en BD usando el email YA verificado por firma JWKS
  resolveUser: async (identity) => {
    return { email: identity.email, name: identity.name, rol: 'editor' };
  }
});

app.get('/api/privado', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

app.post('/api/admin', requireAuth, requireRole('sysadmin', 'admin'), (req, res) => {
  res.json({ ok: true });
});
```

### 2. Frontend React + MSAL (`AuthContext.jsx` / `api.js`)
```js
import axios from 'axios';
import { createMsalTokenGetter, attachBearerInterceptor } from '@don-yeyo/security-kit/client';

const api = axios.create({ baseURL: '/api' });

// En AuthContext (dentro de useEffect cuando MSAL esté listo):
const tokenGetter = createMsalTokenGetter({
  instance,
  accounts,
  loginRequest,
  allowDevBypass: import.meta.env.DEV && import.meta.env.VITE_MOCK_AUTH === 'true'
});
const detach = attachBearerInterceptor(api, tokenGetter);
```

### 2.1. Pantalla de Login Corporativa (`LoginScreen` + `login.css`)
Estándar visual Don Yeyo (idéntico a `dy_control_ingresos_egresos`) con modo claro/oscuro, logo corporativo, botón de Microsoft Entra ID y soporte opcional para Google OAuth:
```jsx
import { LoginScreen } from '@don-yeyo/security-kit/login';
import '@don-yeyo/security-kit/login.css';

export function ProtectedRoute({ children }) {
  const { isAuthenticated, loginMicrosoft, loginGoogle, loading, error } = useAuth();
  const { theme, toggleTheme } = useTheme();

  if (!isAuthenticated) {
    return (
      <LoginScreen
        title={import.meta.env.VITE_APP_TITLE || 'Don Yeyo S.A.'}
        logoSrc="/logo.png"
        theme={theme}
        onToggleTheme={toggleTheme}
        onMicrosoftLogin={loginMicrosoft}
        onGoogleLogin={import.meta.env.VITE_ENABLE_GOOGLE_LOGIN === 'true' ? handleGoogleLogin : undefined}
        loading={loading}
        error={error}
        version={__APP_VERSION__}
      />
    );
  }

  return children;
}
```

### 3. Secretos obligatorios, TLS SMTP y sesiones HS256
```js
const {
  requireEnvSecret,
  getTlsConfig,
  signSessionJwt,
  createSessionAuthMiddleware
} = require('@don-yeyo/security-kit');

const appSecret = requireEnvSecret('APP_SECRET', { minLength: 32 }); // Lanza error si falta
const smtpTls = getTlsConfig({ envVar: 'SMTP_TLS_REJECT_UNAUTHORIZED' }); // Siempre true en prod
const requireSession = createSessionAuthMiddleware({ secretEnv: 'APP_SECRET' });
```

### 4. Python (`dy_security`) — Anti-SSRF, API Key y Entra ID
```python
from dy_security import require_env_secret, verify_api_key, validate_proxy_url, safe_resolve_path

API_KEY = require_env_secret("API_SECRET_KEY", min_length=24)
safe_url = validate_proxy_url(url, allowed_hosts=["donyeyo.sharepoint.com", "graph.microsoft.com"])
local_file = safe_resolve_path(["./scanned_documents"], filename, allowed_extensions=[".pdf", ".png", ".jpg"])
```

---

## Variables de entorno soportadas

Ver [`.env.template`](.env.template) para la lista completa con ejemplos.

| Variable | Uso | Requerida en Producción |
| :--- | :--- | :--- |
| `NODE_ENV` | `development` o `production` | Sí (`production`) |
| `AZURE_AD_TENANT_ID` (o `AZURE_TENANT_ID`) | Tenant de Entra ID para descargar JWKS y validar `tid`/`iss` | Sí (apps Entra ID) |
| `AZURE_AD_CLIENT_ID` (o `AZURE_CLIENT_ID`) | Client ID(s) válidos para validar `aud` (CSV) | Sí (apps Entra ID) |
| `ALLOWED_EMAIL_DOMAIN` | Dominio corporativo obligatorio (default `donyeyo.com.ar`) | Recomendada |
| `AUTHORIZED_EMAILS` | Lista blanca opcional de emails permitidos (CSV) | Opcional |
| `CORS_ALLOWED_ORIGINS` | Orígenes permitidos en CORS sin wildcards (CSV) | Sí |
| `ALLOW_DEV_MOCK_AUTH` | Solo permite `DEV_LOCAL_TOKEN` si `NODE_ENV=development` | `false` / omitir |
| `DEV_MOCK_USER_EMAIL` | Email mock cuando `ALLOW_DEV_MOCK_AUTH=true` en dev | Solo dev |
| `APP_SECRET` | Clave >= 32 chars para `signSessionJwt`/`verifySessionJwt` | Sí (apps sesión local) |
| `API_SECRET_KEY` | Clave compartida para APIs internas (Python/Node) | Sí |
| `SMTP_TLS_REJECT_UNAUTHORIZED` | Validación TLS en dev (`1` forzado siempre en prod) | `1` |

---

## Pruebas automáticas

```bash
npm test
npm run test:python
```
