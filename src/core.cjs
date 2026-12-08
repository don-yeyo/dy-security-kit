'use strict';

const crypto = require('node:crypto');

const DEFAULT_JWKS_CACHE_TTL_MS = 60 * 60 * 1000; // 1 hora
const jwksCache = new Map();

/**
 * Parsea una cadena CSV de correos electrónicos normalizados en minúsculas.
 * @param {string} rawValue
 * @returns {string[]}
 */
function parseEmailList(rawValue) {
  if (!rawValue || typeof rawValue !== 'string') return [];
  return rawValue
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0 && item.includes('@'));
}

/**
 * Parsea una cadena CSV de valores no vacíos.
 * @param {string} rawValue
 * @returns {string[]}
 */
function parseCsvList(rawValue) {
  if (!rawValue || typeof rawValue !== 'string') return [];
  return rawValue
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

/**
 * Decodifica una cadena Base64Url a Buffer.
 * @param {string} segment
 * @returns {Buffer}
 */
function decodeBase64Url(segment) {
  const padded = String(segment || '')
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(String(segment || '').length / 4) * 4, '=');
  return Buffer.from(padded, 'base64');
}

/**
 * Codifica un Buffer o string a Base64Url sin padding.
 * @param {Buffer|string} input
 * @returns {string}
 */
function encodeBase64Url(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

/**
 * Limpia la caché en memoria de claves públicas JWKS (útil en tests).
 */
function clearJwksCache() {
  jwksCache.clear();
}

/**
 * Obtiene y cachea las claves públicas JWKS del tenant de Microsoft Entra ID.
 * @param {string} tenantId
 * @param {{ forceRefresh?: boolean, fetchImpl?: Function, cacheTtlMs?: number }} [options]
 * @returns {Promise<Array<object>>}
 */
async function getMicrosoftSigningKeys(tenantId, options = {}) {
  const cleanTenant = String(tenantId || '').trim();
  if (!cleanTenant) {
    throw new Error('AZURE_AD_TENANT_ID no está configurado en el servidor.');
  }

  const forceRefresh = Boolean(options.forceRefresh);
  const cacheTtlMs = typeof options.cacheTtlMs === 'number' && options.cacheTtlMs > 0
    ? options.cacheTtlMs
    : DEFAULT_JWKS_CACHE_TTL_MS;
  const fetchFn = options.fetchImpl || globalThis.fetch;

  if (typeof fetchFn !== 'function') {
    throw new Error('fetch no está disponible en este entorno de ejecución Node.js (requiere Node >= 18).');
  }

  const now = Date.now();
  const cached = jwksCache.get(cleanTenant);
  if (!forceRefresh && cached && cached.keys.length > 0 && now - cached.fetchedAt < cacheTtlMs) {
    return cached.keys;
  }

  const jwksUrl = `https://login.microsoftonline.com/${encodeURIComponent(cleanTenant)}/discovery/v2.0/keys`;
  const signal = typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
    ? AbortSignal.timeout(10000)
    : undefined;

  const response = await fetchFn(jwksUrl, { method: 'GET', signal });
  if (!response || !response.ok) {
    throw new Error(`No se pudieron obtener las claves JWKS de Entra ID (HTTP ${response ? response.status : 'desconocido'}).`);
  }

  const data = await response.json();
  const keys = Array.isArray(data?.keys) ? data.keys : [];
  jwksCache.set(cleanTenant, { keys, fetchedAt: now });
  return keys;
}

/**
 * Verifica criptográficamente un JWT emitido por Microsoft Entra ID (RS256).
 * @param {string} token
 * @param {object} [options]
 * @returns {Promise<{ email: string, name: string, oid: string|null, roles: string[], claims: object, provider: string }>}
 */
async function verifyMicrosoftJwt(token, options = {}) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) {
    throw new Error('Formato de token JWT inválido.');
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(decodeBase64Url(headerB64).toString('utf8'));
    payload = JSON.parse(decodeBase64Url(payloadB64).toString('utf8'));
  } catch {
    throw new Error('Token JWT malformado.');
  }

  if (!header || header.alg !== 'RS256' || !header.kid) {
    throw new Error('Algoritmo o identificador de clave JWT no soportado.');
  }

  const tenantId = String(
    options.tenantId || process.env.AZURE_AD_TENANT_ID || process.env.AZURE_TENANT_ID || ''
  ).trim();
  if (!tenantId) {
    throw new Error('AZURE_AD_TENANT_ID no está configurado en el servidor.');
  }

  const rawClientIds = options.clientIds !== undefined
    ? (Array.isArray(options.clientIds) ? options.clientIds.join(',') : String(options.clientIds))
    : (process.env.AZURE_AD_CLIENT_ID || process.env.AZURE_CLIENT_ID || '');
  const allowedClientIds = parseCsvList(rawClientIds).map((id) => id.toLowerCase());

  if (allowedClientIds.length === 0) {
    throw new Error('AZURE_AD_CLIENT_ID no está configurado en el servidor.');
  }

  const jwksOpts = {
    fetchImpl: options.fetchImpl,
    cacheTtlMs: options.jwksCacheTtlMs
  };

  let keys = await getMicrosoftSigningKeys(tenantId, { ...jwksOpts, forceRefresh: false });
  let jwk = keys.find((k) => k.kid === header.kid);

  if (!jwk) {
    keys = await getMicrosoftSigningKeys(tenantId, { ...jwksOpts, forceRefresh: true });
    jwk = keys.find((k) => k.kid === header.kid);
  }

  if (!jwk) {
    throw new Error('No se encontró la clave pública de firma para el token.');
  }

  const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const signedData = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const signature = decodeBase64Url(signatureB64);

  const isSignatureValid = crypto.verify('RSA-SHA256', signedData, publicKey, signature);
  if (!isSignatureValid) {
    throw new Error('Firma criptográfica del token inválida.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.exp || typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('El token de sesión ha expirado.');
  }
  if (typeof payload.nbf === 'number' && payload.nbf - 60 > nowSec) {
    throw new Error('El token aún no es válido.');
  }

  if (payload.tid && String(payload.tid).toLowerCase() !== tenantId.toLowerCase()) {
    throw new Error('El token no pertenece al tenant corporativo autorizado.');
  }

  const allowedIssuers = [
    `https://login.microsoftonline.com/${tenantId.toLowerCase()}/v2.0`,
    `https://sts.windows.net/${tenantId.toLowerCase()}/`
  ];
  if (!payload.iss || !allowedIssuers.includes(String(payload.iss).toLowerCase())) {
    throw new Error('Emisor del token no autorizado.');
  }

  const tokenAud = String(payload.aud || '').toLowerCase();
  const normalizedAud = tokenAud.startsWith('api://') ? tokenAud.slice(6) : tokenAud;
  if (!allowedClientIds.includes(tokenAud) && !allowedClientIds.includes(normalizedAud)) {
    throw new Error('Audiencia del token no corresponde a esta aplicación.');
  }

  const rawEmail = payload.preferred_username || payload.email || payload.upn || '';
  const email = String(rawEmail).trim().toLowerCase();
  if (!email || !email.includes('@')) {
    throw new Error('El token no contiene un email corporativo válido.');
  }

  return {
    email,
    name: payload.name || email.split('@')[0],
    oid: payload.oid || payload.sub || null,
    roles: Array.isArray(payload.roles) ? payload.roles : [],
    claims: payload,
    provider: 'microsoft'
  };
}

/**
 * Crea un middleware Express que valida autenticación corporativa Microsoft Entra ID (JWKS RS256).
 * Rechaza cabeceras suplantables como X-User-Email.
 * @param {object} [options]
 */
function createEntraAuthMiddleware(options = {}) {
  return async (req, res, next) => {
    try {
      const authHeader = (req.headers && (req.headers.authorization || req.headers.Authorization)) || '';
      if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Sesión no autenticada. Se requiere token Bearer válido.' });
      }

      const token = authHeader.slice(7).trim();
      if (!token) {
        return res.status(401).json({ error: 'Token de autenticación vacío.' });
      }

      let identity;
      const isDevBypassAllowed =
        process.env.NODE_ENV === 'development' &&
        process.env.ALLOW_DEV_MOCK_AUTH === 'true';

      if (isDevBypassAllowed && token === 'DEV_LOCAL_TOKEN') {
        const devEmail = (process.env.DEV_MOCK_USER_EMAIL || '').trim().toLowerCase();
        const devName = (process.env.DEV_MOCK_USER_NAME || 'Usuario Desarrollo').trim();
        if (!devEmail || !devEmail.includes('@')) {
          return res.status(401).json({ error: 'DEV_MOCK_USER_EMAIL no configurado correctamente en el servidor.' });
        }
        const devRoles = parseCsvList(process.env.DEV_MOCK_USER_ROLES || '');
        identity = {
          email: devEmail,
          name: devName,
          oid: 'dev-local',
          roles: devRoles,
          claims: { preferred_username: devEmail, name: devName, roles: devRoles },
          provider: 'dev-local'
        };
      } else {
        identity = await verifyMicrosoftJwt(token, options);
      }

      // Validar dominio permitido (si allowedDomain !== null)
      const domainSetting = options.allowedDomain !== undefined
        ? options.allowedDomain
        : (process.env.ALLOWED_EMAIL_DOMAIN !== undefined ? process.env.ALLOWED_EMAIL_DOMAIN : 'donyeyo.com.ar');
      const allowedDomain = domainSetting === null ? '' : String(domainSetting).trim().toLowerCase();

      if (allowedDomain && !identity.email.endsWith(`@${allowedDomain}`)) {
        return res.status(403).json({
          error: `Acceso restringido exclusivamente a cuentas @${allowedDomain}.`
        });
      }

      // Validar lista blanca opcional de correos autorizados
      if (options.enforceAuthorizedEmailsList !== false) {
        const rawAuthorized = options.authorizedEmails !== undefined
          ? options.authorizedEmails
          : process.env.AUTHORIZED_EMAILS;

        if (rawAuthorized !== undefined && String(rawAuthorized).trim() !== '') {
          const authorizedList = Array.isArray(rawAuthorized)
            ? rawAuthorized.map((e) => String(e).trim().toLowerCase()).filter(Boolean)
            : parseEmailList(String(rawAuthorized));

          if (authorizedList.length > 0 && !authorizedList.includes(identity.email)) {
            return res.status(403).json({
              error: `La cuenta ${identity.email} no está habilitada para acceder al sistema.`
            });
          }
        }
      }

      let finalUser = identity;
      if (typeof options.resolveUser === 'function') {
        finalUser = await options.resolveUser(identity, req);
        if (!finalUser) {
          return res.status(403).json({ error: 'Usuario no autorizado o inactivo.' });
        }
      }

      req.user = finalUser;
      if (options.userProperty && options.userProperty !== 'user') {
        req[options.userProperty] = finalUser;
      }

      return next();
    } catch (error) {
      const status = error.statusCode || error.status || 401;
      return res.status(status).json({ error: error.message || 'No autorizado.' });
    }
  };
}

/**
 * Genera un middleware RBAC inspeccionando la propiedad de usuario indicada en req.
 * @param {string} userProperty
 * @param {...string} allowedRoles
 */
function requireRoleOn(userProperty, ...allowedRoles) {
  const prop = userProperty || 'user';
  return (req, res, next) => {
    const userObj = req && (req[prop] || req.user);
    if (!userObj) {
      return res.status(401).json({ error: 'Sesión inválida o no autenticada.' });
    }
    const role = userObj.rol || userObj.role || userObj.type;
    if (allowedRoles.length > 0 && !allowedRoles.includes(role)) {
      return res.status(403).json({
        error: `Acceso denegado. Se requiere alguno de los roles: ${allowedRoles.join(', ')}.`
      });
    }
    return next();
  };
}

/**
 * Genera un middleware RBAC sobre req.user / req.currentUser.
 * @param {...string} allowedRoles
 */
function requireRole(...allowedRoles) {
  return requireRoleOn('user', ...allowedRoles);
}

/**
 * Genera opciones estrictas para el middleware `cors` evitando wildcards `*` en producción.
 * @param {object} [options]
 * @returns {object}
 */
function createStrictCorsOptions(options = {}) {
  const envOrigins = parseCsvList(process.env.CORS_ALLOWED_ORIGINS || '');
  const extraOrigins = Array.isArray(options.allowedOrigins)
    ? options.allowedOrigins.map((o) => String(o).trim()).filter(Boolean)
    : parseCsvList(String(options.allowedOrigins || ''));

  const allowList = Array.from(new Set([...envOrigins, ...extraOrigins]));
  const allowNoOrigin = options.allowNoOrigin !== false;
  const allowLocalhostInDev = options.allowLocalhostInDev !== false;

  return {
    origin: (origin, callback) => {
      if (!origin) {
        return allowNoOrigin ? callback(null, true) : callback(buildCorsError(), false);
      }

      const isProd = (process.env.NODE_ENV || '').toLowerCase() === 'production' ||
        (process.env.ENVIRONMENT || '').toLowerCase() === 'production';

      if (allowList.includes(origin)) {
        return callback(null, true);
      }

      if (!isProd && allowLocalhostInDev && /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)) {
        return callback(null, true);
      }

      return callback(buildCorsError(), false);
    },
    credentials: options.credentials !== undefined ? Boolean(options.credentials) : true,
    methods: options.methods || ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: options.allowedHeaders || ['Content-Type', 'Authorization']
  };
}

function buildCorsError() {
  const err = new Error('Origen no permitido por política CORS.');
  err.status = 403;
  err.statusCode = 403;
  err.code = 'ERR_CORS_BLOCKED';
  return err;
}

/**
 * Obtiene un secreto obligatorio desde process.env sin permitir fallbacks hardcodeados.
 * @param {string} envName
 * @param {{ minLength?: number, allowWeakInDev?: boolean }} [options]
 * @returns {string}
 */
function requireEnvSecret(envName, options = {}) {
  const minLength = typeof options.minLength === 'number' ? options.minLength : 32;
  const allowWeakInDev = Boolean(options.allowWeakInDev);
  const isProd = (process.env.NODE_ENV || '').toLowerCase() === 'production' ||
    (process.env.ENVIRONMENT || '').toLowerCase() === 'production';

  const val = String(process.env[envName] || '').trim();
  if (!val) {
    throw new Error(`[SECURITY] La variable de entorno obligatoria ${envName} no está configurada.`);
  }

  if ((isProd || !allowWeakInDev) && val.length < minLength) {
    throw new Error(`[SECURITY] El secreto ${envName} debe tener al menos ${minLength} caracteres.`);
  }

  return val;
}

/**
 * Devuelve configuración TLS segura para clientes SMTP o BD.
 * En producción fuerza siempre `rejectUnauthorized: true`.
 * @param {{ envVar?: string, isProduction?: boolean }} [options]
 * @returns {{ rejectUnauthorized: boolean }}
 */
function getTlsConfig(options = {}) {
  const envVar = options.envVar || 'SMTP_TLS_REJECT_UNAUTHORIZED';
  const isProd = options.isProduction !== undefined
    ? Boolean(options.isProduction)
    : ((process.env.NODE_ENV || '').toLowerCase() === 'production' ||
      (process.env.ENVIRONMENT || '').toLowerCase() === 'production');

  if (isProd) {
    return { rejectUnauthorized: true };
  }

  const raw = String(process.env[envVar] ?? '1').trim().toLowerCase();
  const disableTls = raw === '0' || raw === 'false';
  return { rejectUnauthorized: !disableTls };
}

/**
 * Firma un JWT HS256 usando `node:crypto` nativo sin dependencias externas.
 * @param {object} payload
 * @param {{ secret?: string, secretEnv?: string, expiresInSeconds?: number, minSecretLength?: number }} [options]
 * @returns {string}
 */
function signSessionJwt(payload, options = {}) {
  const secretEnv = options.secretEnv || 'APP_SECRET';
  const minLen = options.minSecretLength || 32;
  const secret = options.secret
    ? String(options.secret)
    : requireEnvSecret(secretEnv, { minLength: minLen });

  const nowSec = Math.floor(Date.now() / 1000);
  const ttl = typeof options.expiresInSeconds === 'number' && options.expiresInSeconds > 0
    ? Math.floor(options.expiresInSeconds)
    : parseInt(process.env.SESSION_TTL_SECONDS || '28800', 10) || 28800;

  const fullPayload = {
    ...payload,
    iat: nowSec,
    exp: nowSec + ttl,
    jti: payload?.jti || crypto.randomUUID()
  };

  const headerB64 = encodeBase64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadB64 = encodeBase64Url(JSON.stringify(fullPayload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.createHmac('sha256', secret).update(signingInput).digest();
  return `${signingInput}.${encodeBase64Url(sig)}`;
}

/**
 * Verifica firma (HS256 con timingSafeEqual) y expiración de un JWT de sesión local.
 * @param {string} token
 * @param {{ secret?: string, secretEnv?: string, minSecretLength?: number }} [options]
 * @returns {object}
 */
function verifySessionJwt(token, options = {}) {
  const secretEnv = options.secretEnv || 'APP_SECRET';
  const minLen = options.minSecretLength || 32;
  const secret = options.secret
    ? String(options.secret)
    : requireEnvSecret(secretEnv, { minLength: minLen });

  const parts = String(token || '').split('.');
  if (parts.length !== 3) {
    throw new Error('Token de sesión inválido.');
  }

  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(decodeBase64Url(headerB64).toString('utf8'));
    payload = JSON.parse(decodeBase64Url(payloadB64).toString('utf8'));
  } catch {
    throw new Error('Token de sesión malformado.');
  }

  if (!header || header.alg !== 'HS256') {
    throw new Error('Algoritmo de token no permitido.');
  }

  const expectedSig = crypto.createHmac('sha256', secret).update(`${headerB64}.${payloadB64}`).digest();
  const actualSig = decodeBase64Url(sigB64);

  if (expectedSig.length !== actualSig.length || !crypto.timingSafeEqual(expectedSig, actualSig)) {
    throw new Error('Firma del token de sesión inválida.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.exp || typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('La sesión ha expirado.');
  }

  return payload;
}

/**
 * Extrae una cookie por nombre desde el header Cookie.
 * @param {string|undefined} cookieHeader
 * @param {string} cookieName
 * @returns {string}
 */
function parseCookie(cookieHeader, cookieName = 'dy_session') {
  if (!cookieHeader || typeof cookieHeader !== 'string') return '';
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (name === cookieName && val && val !== 'undefined' && val !== 'null') {
      try {
        return decodeURIComponent(val);
      } catch {
        return val;
      }
    }
  }
  return '';
}

function getCookieDefaults(req, options = {}) {
  const isProd = (process.env.NODE_ENV || '').toLowerCase() === 'production' ||
    (process.env.ENVIRONMENT || '').toLowerCase() === 'production';
  const forwardedProto = String(req?.headers?.['x-forwarded-proto'] || '').toLowerCase();
  const secure = options.secure !== undefined
    ? Boolean(options.secure)
    : (isProd || Boolean(req?.secure) || forwardedProto === 'https');

  return {
    httpOnly: true,
    secure,
    sameSite: options.sameSite || 'lax',
    path: options.path || '/'
  };
}

/**
 * Establece cookie HttpOnly segura con el token de sesión.
 */
function setSessionCookie(res, token, options = {}) {
  const cookieName = options.cookieName || process.env.SESSION_COOKIE_NAME || 'dy_session';
  const maxAgeMs = typeof options.maxAgeMs === 'number'
    ? options.maxAgeMs
    : ((parseInt(process.env.SESSION_TTL_SECONDS || '28800', 10) || 28800) * 1000);
  const baseOpts = getCookieDefaults(options.req, options);
  res.cookie(cookieName, token, { ...baseOpts, maxAge: maxAgeMs });
}

/**
 * Limpia cookie HttpOnly de sesión.
 */
function clearSessionCookie(res, options = {}) {
  const cookieName = options.cookieName || process.env.SESSION_COOKIE_NAME || 'dy_session';
  const baseOpts = getCookieDefaults(options.req, options);
  res.clearCookie(cookieName, baseOpts);
}

/**
 * Middleware Express para sesiones locales JWT (cookie HttpOnly o header Bearer).
 * @param {object} [options]
 */
function createSessionAuthMiddleware(options = {}) {
  const cookieName = options.cookieName || process.env.SESSION_COOKIE_NAME || 'dy_session';
  return (req, res, next) => {
    let token = parseCookie(req?.headers?.cookie, cookieName);
    if (!token) {
      const auth = (req?.headers?.authorization || req?.headers?.Authorization || '');
      if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
        token = auth.slice(7).trim();
      }
    }
    if (!token) {
      return res.status(401).json({ error: 'No autenticado. Token de sesión faltante.' });
    }
    try {
      const decoded = verifySessionJwt(token, options);
      req.user = decoded;
      if (options.userProperty && options.userProperty !== 'user') {
        req[options.userProperty] = decoded;
      }
      return next();
    } catch (err) {
      return res.status(401).json({ error: err.message || 'Sesión inválida o expirada.' });
    }
  };
}

const SENSITIVE_KEYS = new Set([
  'password', 'pass', 'pwd', 'contrasena', 'secret', 'client_secret', 'secret_key',
  'access_token', 'token', 'refresh_token', 'id_token', 'authorization',
  'api_key', 'apikey', 'fg_auth_clientsecret', 'fg_pdf_auth_clientsecret',
  'alerta_smtp_password', 'token_usersecret', 'app_secret', 'smtp_pass', 'smtp_password'
]);

/**
 * Enmascara tokens o secretos en cadenas de texto o querystrings antes de loguear.
 * @param {string} input
 * @returns {string}
 */
function redactSensitiveString(input) {
  if (typeof input !== 'string') return input;
  let out = input;
  out = out.replace(
    /([?&](?:access_token|ACCESS_TOKEN|client_secret|secret_key|password|token|api_key)=)([^&\s]+)/gi,
    '$1[REDACTED]'
  );
  out = out.replace(/(Bearer\s+)[A-Za-z0-9._\-]+/gi, '$1[REDACTED]');
  return out;
}

/**
 * Clona y enmascara recursivamente claves sensibles en objetos o arreglos para logging seguro.
 * @param {*} value
 * @param {WeakSet} [seen]
 * @returns {*}
 */
function redactSensitiveData(value, seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactSensitiveString(value);
  if (typeof value !== 'object') return value;
  if (seen.has(value)) return '[Circular]';
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveData(item, seen));
  }

  const result = {};
  for (const [k, v] of Object.entries(value)) {
    if (SENSITIVE_KEYS.has(String(k).toLowerCase())) {
      result[k] = '[REDACTED]';
    } else {
      result[k] = redactSensitiveData(v, seen);
    }
  }
  return result;
}

module.exports = {
  parseEmailList,
  parseCsvList,
  clearJwksCache,
  getMicrosoftSigningKeys,
  verifyMicrosoftJwt,
  createEntraAuthMiddleware,
  requireRole,
  requireRoleOn,
  createStrictCorsOptions,
  requireEnvSecret,
  getTlsConfig,
  signSessionJwt,
  verifySessionJwt,
  parseCookie,
  setSessionCookie,
  clearSessionCookie,
  createSessionAuthMiddleware,
  redactSensitiveString,
  redactSensitiveData
};
