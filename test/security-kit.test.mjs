import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import kit, {
  clearJwksCache,
  verifyMicrosoftJwt,
  createEntraAuthMiddleware,
  requireRole,
  requireRoleOn,
  createStrictCorsOptions,
  requireEnvSecret,
  getTlsConfig,
  signSessionJwt,
  verifySessionJwt,
  createSessionAuthMiddleware,
  redactSensitiveData,
  redactSensitiveString
} from '../src/index.mjs';

const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const publicJwk = { ...publicKey.export({ format: 'jwk' }), kid: 'test-kid-1', use: 'sig', alg: 'RS256' };

const TENANT_ID = '11111111-1111-1111-1111-111111111111';
const CLIENT_ID = '22222222-2222-2222-2222-222222222222';

function signFakeEntraJwt(payloadOverrides = {}, { kid = 'test-kid-1', privKey = privateKey } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT', kid };
  const payload = {
    aud: CLIENT_ID,
    iss: `https://login.microsoftonline.com/${TENANT_ID}/v2.0`,
    tid: TENANT_ID,
    iat: now - 10,
    nbf: now - 10,
    exp: now + 3600,
    preferred_username: 'juan@donyeyo.com.ar',
    name: 'Juan Perez',
    oid: 'oid-123',
    roles: ['Admin'],
    ...payloadOverrides
  };
  const b64 = (obj) => Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  const signingInput = `${b64(header)}.${b64(payload)}`;
  const sig = crypto.sign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), privKey).toString('base64url');
  return `${signingInput}.${sig}`;
}

function mockJwksFetch() {
  return async () => ({
    ok: true,
    status: 200,
    json: async () => ({ keys: [publicJwk] })
  });
}

function makeMockRes() {
  return {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(obj) {
      this.body = obj;
      return this;
    }
  };
}

test('verifyMicrosoftJwt valida un JWT RS256 válido contra JWKS', async () => {
  clearJwksCache();
  const token = signFakeEntraJwt();
  const id = await verifyMicrosoftJwt(token, {
    tenantId: TENANT_ID,
    clientIds: [CLIENT_ID],
    fetchImpl: mockJwksFetch()
  });
  assert.equal(id.email, 'juan@donyeyo.com.ar');
  assert.equal(id.name, 'Juan Perez');
  assert.deepEqual(id.roles, ['Admin']);
});

test('verifyMicrosoftJwt rechaza firma manipulada, token expirado, aud o tid inválidos', async () => {
  clearJwksCache();
  const valid = signFakeEntraJwt();
  const parts = valid.split('.');
  const tamperedPayload = Buffer.from(JSON.stringify({
    ...JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')),
    preferred_username: 'atacante@donyeyo.com.ar'
  })).toString('base64url');
  const forged = `${parts[0]}.${tamperedPayload}.${parts[2]}`;

  await assert.rejects(
    () => verifyMicrosoftJwt(forged, { tenantId: TENANT_ID, clientIds: CLIENT_ID, fetchImpl: mockJwksFetch() }),
    /Firma/
  );

  const expired = signFakeEntraJwt({ exp: Math.floor(Date.now() / 1000) - 60 });
  await assert.rejects(
    () => verifyMicrosoftJwt(expired, { tenantId: TENANT_ID, clientIds: CLIENT_ID, fetchImpl: mockJwksFetch() }),
    /expirado/
  );

  const wrongAud = signFakeEntraJwt({ aud: 'otro-client' });
  await assert.rejects(
    () => verifyMicrosoftJwt(wrongAud, { tenantId: TENANT_ID, clientIds: CLIENT_ID, fetchImpl: mockJwksFetch() }),
    /Audiencia/
  );

  const wrongTid = signFakeEntraJwt({ tid: 'otro-tenant' });
  await assert.rejects(
    () => verifyMicrosoftJwt(wrongTid, { tenantId: TENANT_ID, clientIds: CLIENT_ID, fetchImpl: mockJwksFetch() }),
    /tenant/
  );
});

test('createEntraAuthMiddleware ignora X-User-Email si falta Bearer y permite resolveUser + userProperty', async () => {
  clearJwksCache();
  const mw = createEntraAuthMiddleware({
    tenantId: TENANT_ID,
    clientIds: CLIENT_ID,
    fetchImpl: mockJwksFetch(),
    userProperty: 'currentUser',
    resolveUser: async (identity) => ({
      email: identity.email,
      rol: 'sysadmin',
      modulos: ['batea']
    })
  });

  // Intento de suplantación por header X-User-Email sin Bearer
  const reqSpoof = { headers: { 'x-user-email': 'admin@donyeyo.com.ar' } };
  const resSpoof = makeMockRes();
  let nextCalled = false;
  await mw(reqSpoof, resSpoof, () => { nextCalled = true; });
  assert.equal(nextCalled, false);
  assert.equal(resSpoof.statusCode, 401);

  // Token válido
  const token = signFakeEntraJwt();
  const reqValid = { headers: { authorization: `Bearer ${token}` } };
  const resValid = makeMockRes();
  await mw(reqValid, resValid, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  assert.equal(reqValid.user.rol, 'sysadmin');
  assert.equal(reqValid.currentUser.email, 'juan@donyeyo.com.ar');
});

test('dev bypass DEV_LOCAL_TOKEN está bloqueado en production y habilitado solo en development+ALLOW_DEV_MOCK_AUTH', async () => {
  const prevEnv = process.env.NODE_ENV;
  const prevAllow = process.env.ALLOW_DEV_MOCK_AUTH;
  const prevEmail = process.env.DEV_MOCK_USER_EMAIL;

  try {
    const mw = createEntraAuthMiddleware({
      tenantId: TENANT_ID,
      clientIds: CLIENT_ID,
      fetchImpl: mockJwksFetch()
    });

    process.env.NODE_ENV = 'production';
    process.env.ALLOW_DEV_MOCK_AUTH = 'true';
    process.env.DEV_MOCK_USER_EMAIL = 'dev@donyeyo.com.ar';

    const resProd = makeMockRes();
    let called = false;
    await mw({ headers: { authorization: 'Bearer DEV_LOCAL_TOKEN' } }, resProd, () => { called = true; });
    assert.equal(called, false);
    assert.equal(resProd.statusCode, 401);

    process.env.NODE_ENV = 'development';
    const reqDev = { headers: { authorization: 'Bearer DEV_LOCAL_TOKEN' } };
    const resDev = makeMockRes();
    await mw(reqDev, resDev, () => { called = true; });
    assert.equal(called, true);
    assert.equal(reqDev.user.email, 'dev@donyeyo.com.ar');
  } finally {
    process.env.NODE_ENV = prevEnv;
    process.env.ALLOW_DEV_MOCK_AUTH = prevAllow;
    process.env.DEV_MOCK_USER_EMAIL = prevEmail;
  }
});

test('requireRole y requireRoleOn validan permisos RBAC', () => {
  const guard = requireRole('admin');
  const res403 = makeMockRes();
  let next = false;
  guard({ user: { rol: 'editor' } }, res403, () => { next = true; });
  assert.equal(next, false);
  assert.equal(res403.statusCode, 403);

  const guardCustom = requireRoleOn('currentUser', 'sysadmin');
  const resOk = makeMockRes();
  guardCustom({ currentUser: { rol: 'sysadmin' } }, resOk, () => { next = true; });
  assert.equal(next, true);
});

test('createStrictCorsOptions bloquea orígenes externos en producción', () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevCors = process.env.CORS_ALLOWED_ORIGINS;
  try {
    process.env.NODE_ENV = 'production';
    process.env.CORS_ALLOWED_ORIGINS = 'https://app.donyeyo.com.ar';
    const corsOpts = createStrictCorsOptions();

    corsOpts.origin('https://app.donyeyo.com.ar', (err, allow) => {
      assert.equal(err, null);
      assert.equal(allow, true);
    });
    corsOpts.origin('https://evil.example', (err, allow) => {
      assert.equal(allow, false);
      assert.equal(err.status, 403);
    });
  } finally {
    process.env.NODE_ENV = prevNodeEnv;
    process.env.CORS_ALLOWED_ORIGINS = prevCors;
  }
});

test('requireEnvSecret, getTlsConfig, signSessionJwt/verifySessionJwt y redactSensitiveData', async () => {
  const prevEnv = process.env.NODE_ENV;
  const prevSecret = process.env.TEST_APP_SECRET;
  const prevTls = process.env.SMTP_TLS_REJECT_UNAUTHORIZED;

  try {
    process.env.NODE_ENV = 'production';
    process.env.SMTP_TLS_REJECT_UNAUTHORIZED = '0';
    assert.deepEqual(getTlsConfig(), { rejectUnauthorized: true });

    process.env.NODE_ENV = 'development';
    assert.deepEqual(getTlsConfig(), { rejectUnauthorized: false });

    delete process.env.TEST_APP_SECRET;
    assert.throws(() => requireEnvSecret('TEST_APP_SECRET'), /no está configurada/);

    process.env.TEST_APP_SECRET = 'clave_muy_larga_y_segura_de_mas_de_32_caracteres_123456';
    const token = signSessionJwt({ sub: 42, rol: 'admin' }, { secretEnv: 'TEST_APP_SECRET' });
    const decoded = verifySessionJwt(token, { secretEnv: 'TEST_APP_SECRET' });
    assert.equal(decoded.sub, 42);

    const mwSess = createSessionAuthMiddleware({ secretEnv: 'TEST_APP_SECRET' });
    const req = { headers: { authorization: `Bearer ${token}` } };
    const res = makeMockRes();
    let passed = false;
    mwSess(req, res, () => { passed = true; });
    assert.equal(passed, true);
    assert.equal(req.user.rol, 'admin');

    const redacted = redactSensitiveData({ password: '123', url: 'https://x?access_token=SECRET123' });
    assert.equal(redacted.password, '[REDACTED]');
    assert.equal(redacted.url, 'https://x?access_token=[REDACTED]');
    assert.equal(redactSensitiveString('Authorization: Bearer abc.def.ghi'), 'Authorization: Bearer [REDACTED]');
    assert.ok(typeof kit.createEntraAuthMiddleware === 'function');
  } finally {
    process.env.NODE_ENV = prevEnv;
    process.env.TEST_APP_SECRET = prevSecret;
    process.env.SMTP_TLS_REJECT_UNAUTHORIZED = prevTls;
  }
});
