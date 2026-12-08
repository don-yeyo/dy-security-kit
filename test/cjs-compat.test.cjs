'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const kit = require('../src/index.cjs');

test('Carga CommonJS exporta toda la API esperada', () => {
  const expected = [
    'parseEmailList',
    'verifyMicrosoftJwt',
    'createEntraAuthMiddleware',
    'requireRole',
    'requireRoleOn',
    'createStrictCorsOptions',
    'requireEnvSecret',
    'getTlsConfig',
    'signSessionJwt',
    'verifySessionJwt',
    'setSessionCookie',
    'clearSessionCookie',
    'createSessionAuthMiddleware',
    'redactSensitiveString',
    'redactSensitiveData'
  ];

  for (const name of expected) {
    assert.equal(typeof kit[name], 'function', `Falta export CJS: ${name}`);
  }
});
