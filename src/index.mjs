import core from './core.cjs';

export const {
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
} = core;

export default core;
