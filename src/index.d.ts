export interface EntraIdentity {
  email: string;
  name: string;
  oid: string | null;
  roles: string[];
  claims: Record<string, any>;
  provider: string;
}

export interface EntraAuthOptions {
  tenantId?: string;
  clientIds?: string | string[];
  allowedDomain?: string | null;
  authorizedEmails?: string | string[];
  enforceAuthorizedEmailsList?: boolean;
  userProperty?: string;
  jwksCacheTtlMs?: number;
  fetchImpl?: typeof fetch;
  resolveUser?: (identity: EntraIdentity, req: any) => Promise<any> | any;
}

export function parseEmailList(rawValue: string): string[];
export function parseCsvList(rawValue: string): string[];
export function clearJwksCache(): void;
export function getMicrosoftSigningKeys(
  tenantId: string,
  options?: { forceRefresh?: boolean; fetchImpl?: typeof fetch; cacheTtlMs?: number }
): Promise<Array<Record<string, any>>>;
export function verifyMicrosoftJwt(token: string, options?: EntraAuthOptions): Promise<EntraIdentity>;
export function createEntraAuthMiddleware(options?: EntraAuthOptions): (req: any, res: any, next: any) => Promise<any>;
export function requireRole(...allowedRoles: string[]): (req: any, res: any, next: any) => any;
export function requireRoleOn(userProperty: string, ...allowedRoles: string[]): (req: any, res: any, next: any) => any;
export function createStrictCorsOptions(options?: {
  allowedOrigins?: string | string[];
  allowNoOrigin?: boolean;
  allowLocalhostInDev?: boolean;
  credentials?: boolean;
  methods?: string[];
  allowedHeaders?: string[];
}): Record<string, any>;
export function requireEnvSecret(envName: string, options?: { minLength?: number; allowWeakInDev?: boolean }): string;
export function getTlsConfig(options?: { envVar?: string; isProduction?: boolean }): { rejectUnauthorized: boolean };
export function signSessionJwt(
  payload: Record<string, any>,
  options?: { secret?: string; secretEnv?: string; expiresInSeconds?: number; minSecretLength?: number }
): string;
export function verifySessionJwt(
  token: string,
  options?: { secret?: string; secretEnv?: string; minSecretLength?: number }
): Record<string, any>;
export function parseCookie(cookieHeader: string | undefined, cookieName?: string): string;
export function setSessionCookie(res: any, token: string, options?: { cookieName?: string; maxAgeMs?: number; req?: any; sameSite?: string; secure?: boolean; path?: string }): void;
export function clearSessionCookie(res: any, options?: { cookieName?: string; req?: any; sameSite?: string; secure?: boolean; path?: string }): void;
export function createSessionAuthMiddleware(options?: {
  cookieName?: string;
  secret?: string;
  secretEnv?: string;
  minSecretLength?: number;
  userProperty?: string;
}): (req: any, res: any, next: any) => any;
export function redactSensitiveString(input: string): string;
export function redactSensitiveData<T = any>(value: T): T;
