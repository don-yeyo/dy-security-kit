/**
 * Construye un proveedor asíncrono de token JWT (idToken) usando MSAL acquireTokenSilent.
 * Solo devuelve 'DEV_LOCAL_TOKEN' cuando allowDevBypass es explícitamente true.
 *
 * @param {{ instance: any, accounts: any[], loginRequest: object, allowDevBypass?: boolean }} options
 * @returns {() => Promise<string|null>}
 */
export function createMsalTokenGetter({ instance, accounts, loginRequest, allowDevBypass = false }) {
  return async () => {
    if (instance && Array.isArray(accounts) && accounts.length > 0) {
      try {
        const tokenResponse = await instance.acquireTokenSilent({
          ...(loginRequest || {}),
          account: accounts[0]
        });
        return tokenResponse?.idToken || null;
      } catch (err) {
        console.warn('[MSAL] Error al obtener token silenciosamente:', err?.message || err);
        return null;
      }
    }

    if (allowDevBypass === true) {
      return 'DEV_LOCAL_TOKEN';
    }

    return null;
  };
}

/**
 * Adjunta un interceptor de request en una instancia de Axios para inyectar
 * `Authorization: Bearer <token>` antes de cada petición.
 * Devuelve una función para desregistrar (eject) el interceptor al desmontar.
 *
 * @param {any} axiosInstance
 * @param {() => Promise<string|null>|string|null} getTokenFn
 * @returns {() => void}
 */
export function attachBearerInterceptor(axiosInstance, getTokenFn) {
  if (!axiosInstance?.interceptors?.request) {
    throw new Error('Se requiere una instancia válida de Axios.');
  }

  const interceptorId = axiosInstance.interceptors.request.use(async (config) => {
    if (typeof getTokenFn === 'function') {
      const token = await getTokenFn();
      if (token) {
        config.headers = config.headers || {};
        config.headers.Authorization = `Bearer ${token}`;
      }
    }
    return config;
  });

  return () => {
    axiosInstance.interceptors.request.eject(interceptorId);
  };
}
