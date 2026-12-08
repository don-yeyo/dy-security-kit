export function createMsalTokenGetter(options: {
  instance: any;
  accounts: any[];
  loginRequest?: Record<string, any>;
  allowDevBypass?: boolean;
}): () => Promise<string | null>;

export function attachBearerInterceptor(
  axiosInstance: any,
  getTokenFn: () => Promise<string | null> | string | null
): () => void;
