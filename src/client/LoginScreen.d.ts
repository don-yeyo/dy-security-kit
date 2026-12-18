import type { ReactNode } from 'react';

export interface LoginScreenProps {
  title?: string;
  subtitle?: string;
  logoSrc?: string;
  logoAlt?: string;
  theme?: 'light' | 'dark';
  onToggleTheme?: () => void;
  onMicrosoftLogin?: () => void;
  microsoftLabel?: string;
  microsoftLogoSrc?: string;
  onGoogleLogin?: () => void;
  enableGoogle?: boolean;
  googleLabel?: string;
  googleLogoSrc?: string;
  dividerLabel?: string;
  loading?: boolean;
  loadingProvider?: 'microsoft' | 'google' | null;
  error?: string | null;
  version?: string;
  className?: string;
  children?: ReactNode;
}

export function createLoginScreen<TElement = unknown>(
  createElement: (...args: any[]) => TElement
): (props?: LoginScreenProps) => TElement;

export declare function LoginScreen(props?: LoginScreenProps): JSX.Element;
export default LoginScreen;
