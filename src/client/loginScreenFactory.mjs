const MICROSOFT_SQUARES = [
  { x: 1, y: 1, width: 9, height: 9, fill: '#f25022' },
  { x: 11, y: 1, width: 9, height: 9, fill: '#7fba00' },
  { x: 1, y: 11, width: 9, height: 9, fill: '#00a4ef' },
  { x: 11, y: 11, width: 9, height: 9, fill: '#ffb900' }
];

const GOOGLE_PATHS = [
  {
    fill: '#FFC107',
    d: 'M43.611,20.083H42V20H24v8h11.303c-1.649,4.657-6.08,8-11.303,8c-6.627,0-12-5.373-12-12c0-6.627,5.373-12,12-12c3.059,0,5.842,1.154,7.961,3.039l5.657-5.657C34.046,6.053,29.268,4,24,4C12.955,4,4,12.955,4,24c0,11.045,8.955,20,20,20c11.045,0,20-8.955,20-20C44,22.659,43.862,21.35,43.611,20.083z'
  },
  {
    fill: '#FF3D00',
    d: 'M6.306,14.691l6.571,4.819C14.655,15.108,18.961,12,24,12c3.059,0,5.842,1.154,7.961,3.039l5.657-5.657C34.046,6.053,29.268,4,24,4C16.318,4,9.656,8.337,6.306,14.691z'
  },
  {
    fill: '#4CAF50',
    d: 'M24,44c5.166,0,9.86-1.977,13.409-5.192l-6.19-5.238C29.211,35.091,26.715,36,24,36c-5.202,0-9.619-3.317-11.283-7.946l-6.522,5.025C9.505,39.556,16.227,44,24,44z'
  },
  {
    fill: '#1976D2',
    d: 'M43.611,20.083H42V20H24v8h11.303c-0.792,2.237-2.231,4.166-4.087,5.571c0.001-0.001,0.002-0.001,0.003-0.002l6.19,5.238C36.971,39.205,44,34,44,24C44,22.659,43.862,21.35,43.611,20.083z'
  }
];

function renderMicrosoftIcon(h, src) {
  if (src) {
    return h('img', {
      src,
      alt: 'Microsoft',
      className: 'dy-login-provider-icon',
      style: { height: '26px', width: '26px', objectFit: 'contain' }
    });
  }
  return h(
    'svg',
    {
      viewBox: '0 0 21 21',
      width: 26,
      height: 26,
      'aria-hidden': 'true',
      className: 'dy-login-provider-icon'
    },
    MICROSOFT_SQUARES.map((sq, idx) => h('rect', { key: idx, ...sq }))
  );
}

function renderGoogleIcon(h, src) {
  if (src) {
    return h('img', {
      src,
      alt: 'Google',
      className: 'dy-login-provider-icon',
      style: { height: '26px', width: '26px', objectFit: 'contain' }
    });
  }
  return h(
    'svg',
    {
      viewBox: '0 0 48 48',
      width: 26,
      height: 26,
      'aria-hidden': 'true',
      className: 'dy-login-provider-icon'
    },
    GOOGLE_PATHS.map((p, idx) => h('path', { key: idx, fill: p.fill, d: p.d }))
  );
}

function renderThemeIcon(h, theme) {
  if (theme === 'dark') {
    return h(
      'svg',
      {
        viewBox: '0 0 24 24',
        width: 20,
        height: 20,
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 2,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true'
      },
      h('circle', { cx: 12, cy: 12, r: 4 }),
      h('path', { d: 'M12 2v2' }),
      h('path', { d: 'M12 20v2' }),
      h('path', { d: 'm4.93 4.93 1.41 1.41' }),
      h('path', { d: 'm17.66 17.66 1.41 1.41' }),
      h('path', { d: 'M2 12h2' }),
      h('path', { d: 'M20 12h2' }),
      h('path', { d: 'm6.34 17.66-1.41 1.41' }),
      h('path', { d: 'm19.07 4.93-1.41 1.41' })
    );
  }
  return h(
    'svg',
    {
      viewBox: '0 0 24 24',
      width: 20,
      height: 20,
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 2,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': 'true'
    },
    h('path', { d: 'M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z' })
  );
}

function renderSpinner(h) {
  return h(
    'svg',
    {
      className: 'spinner',
      viewBox: '0 0 50 50',
      style: { width: '18px', height: '18px' },
      'aria-hidden': 'true'
    },
    h('circle', {
      className: 'path',
      cx: 25,
      cy: 25,
      r: 20,
      fill: 'none',
      strokeWidth: 5
    })
  );
}

/**
 * Crea el componente LoginScreen corporativo Don Yeyo compatible con React.createElement
 * o cualquier factoría hyperscript compatible.
 *
 * @param {Function} createElement
 */
export function createLoginScreen(createElement) {
  if (typeof createElement !== 'function') {
    throw new TypeError('Se requiere una función createElement válida.');
  }
  const h = createElement;

  return function LoginScreen({
    title = 'Don Yeyo S.A.',
    subtitle = 'Bienvenido. Inicie sesión con su cuenta corporativa registrada en la empresa.',
    logoSrc = '/logo.png',
    logoAlt = 'Don Yeyo',
    theme = 'light',
    onToggleTheme,
    onMicrosoftLogin,
    microsoftLabel = 'Inicia sesión con Microsoft',
    microsoftLogoSrc,
    onGoogleLogin,
    enableGoogle,
    googleLabel = 'Inicia sesión con Google',
    googleLogoSrc,
    dividerLabel = 'O',
    loading = false,
    loadingProvider = null,
    error,
    version,
    className = '',
    children
  } = {}) {
    const showMicrosoft = typeof onMicrosoftLogin === 'function';
    const showGoogle =
      (enableGoogle === undefined ? typeof onGoogleLogin === 'function' : Boolean(enableGoogle)) &&
      typeof onGoogleLogin === 'function';

    const msLoading = Boolean(loading) && (loadingProvider === 'microsoft' || loadingProvider == null);
    const googleLoading =
      Boolean(loading) && (loadingProvider === 'google' || (!showMicrosoft && loadingProvider == null));

    const rootClasses = ['glass', 'login-container', 'dy-login-container', className]
      .filter(Boolean)
      .join(' ');

    return h(
      'div',
      { className: rootClasses },
      typeof onToggleTheme === 'function'
        ? h(
            'button',
            {
              type: 'button',
              onClick: onToggleTheme,
              className: 'mode-toggle dy-login-theme-toggle',
              title: 'Cambiar modo',
              'aria-label': 'Cambiar modo'
            },
            renderThemeIcon(h, theme)
          )
        : null,
      logoSrc
        ? h('img', {
            src: logoSrc,
            alt: logoAlt,
            className: 'dy-login-logo'
          })
        : null,
      h('h1', { className: 'dy-login-title' }, title),
      subtitle ? h('p', { className: 'dy-login-subtitle' }, subtitle) : null,
      error
        ? h(
            'div',
            { className: 'dy-login-error', role: 'alert' },
            error
          )
        : null,
      h(
        'div',
        { className: 'login-options dy-login-options' },
        showMicrosoft
          ? h(
              'button',
              {
                type: 'button',
                className: `btn btn-md btn-microsoft${msLoading ? ' btn-loading' : ''}`,
                onClick: onMicrosoftLogin,
                disabled: Boolean(loading)
              },
              msLoading ? renderSpinner(h) : null,
              renderMicrosoftIcon(h, microsoftLogoSrc),
              h('span', null, microsoftLabel)
            )
          : null,
        showMicrosoft && showGoogle
          ? h(
              'div',
              { className: 'dy-login-divider' },
              h('div', { className: 'dy-login-divider-line' }),
              h('span', null, dividerLabel),
              h('div', { className: 'dy-login-divider-line' })
            )
          : null,
        showGoogle
          ? h(
              'button',
              {
                type: 'button',
                className: `btn btn-md btn-google${googleLoading ? ' btn-loading' : ''}`,
                onClick: onGoogleLogin,
                disabled: Boolean(loading)
              },
              googleLoading ? renderSpinner(h) : null,
              renderGoogleIcon(h, googleLogoSrc),
              h('span', null, googleLabel)
            )
          : null,
        children || null
      ),
      version ? h('div', { className: 'dy-login-version' }, `v${String(version).replace(/^v/i, '')}`) : null
    );
  };
}
