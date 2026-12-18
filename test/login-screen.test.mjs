import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createLoginScreen } from '../src/client/loginScreenFactory.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function h(type, props, ...children) {
  const flatChildren = children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false);
  return {
    type,
    props: props || {},
    children: flatChildren
  };
}

function collectNodes(node, predicate, out = []) {
  if (!node || typeof node !== 'object') return out;
  if (predicate(node)) out.push(node);
  for (const child of node.children || []) {
    collectNodes(child, predicate, out);
  }
  return out;
}

function collectText(node) {
  if (node == null || typeof node === 'boolean') return '';
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (Array.isArray(node)) return node.map(collectText).join('');
  return (node.children || []).map(collectText).join('');
}

test('LoginScreen renderiza estructura corporativa con Microsoft y toggle de tema', () => {
  const LoginScreen = createLoginScreen(h);
  const tree = LoginScreen({
    title: 'Control de Ingresos y Egresos',
    theme: 'light',
    onToggleTheme: () => {},
    onMicrosoftLogin: () => {},
    version: '1.2.0'
  });

  assert.equal(tree.type, 'div');
  assert.match(tree.props.className, /\bglass\b/);
  assert.match(tree.props.className, /\blogin-container\b/);
  assert.match(tree.props.className, /\bdy-login-container\b/);

  const toggleBtns = collectNodes(tree, (n) => n.type === 'button' && /dy-login-theme-toggle/.test(n.props.className || ''));
  assert.equal(toggleBtns.length, 1);

  const imgs = collectNodes(tree, (n) => n.type === 'img' && /dy-login-logo/.test(n.props.className || ''));
  assert.equal(imgs.length, 1);
  assert.equal(imgs[0].props.src, '/logo.png');

  const h1 = collectNodes(tree, (n) => n.type === 'h1');
  assert.equal(collectText(h1[0]), 'Control de Ingresos y Egresos');

  const msBtns = collectNodes(tree, (n) => n.type === 'button' && /btn-microsoft/.test(n.props.className || ''));
  assert.equal(msBtns.length, 1);
  assert.match(collectText(msBtns[0]), /Inicia sesión con Microsoft/);

  const googleBtns = collectNodes(tree, (n) => n.type === 'button' && /btn-google/.test(n.props.className || ''));
  assert.equal(googleBtns.length, 0);

  const dividers = collectNodes(tree, (n) => /(^|\s)dy-login-divider(\s|$)/.test(n.props.className || ''));
  assert.equal(dividers.length, 0);

  const versions = collectNodes(tree, (n) => /dy-login-version/.test(n.props.className || ''));
  assert.equal(collectText(versions[0]), 'v1.2.0');
});

test('LoginScreen renderiza separador O, botón Google, error, loading y children cuando se configuran', () => {
  const LoginScreen = createLoginScreen(h);
  const customChild = h('p', { className: 'extra-note' }, 'Solo personal autorizado');
  const tree = LoginScreen({
    title: 'App Corporativa',
    theme: 'dark',
    onMicrosoftLogin: () => {},
    onGoogleLogin: () => {},
    loading: true,
    loadingProvider: 'microsoft',
    error: 'Usuario no autorizado',
    children: customChild
  });

  const dividers = collectNodes(tree, (n) => /(^|\s)dy-login-divider(\s|$)/.test(n.props.className || ''));
  assert.equal(dividers.length, 1);
  assert.equal(collectText(dividers[0]), 'O');

  const msBtns = collectNodes(tree, (n) => n.type === 'button' && /btn-microsoft/.test(n.props.className || ''));
  assert.equal(msBtns.length, 1);
  assert.match(msBtns[0].props.className, /\bbtn-loading\b/);
  assert.equal(msBtns[0].props.disabled, true);
  const spinners = collectNodes(msBtns[0], (n) => n.type === 'svg' && /spinner/.test(n.props.className || ''));
  assert.equal(spinners.length, 1);

  const googleBtns = collectNodes(tree, (n) => n.type === 'button' && /btn-google/.test(n.props.className || ''));
  assert.equal(googleBtns.length, 1);
  assert.equal(googleBtns[0].props.disabled, true);

  const alerts = collectNodes(tree, (n) => n.props.role === 'alert');
  assert.equal(alerts.length, 1);
  assert.equal(collectText(alerts[0]), 'Usuario no autorizado');

  const extra = collectNodes(tree, (n) => n.props.className === 'extra-note');
  assert.equal(extra.length, 1);
});

test('package.json y login.css exponen los exports y estilos esperados', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '1.1.0');
  assert.equal(pkg.exports['./login'].import, './src/client/LoginScreen.mjs');
  assert.equal(pkg.exports['./login.css'], './src/client/login.css');

  const css = fs.readFileSync(path.join(rootDir, 'src', 'client', 'login.css'), 'utf8');
  for (const selector of [
    '.dy-login-container.login-container',
    '.dy-login-theme-toggle.mode-toggle',
    '.dy-login-logo',
    '.dy-login-options.login-options',
    '.btn-microsoft',
    '.btn-google',
    '.dark-theme',
    '@media (max-width: 480px)'
  ]) {
    assert.ok(css.includes(selector), `Falta selector ${selector} en login.css`);
  }
});
