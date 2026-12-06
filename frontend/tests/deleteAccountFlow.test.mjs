import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { JSDOM } from 'jsdom';
import { createServer } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, '..');

function installDomGlobals(url = 'http://localhost:5173/settings') {
  const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
    url,
    pretendToBeVisual: true,
  });

  const { window } = dom;
  window.matchMedia = (query) => ({
    matches: query.includes('dark'),
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => false,
  });

  window.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };

  window.scrollTo = () => {};
  window.HTMLElement.prototype.scrollIntoView = () => {};

  const globalKeys = [
    'window',
    'document',
    'localStorage',
    'sessionStorage',
    'history',
    'location',
    'Element',
    'HTMLElement',
    'HTMLInputElement',
    'SVGElement',
    'Node',
    'Event',
    'MouseEvent',
    'KeyboardEvent',
    'CustomEvent',
    'MutationObserver',
    'ResizeObserver',
    'getComputedStyle',
    'requestAnimationFrame',
    'cancelAnimationFrame',
  ];

  const previous = {};
  for (const key of globalKeys) {
    previous[key] = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, {
      configurable: true,
      writable: true,
      value: window[key] ?? globalThis[key],
    });
  }
  if (!Object.getOwnPropertyDescriptor(globalThis, 'navigator')) {
    previous.navigator = undefined;
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      writable: true,
      value: window.navigator,
    });
  }
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;

  return {
    dom,
    cleanup() {
      dom.window.close();
      for (const [key, desc] of Object.entries(previous)) {
        if (desc) {
          Object.defineProperty(globalThis, key, desc);
        } else {
          delete globalThis[key];
        }
      }
      delete globalThis.IS_REACT_ACT_ENVIRONMENT;
    },
  };
}

function setNativeInputValue(input, value) {
  const tracker = input._valueTracker;
  const setter = Object.getOwnPropertyDescriptor(globalThis.HTMLInputElement.prototype, 'value').set;
  setter.call(input, value);
  if (tracker) {
    tracker.setValue('');
  }
  input.dispatchEvent(new globalThis.Event('input', { bubbles: true }));
  input.dispatchEvent(new globalThis.Event('change', { bubbles: true }));
}

async function waitFor(predicate, actFn, timeoutMs = 4000, stepMs = 20) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = predicate();
    if (res) return res;
    await actFn(async () => {
      await new Promise((resolve) => setTimeout(resolve, stepMs));
    });
  }
  throw new Error(
    `Timed out after ${timeoutMs}ms waiting for condition. path=${globalThis.window?.location?.pathname} text=${(globalThis.document?.body?.textContent || '').slice(0, 300)}`
  );
}

const SAMPLE_USER = {
  user_id: 'USR_DEL_UI_01',
  name: 'Settings Operator',
  email: 'settings_del@sentinel.ai',
  role: 'ANALYST',
  is_active: true,
  email_verified: true,
};

test('SettingsPage Delete My Account flow handles wrong password safely, requires confirmation, clears session, and redirects to /login', async (t) => {
  const domEnv = installDomGlobals('http://localhost:5173/settings');
  const vite = await createServer({
    root: frontendRoot,
    server: { middlewareMode: true, hmr: false, ws: false, watch: null },
    appType: 'custom',
    optimizeDeps: { noDiscovery: true },
  });

  t.after(async () => {
    await vite.close();
    domEnv.cleanup();
  });

  const React = (await import('react')).default;
  const { act } = await import('react');
  const { createRoot } = await import('react-dom/client');

  const { default: apiClient } = await vite.ssrLoadModule('/src/services/api.js');
  const { default: App } = await vite.ssrLoadModule('/src/App.jsx');

  globalThis.localStorage.setItem('sentinel_token', 'active-jwt-token');
  globalThis.localStorage.setItem('sentinel_user', JSON.stringify(SAMPLE_USER));

  const deletePayloads = [];
  apiClient.defaults.adapter = async (config) => {
    const url = String(config.url || '');
    const data = config.data ? JSON.parse(config.data) : {};

    if (url === '/auth/me') {
      return { status: 200, statusText: 'OK', headers: {}, config, data: SAMPLE_USER };
    }
    if (url === '/health') {
      return {
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
        data: {
          status: 'healthy',
          ml_model: true,
          mongodb: true,
          gemini: true,
          gemini_configured: true,
          ai_provider: 'Google Gemini',
          ai_model: 'gemini-3.5-flash-lite',
          ai_status: 'configured',
          ai_fallback_active: false,
          version: '0.1.0',
        },
      };
    }
    if (url === '/auth/account/delete') {
      deletePayloads.push(data);
      if (data.password !== 'CorrectPass!2026') {
        const err = new Error('Unauthorized');
        err.config = config;
        err.response = {
          status: 401,
          statusText: 'Unauthorized',
          headers: {},
          config,
          data: { detail: 'Incorrect password. Account deletion cancelled.' },
        };
        throw err;
      }
      return {
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
        data: {
          success: true,
          message: 'Your account has been permanently deleted and historical records anonymized.',
          preserved_records: { cases_anonymized: 2, alerts_preserved: true },
        },
      };
    }
    return { status: 200, statusText: 'OK', headers: {}, config, data: {} };
  };

  const container = globalThis.document.getElementById('root');
  const root = createRoot(container);

  await act(async () => {
    root.render(React.createElement(App));
  });

  const openModalBtn = await waitFor(
    () =>
      Array.from(globalThis.document.querySelectorAll('button')).find((b) =>
        b.textContent.includes('Delete My Account')
      ),
    act
  );

  // Disclosed preservation details must be clearly visible on SettingsPage
  const pageText = globalThis.document.body.textContent;
  assert.match(pageText, /Preserved & Anonymized Security Evidence/);
  assert.match(pageText, /Deleted User/);

  // Open modal
  await act(async () => {
    openModalBtn.dispatchEvent(new globalThis.MouseEvent('click', { bubbles: true }));
  });

  const dialog = await waitFor(() => globalThis.document.querySelector('[role="dialog"]'), act);
  const modalInputs = dialog.querySelectorAll('input');
  assert.equal(modalInputs.length, 3, 'Expected password, DELETE text, and acknowledgement checkbox');

  // Wrong password -> shows error inline inside modal without wiping session or redirecting
  await act(async () => {
    setNativeInputValue(modalInputs[0], 'WrongPassword');
    setNativeInputValue(modalInputs[1], 'DELETE');
    modalInputs[2].click();
  });

  const modalForm = dialog.querySelector('form');
  await act(async () => {
    modalForm.dispatchEvent(new globalThis.Event('submit', { bubbles: true, cancelable: true }));
  });

  await waitFor(
    () => dialog.textContent.includes('Incorrect password. Account deletion cancelled.'),
    act
  );
  assert.equal(globalThis.localStorage.getItem('sentinel_token'), 'active-jwt-token');
  assert.equal(globalThis.window.location.pathname, '/settings');

  // Correct password -> deletes account, clears localStorage, and redirects to /login
  await act(async () => {
    setNativeInputValue(modalInputs[0], 'CorrectPass!2026');
  });

  await act(async () => {
    modalForm.dispatchEvent(new globalThis.Event('submit', { bubbles: true, cancelable: true }));
  });

  await waitFor(
    () =>
      globalThis.window.location.pathname === '/login' &&
      globalThis.document.body.textContent.includes('Operator Sign In'),
    act
  );
  assert.equal(globalThis.localStorage.getItem('sentinel_token'), null);
  assert.equal(globalThis.localStorage.getItem('sentinel_user'), null);
  assert.equal(deletePayloads.length, 2);
  assert.match(
    globalThis.document.body.textContent,
    /Your account has been permanently deleted/i
  );

  await act(async () => {
    root.unmount();
  });
});
