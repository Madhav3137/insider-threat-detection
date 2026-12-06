import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { JSDOM } from 'jsdom';
import { createServer } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, '..');

function installDomGlobals(url = 'http://localhost:5173/register') {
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

test('Email OTP flow: Register -> VerifyEmailPage -> Dashboard and unverified Login prompt', async (t) => {
  const domEnv = installDomGlobals('http://localhost:5173/register');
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

  const apiCalls = [];
  const MOCK_USER = {
    user_id: 'USR_OTP_01',
    name: 'OTP Analyst',
    email: 'otp_user@sentinel.ai',
    role: 'ANALYST',
    is_active: true,
    email_verified: false,
  };

  apiClient.defaults.adapter = async (config) => {
    const url = String(config.url || '');
    const data = config.data ? JSON.parse(config.data) : {};
    apiCalls.push({ url, data });

    if (url === '/auth/register') {
      return {
        status: 201,
        statusText: 'Created',
        headers: {},
        config,
        data: {
          access_token: null,
          token_type: 'bearer',
          verification_required: true,
          message: 'Verification code sent to otp_user@sentinel.ai.',
          expires_in_seconds: 300,
          resend_cooldown_seconds: 60,
          user: MOCK_USER,
        },
      };
    }

    if (url === '/auth/verify-email') {
      assert.equal(data.email, 'otp_user@sentinel.ai');
      assert.equal(data.otp, '654321');
      return {
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
        data: {
          access_token: 'verified-jwt-token',
          token_type: 'bearer',
          verification_required: false,
          user: { ...MOCK_USER, email_verified: true },
        },
      };
    }

    if (url === '/auth/resend-otp') {
      return {
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
        data: {
          success: true,
          message: 'A new verification code has been sent.',
          expires_in_seconds: 300,
          resend_cooldown_seconds: 60,
        },
      };
    }

    if (url === '/auth/login') {
      const err = new Error('Forbidden');
      err.config = config;
      err.response = {
        status: 403,
        statusText: 'Forbidden',
        headers: {},
        config,
        data: { detail: 'Email address is not verified. Please complete verification before signing in.' },
      };
      throw err;
    }

    if (url === '/auth/me') {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { ...MOCK_USER, email_verified: true } };
    }
    if (url === '/health') {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { status: 'healthy', ml_model: true, mongodb: true, gemini: true } };
    }
    if (url === '/alerts/stats') {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { total_alerts: 0, alerts_by_date: [] } };
    }
    if (url === '/alerts') {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { items: [], total: 0 } };
    }
    if (url === '/cases/stats') {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { total_cases: 0 } };
    }
    return { status: 200, statusText: 'OK', headers: {}, config, data: {} };
  };

  const container = globalThis.document.getElementById('root');
  let root = createRoot(container);

  await t.test('registration requiring verification navigates to /verify-email and verifies 6-digit OTP', async () => {
    await act(async () => {
      root.render(React.createElement(App));
    });

    const inputs = await waitFor(() => {
      const els = globalThis.document.querySelectorAll('form input');
      return els.length >= 4 ? els : null;
    }, act);

    await act(async () => {
      setNativeInputValue(inputs[0], 'OTP Analyst');
      setNativeInputValue(inputs[1], 'otp_user@sentinel.ai');
      setNativeInputValue(inputs[2], 'StrongPass123!');
      setNativeInputValue(inputs[3], 'StrongPass123!');
    });

    const regForm = globalThis.document.querySelector('form');
    await act(async () => {
      regForm.dispatchEvent(new globalThis.Event('submit', { bubbles: true, cancelable: true }));
    });

    await waitFor(() => globalThis.document.body.textContent.includes('Verify Your Identity'), act);
    assert.equal(globalThis.window.location.pathname, '/verify-email');
    assert.equal(globalThis.localStorage.getItem('sentinel_token'), null);

    // Resend button must show cooldown active (disabled) right after registration
    const resendBtn = Array.from(globalThis.document.querySelectorAll('button')).find((b) =>
      b.textContent.includes('Resend Code in')
    );
    assert.ok(resendBtn && resendBtn.disabled, 'Expected resend cooldown button to be disabled initially');

    // Enter OTP and submit
    const otpInput = globalThis.document.querySelector('input[inputmode="numeric"]');
    assert.ok(otpInput, 'Expected numeric OTP input field');

    await act(async () => {
      setNativeInputValue(otpInput, '654321');
    });

    const verifyForm = globalThis.document.querySelector('form');
    await act(async () => {
      verifyForm.dispatchEvent(new globalThis.Event('submit', { bubbles: true, cancelable: true }));
    });

    await waitFor(() => globalThis.window.location.pathname === '/dashboard', act);
    assert.equal(globalThis.localStorage.getItem('sentinel_token'), 'verified-jwt-token');
    assert.equal(apiCalls.some((c) => c.url === '/auth/verify-email' && c.data.otp === '654321'), true);
  });

  await t.test('unverified login 403 surfaces actionable Verify Email link to /verify-email', async () => {
    await act(async () => {
      root.unmount();
    });
    globalThis.localStorage.clear();
    globalThis.window.history.pushState({}, '', '/login');
    root = createRoot(container);

    await act(async () => {
      root.render(React.createElement(App));
    });

    const loginInputs = await waitFor(() => {
      const els = globalThis.document.querySelectorAll('form input');
      return els.length >= 2 ? els : null;
    }, act);

    await act(async () => {
      setNativeInputValue(loginInputs[0], 'otp_user@sentinel.ai');
      setNativeInputValue(loginInputs[1], 'StrongPass123!');
    });

    const loginForm = globalThis.document.querySelector('form');
    await act(async () => {
      loginForm.dispatchEvent(new globalThis.Event('submit', { bubbles: true, cancelable: true }));
    });

    const verifyLink = await waitFor(() =>
      globalThis.document.querySelector('a[href="/verify-email"]')
    , act);
    assert.ok(verifyLink, 'Expected Verify Email link after 403 unverified login');
    assert.match(globalThis.document.body.textContent, /not verified/i);
  });

  await act(async () => {
    root.unmount();
  });
});
