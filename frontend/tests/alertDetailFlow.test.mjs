import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import React, { act } from 'react';
import { createRoot } from 'react-dom/client';
import { MemoryRouter, Routes, Route } from 'react-router-dom';
import { JSDOM } from 'jsdom';
import { createServer } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, '..');

function installDomGlobals(url = 'http://localhost:5173/alerts') {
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

async function waitFor(predicate, timeoutMs = 4000, stepMs = 20) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = predicate();
    if (res) return res;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, stepMs));
    });
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

const SAMPLE_ALERT_ID = '6b1299cdaaf5f4e0d6921fec';

const SAMPLE_ALERT = {
  alert_id: SAMPLE_ALERT_ID,
  user_id: 'CERT_USER_042',
  date: '2026-12-04',
  anomaly_score: 91.4,
  severity: 'CRITICAL',
  status: 'OPEN',
  is_anomaly: true,
  is_simulated: false,
  source: 'CERT_INGESTION',
  alert_type: 'ANOMALY_ALERT',
  summary_reason: 'Spike in removable media connections and off-hours file transfers.',
  behavioral_deviations: [
    {
      feature: 'usb_connect_count',
      current_value: 7,
      training_mean: 0.4,
      std_deviation: 4.8,
    },
  ],
  features: {
    login_count: 14,
    usb_connect_count: 7,
    files_copied: 85,
  },
  incident_brief: {
    incident_summary: 'Employee CERT_USER_042 mounted 7 USB devices and copied 85 files.',
    risk_explanation: 'Elevated potential data exfiltration risk.',
    key_indicators: ['usb_connect_count exceeded baseline by +4.8 sigma'],
    behavioral_story: 'Sustained off-hours USB usage followed by bulk file copy.',
    possible_risk_categories: ['data_exfiltration'],
    recommended_investigation_steps: ['Inspect DLP USB serial logs'],
    confidence: 'high',
    disclaimer: 'AI-assisted triage brief.',
  },
};

const SAMPLE_USER = {
  user_id: 'USR_ANALYST_1',
  name: 'SOC Analyst',
  email: 'analyst@sentinel.ai',
  role: 'ANALYST',
  is_active: true,
};

test('Alerts Queue Investigate flow passes exact alertId route param, calls API, and handles 404/invalid IDs', async (t) => {
  const domEnv = installDomGlobals('http://localhost:5173/alerts');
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

  const { default: apiClient } = await vite.ssrLoadModule('/src/services/api.js');
  const { default: App } = await vite.ssrLoadModule('/src/App.jsx');
  const { AlertDetailPage } = await vite.ssrLoadModule('/src/pages/AlertDetailPage.jsx');
  const { AuthContext } = await vite.ssrLoadModule('/src/context/useAuth.js');
  const { ThemeProvider } = await vite.ssrLoadModule('/src/context/ThemeContext.jsx');

  globalThis.localStorage.setItem('sentinel_token', 'test-jwt-token');
  globalThis.localStorage.setItem('sentinel_user', JSON.stringify(SAMPLE_USER));

  const apiRequests = [];
  apiClient.defaults.adapter = async (config) => {
    const reqUrl = String(config.url || '');
    apiRequests.push({ method: (config.method || 'get').toUpperCase(), url: reqUrl });

    if (reqUrl === '/auth/me') {
      return { status: 200, statusText: 'OK', headers: {}, config, data: SAMPLE_USER };
    }
    if (reqUrl === '/health') {
      return {
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
        data: { status: 'healthy', ml_model: true, mongodb: true, gemini: true },
      };
    }
    if (reqUrl === '/alerts' || reqUrl.startsWith('/alerts?')) {
      return {
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
        data: { items: [SAMPLE_ALERT], total: 1, page: 1, pages: 1 },
      };
    }
    if (reqUrl === `/alerts/${SAMPLE_ALERT_ID}`) {
      return { status: 200, statusText: 'OK', headers: {}, config, data: SAMPLE_ALERT };
    }
    if (reqUrl.startsWith('/alerts/')) {
      const missingId = reqUrl.replace('/alerts/', '');
      const err = new Error('Request failed with status code 404');
      err.config = config;
      err.response = {
        status: 404,
        statusText: 'Not Found',
        headers: {},
        config,
        data: { detail: `Alert '${missingId}' not found.` },
      };
      throw err;
    }
    return { status: 200, statusText: 'OK', headers: {}, config, data: {} };
  };

  const container = globalThis.document.getElementById('root');
  let root = createRoot(container);

  await t.test('opening Investigate from Alerts Queue loads exact alert ID and renders details', async () => {
    await act(async () => {
      root.render(React.createElement(App));
    });

    const investigateLink = await waitFor(() =>
      Array.from(
        globalThis.document.querySelectorAll(`a[href="/alerts/${SAMPLE_ALERT_ID}"]`)
      ).find((el) => el.textContent.includes('Investigate'))
    );
    assert.ok(investigateLink, 'Expected Alerts Queue Investigate button link to /alerts/:alertId');

    await act(async () => {
      investigateLink.dispatchEvent(
        new globalThis.MouseEvent('click', { bubbles: true, cancelable: true, button: 0 })
      );
    });

    assert.equal(globalThis.window.location.pathname, `/alerts/${SAMPLE_ALERT_ID}`);

    await waitFor(() =>
      globalThis.document.body.textContent.includes('Behavioral anomaly dossier for employee CERT_USER_042')
    );

    const detailCalls = apiRequests.filter((r) => r.url.startsWith(`/alerts/${SAMPLE_ALERT_ID}`));
    assert.equal(detailCalls.length, 1, 'Expected exactly one detail API request with the alert ID');
    assert.equal(
      apiRequests.some((r) => r.url.includes('/alerts/undefined')),
      false,
      'Must never send /alerts/undefined to the backend'
    );

    const text = globalThis.document.body.textContent;
    assert.match(text, /6b1299cdaaf5f4e0d6921fec/);
    assert.match(text, /CERT_USER_042/);
    assert.match(text, /91\.4/);
    assert.match(text, /usb_connect_count/);
    assert.match(text, /Employee CERT_USER_042 mounted 7 USB devices/);
  });

  await t.test('genuinely nonexistent alert ID passes the requested ID and renders 404 error', async () => {
    await act(async () => {
      root.unmount();
    });
    apiRequests.length = 0;
    const nonexistentId = 'nonexistent_alert_999';
    globalThis.window.history.pushState({}, '', `/alerts/${nonexistentId}`);
    root = createRoot(container);

    await act(async () => {
      root.render(React.createElement(App));
    });

    await waitFor(() =>
      globalThis.document.body.textContent.includes(`Alert '${nonexistentId}' not found.`)
    );

    assert.equal(
      apiRequests.some((r) => r.url === `/alerts/${nonexistentId}`),
      true,
      'Expected API call to use the nonexistent alert ID directly'
    );
    assert.equal(
      apiRequests.some((r) => r.url.includes('/alerts/undefined')),
      false
    );
    assert.match(globalThis.document.body.textContent, /System Communication Error/);
  });

  await t.test('invalid/undefined route param fails safely client-side without calling API', async () => {
    apiRequests.length = 0;

    await act(async () => {
      root.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(
            AuthContext.Provider,
            {
              value: {
                user: SAMPLE_USER,
                token: 'test-jwt-token',
                isAuthenticated: true,
                isLoading: false,
                isAdmin: false,
                isAnalyst: true,
                isViewer: false,
                hasRole: () => true,
              },
            },
            React.createElement(
              MemoryRouter,
              { initialEntries: ['/alerts/undefined'] },
              React.createElement(
                Routes,
                null,
                React.createElement(Route, {
                  path: '/alerts/:alertId',
                  element: React.createElement(AlertDetailPage),
                })
              )
            )
          )
        )
      );
    });

    await waitFor(() =>
      globalThis.document.body.textContent.includes('Alert identifier is missing or invalid.')
    );
    assert.equal(apiRequests.length, 0, 'Must not fire API request when alertId is "undefined"');
  });

  await act(async () => {
    root.unmount();
  });
});
