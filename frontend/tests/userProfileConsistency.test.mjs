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

function installDomGlobals(url = 'http://localhost:5173/users/DLM0051') {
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

const ANALYST_USER = {
  user_id: 'USR_ANALYST_1',
  name: 'SOC Analyst',
  email: 'analyst@sentinel.ai',
  role: 'ANALYST',
  is_active: true,
};

test('UserProfilePage displays peak_anomaly_score, unified risk_score, safe empty state, and non-alert trajectory dates', async (t) => {
  const domEnv = installDomGlobals();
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
  const { default: UserProfilePage } = await vite.ssrLoadModule('/src/pages/UserProfilePage.jsx');
  const { AuthContext } = await vite.ssrLoadModule('/src/context/useAuth.js');
  const { ThemeProvider } = await vite.ssrLoadModule('/src/context/ThemeContext.jsx');

  globalThis.localStorage.setItem('sentinel_token', 'test-jwt-token');

  const TREND_POINTS = [
    {
      date: '2011-04-29',
      anomaly_score: 86.56,
      risk_score: 86.6,
      alert_count: 1,
    },
    {
      date: '2011-05-03',
      anomaly_score: null,
      risk_score: 10.0,
      alert_count: 0,
    },
    {
      date: '2011-05-10',
      anomaly_score: null,
      risk_score: 0.0,
      alert_count: 0,
    },
    {
      date: '2011-05-16',
      anomaly_score: null,
      risk_score: 10.0,
      alert_count: 0,
    },
  ];

  let activeMode = 'DLM0051';

  apiClient.defaults.adapter = async (config) => {
    const reqUrl = String(config.url || '');

    if (activeMode === 'ZERO_ALERTS') {
      if (reqUrl === '/users/CLEAN001') {
        return {
          status: 200,
          statusText: 'OK',
          headers: {},
          config,
          data: {
            user_id: 'CLEAN001',
            risk_score: 0.0,
            risk_level: 'LOW',
            total_alerts: 0,
            critical_alerts: 0,
            high_alerts: 0,
            anomaly_count: 0,
            first_observed: '2011-04-01',
            last_activity: '2011-05-16',
            peak_anomaly_score: null,
            latest_anomaly_score: null,
            risk_components: { severity: 0.0, recency: 0.0, frequency: 0.0, deviation: 0.0 },
            top_behavioral_indicators: [],
          },
        };
      }
      if (reqUrl.includes('/risk-trend')) {
        return {
          status: 200,
          statusText: 'OK',
          headers: {},
          config,
          data: {
            user_id: 'CLEAN001',
            window: '30d',
            trend: TREND_POINTS.slice(1), // only non-alert days
          },
        };
      }
    }

    if (reqUrl === '/users/DLM0051') {
      return {
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
        data: {
          user_id: 'DLM0051',
          risk_score: 96.6,
          risk_level: 'CRITICAL',
          total_alerts: 7,
          critical_alerts: 3,
          high_alerts: 4,
          anomaly_count: 7,
          first_observed: '2010-01-03',
          last_activity: '2011-05-16',
          latest_anomaly: '2011-04-29',
          peak_anomaly_score: 99.19,
          latest_anomaly_score: 86.56,
          risk_components: { severity: 35.0, recency: 21.6, frequency: 25.0, deviation: 15.0 },
          top_behavioral_indicators: [],
        },
      };
    }

    if (reqUrl === '/users/DLM0051/behavior') {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { user_id: 'DLM0051', observations_count: 436, baselines: [] } };
    }
    if (reqUrl === '/users/DLM0051/feature-deviations') {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { user_id: 'DLM0051', deviations: [] } };
    }
    if (reqUrl.includes('/risk-trend')) {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { user_id: 'DLM0051', window: '30d', trend: TREND_POINTS } };
    }
    if (reqUrl.includes('/alerts')) {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { items: [], total: 0 } };
    }
    if (reqUrl.includes('/timeline')) {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { events: [] } };
    }
    if (reqUrl.includes('/cases')) {
      return { status: 200, statusText: 'OK', headers: {}, config, data: { items: [] } };
    }
    return { status: 200, statusText: 'OK', headers: {}, config, data: {} };
  };

  const renderProfile = (routePath) =>
    React.createElement(
      ThemeProvider,
      null,
      React.createElement(
        AuthContext.Provider,
        {
          value: {
            user: ANALYST_USER,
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
          { initialEntries: [routePath] },
          React.createElement(
            Routes,
            null,
            React.createElement(Route, {
              path: '/users/:userId',
              element: React.createElement(UserProfilePage),
            })
          )
        )
      )
    );

  const container = globalThis.document.getElementById('root');
  let root = createRoot(container);

  await t.test('renders peak_anomaly_score (99.19) separately from latest_anomaly_score (86.56) and composite 96.6', async () => {
    activeMode = 'DLM0051';
    await act(async () => {
      root.render(renderProfile('/users/DLM0051'));
    });

    await waitFor(() => globalThis.document.body.textContent.includes('Peak ML Anomaly Score'));

    const text = globalThis.document.body.textContent;
    assert.match(text, /96\.6/);
    assert.match(text, /99\.19/);
    assert.doesNotMatch(text, /Peak ML Anomaly Score\s*86\.56/);
    // Chart subtitle & null anomaly retention verified; non-alert dates remain in trajectory
    assert.match(text, /non-alert days remain null/);
    // Must not contain any fabricated anomaly alerts when alerts list is empty
    assert.match(text, /No security alerts on record for this user\./);
  });

  await t.test('handles users without alerts safely with zero peak/composite risk and renders non-alert chart container', async () => {
    await act(async () => {
      root.unmount();
    });
    activeMode = 'ZERO_ALERTS';
    root = createRoot(container);
    await act(async () => {
      root.render(renderProfile('/users/CLEAN001'));
    });

    await waitFor(() => globalThis.document.body.textContent.includes('Profile: CLEAN001'));

    const text = globalThis.document.body.textContent;
    assert.match(text, /0\.0/);
    assert.match(text, /0\.00/);
    // Trajectory card must render the chart wrapper (NOT the empty state message) when non-alert days exist
    assert.equal(
      text.includes('No historical trend records found in the specified window.'),
      false,
      'Non-alert dates in trend must render chart instead of empty placeholder'
    );
  });

  await act(async () => {
    root.unmount();
  });
});
