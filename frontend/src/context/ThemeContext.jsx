import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { ThemeContext } from './useTheme';

const THEME_STORAGE_KEY = 'sentinel_theme';

const getSystemTheme = () => {
  if (typeof window !== 'undefined' && window.matchMedia) {
    return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  return 'dark';
};

const readStoredPreference = () => {
  if (typeof window === 'undefined') return 'system';
  try {
    const val = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (val === 'dark' || val === 'light') return val;
  } catch {
    // Ignore storage read failures in restricted contexts
  }
  return 'system';
};

const applyThemeToDom = (resolvedTheme) => {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.dataset.theme = resolvedTheme;
  root.classList.toggle('dark', resolvedTheme === 'dark');
  root.style.colorScheme = resolvedTheme;
};

export const ThemeProvider = ({ children }) => {
  const [preference, setPreference] = useState(() => readStoredPreference());
  const [systemTheme, setSystemTheme] = useState(() => getSystemTheme());

  const theme = preference === 'system' ? systemTheme : preference;

  useEffect(() => {
    applyThemeToDom(theme);
  }, [theme]);

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return undefined;
    const media = window.matchMedia('(prefers-color-scheme: light)');
    const handleChange = () => {
      setSystemTheme(media.matches ? 'light' : 'dark');
    };
    media.addEventListener('change', handleChange);
    return () => media.removeEventListener('change', handleChange);
  }, []);

  const setTheme = useCallback((nextTheme) => {
    const normalized = nextTheme === 'light' || nextTheme === 'dark' ? nextTheme : 'system';
    setPreference(normalized);
    try {
      if (normalized === 'system') {
        window.localStorage.removeItem(THEME_STORAGE_KEY);
      } else {
        window.localStorage.setItem(THEME_STORAGE_KEY, normalized);
      }
    } catch {
      // Ignore storage write failures in restricted contexts
    }
    const resolved = normalized === 'system' ? getSystemTheme() : normalized;
    applyThemeToDom(resolved);
  }, []);

  const toggleTheme = useCallback(() => {
    const currentResolved = preference === 'system' ? getSystemTheme() : preference;
    setTheme(currentResolved === 'dark' ? 'light' : 'dark');
  }, [preference, setTheme]);

  const resetToSystem = useCallback(() => {
    setTheme('system');
  }, [setTheme]);

  const value = useMemo(
    () => ({
      theme,
      preference,
      isDark: theme === 'dark',
      isLight: theme === 'light',
      setTheme,
      toggleTheme,
      resetToSystem,
    }),
    [theme, preference, setTheme, toggleTheme, resetToSystem]
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
};
