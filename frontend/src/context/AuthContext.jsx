import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { authLogin, authRegister, authMe, authLogout } from '../services/api';

const AuthContext = createContext(null);

export const AuthProvider = ({ children }) => {
  const [token, setToken] = useState(() => localStorage.getItem('sentinel_token') || null);
  const [user, setUser] = useState(() => {
    try {
      const saved = localStorage.getItem('sentinel_user');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [isLoading, setIsLoading] = useState(true);

  // Verify token on initial mount
  useEffect(() => {
    const verifyToken = async () => {
      const savedToken = localStorage.getItem('sentinel_token');
      if (!savedToken) {
        setIsLoading(false);
        return;
      }

      try {
        const userData = await authMe();
        setUser(userData);
        localStorage.setItem('sentinel_user', JSON.stringify(userData));
      } catch (err) {
        console.warn('Session verification failed, logging out:', err.message);
        localStorage.removeItem('sentinel_token');
        localStorage.removeItem('sentinel_user');
        setToken(null);
        setUser(null);
      } finally {
        setIsLoading(false);
      }
    };

    verifyToken();
  }, []);

  const login = useCallback(async (email, password) => {
    const data = await authLogin(email, password);
    const { access_token, user: userData } = data;

    localStorage.setItem('sentinel_token', access_token);
    localStorage.setItem('sentinel_user', JSON.stringify(userData));
    setToken(access_token);
    setUser(userData);
    return userData;
  }, []);

  const register = useCallback(async (name, email, password) => {
    const res = await authRegister(name, email, password);
    // After successful registration, perform login
    return await login(email, password);
  }, [login]);

  const logout = useCallback(async () => {
    try {
      await authLogout();
    } catch {
      // Ignore network errors on logout
    } finally {
      localStorage.removeItem('sentinel_token');
      localStorage.removeItem('sentinel_user');
      setToken(null);
      setUser(null);
    }
  }, []);

  const hasRole = useCallback((...allowedRoles) => {
    if (!user || !user.role) return false;
    return allowedRoles.includes(user.role.toUpperCase());
  }, [user]);

  const isAdmin = user?.role?.toUpperCase() === 'ADMIN';
  const isAnalyst = user?.role?.toUpperCase() === 'ANALYST' || isAdmin;
  const isViewer = user?.role?.toUpperCase() === 'VIEWER';

  const value = {
    user,
    token,
    isAuthenticated: !!token && !!user,
    isLoading,
    login,
    register,
    logout,
    hasRole,
    isAdmin,
    isAnalyst,
    isViewer,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

export default AuthContext;
