import React, { useState, useEffect, useCallback } from 'react';
import {
  authLogin,
  authRegister,
  authVerifyEmail,
  authResendOtp,
  authDeleteAccount,
  authMe,
  authLogout,
} from '../services/api';
import { AuthContext } from './useAuth';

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
  const [authNotice, setAuthNotice] = useState(null);

  const clearAuthNotice = useCallback(() => {
    setAuthNotice(null);
  }, []);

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

  const persistSession = useCallback((accessToken, userData) => {
    localStorage.setItem('sentinel_token', accessToken);
    localStorage.setItem('sentinel_user', JSON.stringify(userData));
    setToken(accessToken);
    setUser(userData);
  }, []);

  const login = useCallback(async (email, password) => {
    const data = await authLogin(email, password);
    const { access_token, user: userData } = data;
    setAuthNotice(null);
    persistSession(access_token, userData);
    return userData;
  }, [persistSession]);

  const register = useCallback(async (name, email, password) => {
    const data = await authRegister(name, email, password);
    if (data?.verification_required || !data?.access_token) {
      return {
        verificationRequired: true,
        email: data?.user?.email || email,
        message: data?.message,
        expiresInSeconds: data?.expires_in_seconds ?? 300,
        resendCooldownSeconds: data?.resend_cooldown_seconds ?? 60,
        user: data?.user,
      };
    }

    persistSession(data.access_token, data.user);
    return {
      verificationRequired: false,
      user: data.user,
    };
  }, [persistSession]);

  const verifyEmail = useCallback(async (email, otp) => {
    const data = await authVerifyEmail(email, otp);
    if (data?.access_token && data?.user) {
      persistSession(data.access_token, data.user);
    }
    return data;
  }, [persistSession]);

  const resendOtp = useCallback(async (email) => {
    return await authResendOtp(email);
  }, []);

  const deleteAccount = useCallback(async (password, confirmation) => {
    const res = await authDeleteAccount(password, confirmation);
    setAuthNotice(
      res?.message || 'Your account has been permanently deleted and active sessions have been revoked.'
    );
    localStorage.removeItem('sentinel_token');
    localStorage.removeItem('sentinel_user');
    setToken(null);
    setUser(null);
    return res;
  }, []);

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
    verifyEmail,
    resendOtp,
    deleteAccount,
    authNotice,
    clearAuthNotice,
    logout,
    hasRole,
    isAdmin,
    isAnalyst,
    isViewer,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export default AuthProvider;
