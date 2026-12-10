import { createContext, useContext, useState, useEffect, useCallback } from 'react';
import type { ReactNode } from 'react';
import { authApi, setCsrfToken } from './api';

interface User {
  id: string;
  email: string;
  username: string;
  name: string;
  avatarUrl?: string;
  isVerified?: boolean;
}

interface AuthContextType {
  user: User | null;
  login: (email: string, password: string) => Promise<{ mfaToken?: string }>;
  completeMfa: (mfaToken: string, secondFactor: { code?: string; recoveryCode?: string }) => Promise<void>;
  register: (email: string, username: string, password: string, name: string) => Promise<void>;
  logout: () => Promise<void>;
  isLoading: boolean;
}

const AuthContext = createContext<AuthContextType | null>(null);

// The session itself lives in an httpOnly cookie the page cannot read. The only things held here are the user's public
// profile and the CSRF token (in memory only). Tokens from older versions of the app are removed from localStorage.
const LEGACY_KEYS = ['encryptus_token', 'encryptus_user'];

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const clear = useCallback(() => {
    setCsrfToken(null);
    setUser(null);
  }, []);

  useEffect(() => {
    LEGACY_KEYS.forEach((k) => localStorage.removeItem(k));
    let alive = true;
    authApi
      .session()
      .then((res) => {
        if (!alive) return;
        setCsrfToken(res.data.csrfToken);
        setUser(res.data.user);
      })
      .catch(() => { if (alive) clear(); })
      .finally(() => { if (alive) setIsLoading(false); });
    const onExpired = () => clear();
    window.addEventListener('encryptus:unauthenticated', onExpired);
    return () => { alive = false; window.removeEventListener('encryptus:unauthenticated', onExpired); };
  }, [clear]);

  const establish = (data: { user: User; csrfToken: string }) => {
    setCsrfToken(data.csrfToken);
    setUser(data.user);
  };

  /** Resolves with `{ mfaToken }` when a second factor is required (no session exists yet); otherwise signs in. */
  const login = async (email: string, password: string): Promise<{ mfaToken?: string }> => {
    const res = await authApi.login({ email, password });
    if (res.data.mfaRequired) return { mfaToken: res.data.mfaToken as string };
    establish(res.data);
    return {};
  };

  const completeMfa = async (mfaToken: string, secondFactor: { code?: string; recoveryCode?: string }) => {
    const res = await authApi.mfaVerify({ mfaToken, ...secondFactor });
    establish(res.data);
  };

  const register = async (email: string, username: string, password: string, name: string) => {
    const res = await authApi.register({ email, username, password, name });
    establish(res.data);
  };

  const logout = async () => {
    try { await authApi.logout(); } catch { /* the server may already have ended the session */ }
    clear();
  };

  return (
    <AuthContext.Provider value={{ user, login, completeMfa, register, logout, isLoading }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be inside AuthProvider');
  return ctx;
}
