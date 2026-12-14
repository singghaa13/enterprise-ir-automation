"use client";
import React, { createContext, useCallback, useContext, useEffect, useSyncExternalStore } from 'react';
import { useRouter } from 'next/navigation';
import { UNAUTHORIZED } from '@/lib/api';

interface AuthContextType {
  token: string | null;
  /** False until the saved token has been read from this browser. */
  ready: boolean;
  login: (token: string) => void;
  logout: () => void;
}

const TOKEN_KEY = 'token';
const TOKEN_CHANGED = 'eira:token-changed';

// The token lives in localStorage; reading it through useSyncExternalStore keeps
// server and client renders consistent and follows sign-outs in other tabs.
const subscribe = (onChange: () => void) => {
  window.addEventListener('storage', onChange);
  window.addEventListener(TOKEN_CHANGED, onChange);
  return () => {
    window.removeEventListener('storage', onChange);
    window.removeEventListener(TOKEN_CHANGED, onChange);
  };
};
const readToken = () => localStorage.getItem(TOKEN_KEY);
const readTokenOnServer = () => undefined;

const AuthContext = createContext<AuthContextType>({
  token: null,
  ready: false,
  login: () => {},
  logout: () => {},
});

export const AuthProvider = ({ children }: { children: React.ReactNode }) => {
  const stored = useSyncExternalStore<string | null | undefined>(subscribe, readToken, readTokenOnServer);
  const router = useRouter();

  const login = useCallback((newToken: string) => {
    localStorage.setItem(TOKEN_KEY, newToken);
    window.dispatchEvent(new Event(TOKEN_CHANGED));
    router.push('/dashboard');
  }, [router]);

  const logout = useCallback(() => {
    localStorage.removeItem(TOKEN_KEY);
    window.dispatchEvent(new Event(TOKEN_CHANGED));
    router.push('/');
  }, [router]);

  // Any API call rejected with 401 (expired or invalid token) signs the user out.
  useEffect(() => {
    window.addEventListener(UNAUTHORIZED, logout);
    return () => window.removeEventListener(UNAUTHORIZED, logout);
  }, [logout]);

  return (
    <AuthContext.Provider value={{ token: stored ?? null, ready: stored !== undefined, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => useContext(AuthContext);
