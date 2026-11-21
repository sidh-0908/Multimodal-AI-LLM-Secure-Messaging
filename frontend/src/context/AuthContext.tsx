import {
  createContext,
  useContext,
  useState,
  useEffect,
  useCallback,
  type ReactNode,
} from 'react';

import type { User } from '@/types';

interface AuthContextValue {
  user: User | null;
  token: string | null;

  login: (
    user: User,
    token: string
  ) => void;

  logout: () => void;

  isAuthenticated: boolean;
  isRestoring: boolean;
}

const AuthContext =
  createContext<AuthContextValue | undefined>(
    undefined
  );

const USER_STORAGE_KEY =
  'securechat_user';

const TOKEN_STORAGE_KEY =
  'securechat_token';

export function AuthProvider({
  children,
}: {
  children: ReactNode;
}) {
  const [user, setUser] =
    useState<User | null>(null);

  const [token, setToken] =
    useState<string | null>(null);

  const [isRestoring, setIsRestoring] = useState(true);

  /* ==========================================================
     RESTORE AUTHENTICATION FROM LOCAL STORAGE
     ========================================================== */

  useEffect(() => {
    const clearStoredAuth = () => {
      try {
        localStorage.removeItem(USER_STORAGE_KEY);
        localStorage.removeItem(TOKEN_STORAGE_KEY);
      } catch {
        // Storage may be unavailable in restricted browser contexts.
      }
    };

    try {
      const storedUser = localStorage.getItem(USER_STORAGE_KEY);
      const storedToken = localStorage.getItem(TOKEN_STORAGE_KEY);

      if (!storedUser || !storedToken) {
        clearStoredAuth();
        return;
      }

      const parsedUser = JSON.parse(storedUser) as User;

      if (
        !Number.isInteger(parsedUser.user_id) ||
        parsedUser.user_id <= 0 ||
        typeof parsedUser.username !== 'string' ||
        !parsedUser.username.trim()
      ) {
        clearStoredAuth();
        return;
      }

      setUser(parsedUser);
      setToken(storedToken);
    } catch {
      clearStoredAuth();
    } finally {
      setIsRestoring(false);
    }
  }, []);

  useEffect(() => {
    const handleUnauthorized = () => {
      setUser(null);
      setToken(null);

      try {
        localStorage.removeItem(USER_STORAGE_KEY);
        localStorage.removeItem(TOKEN_STORAGE_KEY);
      } catch {
        // Storage may be unavailable in restricted browser contexts.
      }
    };

    window.addEventListener(
      'securechat:unauthorized',
      handleUnauthorized
    );

    return () => {
      window.removeEventListener(
        'securechat:unauthorized',
        handleUnauthorized
      );
    };
  }, []);

  /* ==========================================================
     LOGIN
     ========================================================== */

  const login = useCallback(
    (
      authenticatedUser: User,
      authenticatedToken: string
    ) => {
      setUser(authenticatedUser);
      setToken(authenticatedToken);

      localStorage.setItem(
        USER_STORAGE_KEY,
        JSON.stringify(authenticatedUser)
      );

      localStorage.setItem(
        TOKEN_STORAGE_KEY,
        authenticatedToken
      );
    },
    []
  );

  /* ==========================================================
     LOGOUT
     ========================================================== */

  const logout = useCallback(() => {
    setUser(null);
    setToken(null);

    localStorage.removeItem(
      USER_STORAGE_KEY
    );

    localStorage.removeItem(
      TOKEN_STORAGE_KEY
    );
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        login,
        logout,
        isAuthenticated: user !== null && token !== null,
        isRestoring,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

/* ============================================================
   USE AUTH
   ============================================================ */

export function useAuth() {
  const context =
    useContext(AuthContext);

  if (!context) {
    throw new Error(
      'useAuth must be used within AuthProvider'
    );
  }

  return context;
}
