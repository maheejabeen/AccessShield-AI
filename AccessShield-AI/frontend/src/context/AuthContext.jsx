import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { get, post, setUnauthorizedHandler, tokenStore } from '../api/client';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState(null);

  const clear = useCallback((reason) => {
    tokenStore.clear();
    setUser(null);
    if (reason === 'TOKEN_EXPIRED') setNotice('Your session expired. Please sign in again.');
    if (reason === 'SESSION_REVOKED') setNotice('Your session was ended (logged out or revoked by an administrator).');
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(clear);
    if (!tokenStore.get()) {
      setLoading(false);
      return;
    }
    get('/api/me')
      .then(setUser)
      .catch(() => clear())
      .finally(() => setLoading(false));
  }, [clear]);

  const acceptLogin = useCallback((res) => {
    tokenStore.set(res.token);
    setUser(res.user);
    setNotice(null);
  }, []);

  const logout = useCallback(async () => {
    try {
      await post('/api/auth/logout');
    } catch {
      /* ignore */
    }
    clear();
  }, [clear]);

  const refresh = useCallback(async () => {
    const u = await get('/api/me');
    setUser(u);
    return u;
  }, []);

  const value = useMemo(
    () => ({ user, loading, isAdmin: user?.role === 'ADMIN', acceptLogin, logout, refresh, notice, setNotice }),
    [user, loading, acceptLogin, logout, refresh, notice]
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
