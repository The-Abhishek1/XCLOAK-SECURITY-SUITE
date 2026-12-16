'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';

// The JWT lives in an httpOnly cookie, invisible to JavaScript.
// We detect login state from the companion `logged_in=1` cookie which the
// backend sets at the same time — it carries no sensitive data.
const hasLoggedInCookie = (): boolean =>
  typeof document !== 'undefined' &&
  document.cookie.split(';').some(c => c.trim().startsWith('logged_in='));

export const isAuthenticated = (): boolean => {
  if (typeof window === 'undefined') return false;
  return hasLoggedInCookie();
};

// Token is httpOnly — JavaScript cannot read it. Returns null always.
// Kept as a no-op export so callers that were updated elsewhere don't break.
export const getToken = (): string | null => null;

export const logout = async (): Promise<void> => {
  if (typeof window === 'undefined') return;
  try {
    const response = await fetch('/api/auth/refresh/logout', { method: 'POST', credentials: 'same-origin' });
    if (response.ok) {
      window.location.replace('/login');
      return;
    }
  } catch {
    // Keep the page open so the user can retry after the connection recovers.
  }
  window.alert('Could not sign out. Try again when the server is reachable.');
};

export const useAuth = () => {
  const router = useRouter();
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    if (!hasLoggedInCookie()) {
      router.push('/login');
    }
    setIsLoading(false);
  }, [router]);

  return { isLoading };
};
