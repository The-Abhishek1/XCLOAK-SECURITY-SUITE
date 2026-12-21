import type { Metadata } from 'next';
import './globals.css';
import { ThemeProvider } from '@/context/ThemeContext';
import { NotificationProvider } from '@/context/NotificationContext';
import { UserProvider } from '@/context/UserContext';
import Tour from '@/components/Tour';

export const metadata: Metadata = {
  title: 'Xcloak Security Suite',
  description: 'Self-Hosted Open-Source SOC — SIEM, EDR, SOAR & Android MDM',
  icons: {
    icon: [
      { url: '/xcloak-logo.svg', type: 'image/svg+xml' },
      { url: '/favicon.ico', sizes: '32x32' },
    ],
    shortcut: '/favicon.ico',
    apple: '/apple-touch-icon.png',
  },
};

// Runs before React hydrates / before first paint, so the correct theme
// is applied immediately — no flash of the wrong theme on refresh.
const THEME_INIT_SCRIPT = `
(function() {
  try {
    var saved = localStorage.getItem('xcloak-theme');
    var theme = saved === 'dark' || saved === 'light' ? saved : 'dark';
    document.documentElement.setAttribute('data-theme', theme);
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'dark');
  }
})();
`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" data-theme="dark" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body>
        <ThemeProvider>
          <NotificationProvider>
            <UserProvider>
              <Tour />
              {children}
            </UserProvider>
          </NotificationProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}
