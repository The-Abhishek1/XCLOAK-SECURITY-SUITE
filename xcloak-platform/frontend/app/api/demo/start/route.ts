import { NextRequest, NextResponse } from 'next/server';

const IS_DEMO_ONLY = process.env.NEXT_PUBLIC_DEMO_ONLY === 'true';

function isSameOrigin(request: NextRequest): boolean {
  const expectedHost = (
    request.headers.get('x-forwarded-host') ||
    request.headers.get('host') ||
    request.nextUrl.host
  )
    .split(',')[0]
    .trim()
    .toLowerCase();

  if (!expectedHost) return false;

  const candidate = request.headers.get('origin') || request.headers.get('referer');
  if (!candidate) return false;

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return false;
    }
    return parsed.host.toLowerCase() === expectedHost;
  } catch {
    return false;
  }
}

export async function GET() {
  if (!IS_DEMO_ONLY) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }
  return NextResponse.json(
    { error: 'Method not allowed' },
    { status: 405, headers: { Allow: 'POST' } },
  );
}

// Sets the demo auth cookies that middleware checks, restricted to demo-only
// deployments and same-origin POST requests.
export async function POST(request: NextRequest) {
  if (!IS_DEMO_ONLY) {
    const backend = (process.env.BACKEND_INTERNAL_URL || 'http://localhost:8080').replace(/\/+$/, '');
    try {
      const upstream = await fetch(`${backend}/api/demo/start`, {
        method: 'POST',
        headers: {
          cookie: request.headers.get('cookie') || '',
          'x-forwarded-for': request.headers.get('x-forwarded-for') || '',
        },
        redirect: 'manual',
      });
      const body = await upstream.text();
      const res = new NextResponse(body, {
        status: upstream.status,
        headers: { 'content-type': upstream.headers.get('content-type') || 'application/json' },
      });
      const setCookies = typeof upstream.headers.getSetCookie === 'function'
        ? upstream.headers.getSetCookie()
        : (upstream.headers.get('set-cookie') ? [upstream.headers.get('set-cookie') as string] : []);
      for (const c of setCookies) {
        res.headers.append('set-cookie', c);
      }
      return res;
    } catch {
      return NextResponse.json({ error: 'Demo mode is not available' }, { status: 404 });
    }
  }

  if (!isSameOrigin(request)) {
    return NextResponse.json({ error: 'Cross-origin request rejected' }, { status: 403 });
  }

  // Never clobber an active non-demo session cookie.
  const existingToken = request.cookies.get('token')?.value;
  const existingDemo  = request.cookies.get('demo_mode')?.value === '1';
  if (existingToken && existingToken !== 'demo-static-token' && !existingDemo) {
    return NextResponse.json({ error: 'Active session already exists' }, { status: 409 });
  }

  const res = NextResponse.json({ ok: true });
  const isProd = process.env.NODE_ENV === 'production';

  const cookieOpts = {
    path:     '/',
    httpOnly: false,
    sameSite: 'lax' as const,
    secure:   isProd,
    maxAge:   60 * 60 * 8, // 8 hours
  };

  // middleware.ts reads the `token` cookie to decide if the user is authed
  res.cookies.set('token',     'demo-static-token', { ...cookieOpts, httpOnly: true });
  res.cookies.set('logged_in', '1',                 cookieOpts);
  res.cookies.set('demo_mode', '1',                 cookieOpts);

  return res;
}
