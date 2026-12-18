export function buildWebSocketURL(
  path: string,
  sameOrigin: boolean,
  searchParams: URLSearchParams,
): string {
  const configuredOrigin = process.env.NEXT_PUBLIC_WEBSOCKET_URL?.trim();
  let base: URL;

  if (configuredOrigin) {
    base = new URL(configuredOrigin, window.location.origin);
    if (base.protocol === 'http:') base.protocol = 'ws:';
    if (base.protocol === 'https:') base.protocol = 'wss:';
    if (base.protocol !== 'ws:' && base.protocol !== 'wss:') {
      throw new Error('NEXT_PUBLIC_WEBSOCKET_URL must use ws(s) or http(s)');
    }
  } else {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = sameOrigin ? window.location.host : `${window.location.hostname}:8080`;
    base = new URL(`${protocol}//${host}`);
  }

  const url = new URL(path, base);
  url.search = searchParams.toString();
  return url.toString();
}
