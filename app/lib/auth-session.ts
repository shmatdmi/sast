export const SESSION_COOKIE = "codesentry_session";
export const SESSION_AGE_SECONDS = 60 * 60 * 12;

// Sessions use 32 random bytes encoded as unpadded base64url.
const SESSION_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function getCookieSessionToken(cookieHeader: string | null): string | null {
  for (const part of (cookieHeader ?? "").split(";")) {
    const [key, ...value] = part.trim().split("=");
    if (key !== SESSION_COOKIE) continue;
    try {
      const token = decodeURIComponent(value.join("="));
      return SESSION_TOKEN_PATTERN.test(token) ? token : null;
    } catch {
      return null;
    }
  }
  return null;
}

export function getRequestSessionToken(request: Request): string | null {
  const authorization = request.headers.get("authorization");
  // An explicit credential must never silently fall back to a browser session.
  if (authorization !== null) {
    const match = /^Bearer[ \t]+([A-Za-z0-9_-]{43})$/i.exec(authorization);
    return match?.[1] ?? null;
  }
  return getCookieSessionToken(request.headers.get("cookie"));
}
