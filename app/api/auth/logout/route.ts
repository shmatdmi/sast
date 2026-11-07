import { expiredSessionCookie, getRequestSessionToken, revokeSession } from "../../../lib/auth";

export async function POST(request: Request) {
  const token = getRequestSessionToken(request);
  if (token) await revokeSession(token);
  return new Response(null, { status: 204, headers: { "set-cookie": expiredSessionCookie() } });
}
