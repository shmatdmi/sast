import { eq } from "drizzle-orm";
import { getDb } from "../../../../db";
import { users } from "../../../../db/schema";
import { createSession, ensureInitialAdmin, normalizeUsername, SESSION_AGE_SECONDS, sessionCookie, verifyPassword } from "../../../lib/auth";

export async function POST(request: Request) {
  try {
    await ensureInitialAdmin();
    const body = await request.json() as { username?: unknown; password?: unknown };
    const username = typeof body.username === "string" ? normalizeUsername(body.username) : "";
    const password = typeof body.password === "string" ? body.password : "";
    const [user] = await getDb().select().from(users).where(eq(users.username, username)).limit(1);
    if (!user || !user.isActive || !(await verifyPassword(password, user.passwordHash))) return Response.json({ error: "Неверный логин или пароль" }, { status: 401 });
    const session = await createSession(user.id);
    await getDb().update(users).set({ lastLoginAt: new Date(), updatedAt: new Date() }).where(eq(users.id, user.id));
    return Response.json({
      ok: true,
      access_token: session.token,
      token_type: "Bearer",
      expires_in: SESSION_AGE_SECONDS,
      expires_at: session.expiresAt.toISOString(),
    }, { headers: {
      "set-cookie": sessionCookie(session.token, session.expiresAt),
      "cache-control": "no-store",
      "pragma": "no-cache",
    } });
  } catch (error) {
    console.error("Login failed", error);
    return Response.json({ error: error instanceof SyntaxError ? "Некорректный запрос" : "Авторизация временно недоступна" }, { status: error instanceof SyntaxError ? 400 : 503 });
  }
}
