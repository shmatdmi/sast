import assert from "node:assert/strict";
import { test } from "node:test";
import { randomBytes } from "node:crypto";
import { getCookieSessionToken, getRequestSessionToken } from "../app/lib/auth-session.ts";

const token = randomBytes(32).toString("base64url");
const cookieToken = randomBytes(32).toString("base64url");
const request = (headers: HeadersInit = {}) => new Request("http://localhost/api/scans", { headers });

test("API accepts a Bearer token without a cookie and treats the scheme case-insensitively", () => {
  for (const scheme of ["Bearer", "bearer", "BEARER"]) {
    assert.equal(getRequestSessionToken(request({ authorization: `${scheme} ${token}` })), token);
  }
});

test("browser cookie authentication remains available when Authorization is absent", () => {
  assert.equal(getRequestSessionToken(request({ cookie: `other=value; codesentry_session=${cookieToken}` })), cookieToken);
  assert.equal(getRequestSessionToken(request()), null);
});

test("an explicit Authorization header takes precedence even when it is invalid", () => {
  const cookie = `codesentry_session=${cookieToken}`;
  assert.equal(getRequestSessionToken(request({ cookie, authorization: `Bearer ${token}` })), token);
  for (const authorization of ["", "Basic abc", "Bearer", "Bearer forged", `Bearer ${token} extra`, `Bearer ${token}, Bearer ${cookieToken}`]) {
    assert.equal(getRequestSessionToken(request({ cookie, authorization })), null);
  }
});

test("malformed and invalid session cookies are rejected without throwing", () => {
  for (const cookie of [null, "", "codesentry_session=%", "codesentry_session=forged", "codesentry_session=", `codesentry_session=${token}=`]) {
    assert.equal(getCookieSessionToken(cookie), null);
  }
});

test("tokens in query parameters do not authenticate API requests", () => {
  assert.equal(getRequestSessionToken(new Request(`http://localhost/api/scans?access_token=${token}`)), null);
});
