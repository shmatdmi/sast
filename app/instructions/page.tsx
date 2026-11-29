import { headers } from "next/headers";
import Instructions from "../components/Instructions";
import LoginPage from "../components/LoginPage";
import { getUserFromCookie } from "../lib/auth";

export default async function InstructionsPage() {
  const user = await getUserFromCookie((await headers()).get("cookie"));
  return user ? <Instructions user={user} /> : <LoginPage />;
}
