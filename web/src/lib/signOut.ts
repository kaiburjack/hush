/**
 * Sign-out with feedback (M7): when the server says it couldn't revoke the session everywhere,
 * a notice is shown on the next page (after the navigation that sign-out always does).
 * sessionStorage: per tab, so it doesn't leak into other tabs or survive the browser.
 */
import { api } from "../api";

const KEY = "hush:logout-revocation-failed";

/** Signs out and returns where to go next. */
export async function signOut(logoutUrl: string): Promise<string> {
  const { redirect, revoked } = await api.logout(logoutUrl);
  try {
    if (revoked === false) sessionStorage.setItem(KEY, "1");
    else sessionStorage.removeItem(KEY);
  } catch {
    /* storage disabled: no notice */
  }
  return redirect;
}

/** Whether the last sign-out in this tab couldn't end the session on the server. */
export function revocationFailed(): boolean {
  try {
    return sessionStorage.getItem(KEY) === "1";
  } catch {
    return false;
  }
}

export function clearRevocationFailed() {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    /* ignore */
  }
}
