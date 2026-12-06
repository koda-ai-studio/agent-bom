/** Fired when a data request is refused for authentication: the session this page started with has ended. */
export const SESSION_EXPIRED_EVENT = "agent-bom:session-expired";

/** The session probe and sign-in calls report their own outcome; every other 401 means the session lapsed. */
export function notifySessionExpired(url: string | undefined) {
  if (typeof window === "undefined" || !url || /\/v1\/auth\//.test(url)) return;
  window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT));
}
