export function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Only accept same-origin relative paths beginning with /authorize? as a
 * post-login destination. Prevents open redirects through the login form.
 */
export function safeAuthorizeReturnTo(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const candidate = value.trim();
  if (!candidate.startsWith("/authorize?")) return null;
  try {
    const parsed = new URL(candidate, "https://sso-return.invalid");
    if (parsed.origin !== "https://sso-return.invalid") return null;
    if (parsed.pathname !== "/authorize") return null;
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return null;
  }
}

export function formatTimestamp(seconds: number): string {
  try {
    return new Date(seconds * 1000).toLocaleString("zh-CN", {
      timeZone: "Asia/Shanghai",
      hour12: false,
    });
  } catch {
    return new Date(seconds * 1000).toISOString();
  }
}