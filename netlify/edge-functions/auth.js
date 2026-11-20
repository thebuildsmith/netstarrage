// Password gate for the whole review site. Only the SHA-256 of the password is kept here.
// The browser shows its own sign-in box: any username, then the password.
const PASSWORD_SHA256 = "b8f278f242cf2fee9e0f26617c8f1dfb6b547c8916ac07f55aac6a4eda3b39b4";

async function sha256(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export default async (request, context) => {
  const header = request.headers.get("authorization") || "";
  if (header.startsWith("Basic ")) {
    try {
      const decoded = atob(header.slice(6));
      const password = decoded.slice(decoded.indexOf(":") + 1);
      if ((await sha256(password)) === PASSWORD_SHA256) return context.next();
    } catch {
      // fall through to the prompt
    }
  }
  return new Response("Password required.", {
    status: 401,
    headers: { "WWW-Authenticate": 'Basic realm="Netstar Companion screen review", charset="UTF-8"' },
  });
};
