// Password gate for the whole review site, with its own sign-in page.
// Only SHA-256 values are kept here, never the password itself.
const PASSWORD_SHA256 = "b8f278f242cf2fee9e0f26617c8f1dfb6b547c8916ac07f55aac6a4eda3b39b4";
const COOKIE_NAME = "nsr_access_v2";
const COOKIE_VALUE = "540165f1d871f11b6bc89e8db93e90e8ac029c50fba6fb11685857976981d933";
const COOKIE_DAYS = 1;

async function sha256(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hasAccess(request) {
  const cookies = request.headers.get("cookie") || "";
  return cookies.split(";").some((c) => c.trim() === COOKIE_NAME + "=" + COOKIE_VALUE);
}

function page(error) {
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Netstar Companion – screen review</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Ubuntu:wght@400;500;700&display=swap" rel="stylesheet">
<style>
  *{box-sizing:border-box}
  html,body{height:100%;margin:0}
  body{font-family:Ubuntu,system-ui,-apple-system,"Segoe UI",sans-serif;color:#140047;
    background:#0B0230;background-image:radial-gradient(900px 600px at 80% -10%,rgba(31,126,242,.45),transparent 60%),radial-gradient(700px 500px at 0% 110%,rgba(31,126,242,.28),transparent 60%);
    display:grid;place-items:center;padding:24px}
  .card{width:100%;max-width:400px;background:#fff;border-radius:24px;padding:36px 32px 30px;box-shadow:0 30px 80px rgba(0,0,0,.35)}
  .brand{display:flex;flex-direction:column;align-items:center;margin-bottom:26px}
  .brand b{font-size:26px;letter-spacing:1.5px;font-weight:700;line-height:1;padding-bottom:6px;border-bottom:4px solid #1F7EF2}
  .brand span{margin-top:9px;font-size:10px;letter-spacing:5px;color:#6B6690}
  h1{font-size:20px;margin:0 0 6px;text-align:center}
  p{margin:0 0 22px;text-align:center;color:#6B6690;font-size:14.5px;line-height:1.5}
  label{display:block;font-size:11px;font-weight:700;letter-spacing:1.3px;color:#6B6690;margin:0 0 7px}
  input{width:100%;height:52px;border:1.5px solid #E1DFEC;border-radius:14px;padding:0 16px;font:inherit;font-size:16px;color:#140047;background:#F8F9FC;outline:none}
  input:focus{border-color:#1F7EF2;background:#fff;box-shadow:0 0 0 4px rgba(31,126,242,.15)}
  input[aria-invalid="true"]{border-color:#D92D20}
  .err{margin:9px 0 0;color:#B42318;font-size:13.5px;text-align:left}
  button{width:100%;height:52px;margin-top:18px;border:0;border-radius:14px;background:#140047;color:#fff;font:inherit;font-size:16px;font-weight:700;cursor:pointer}
  button:hover{background:#22096b}
  button:focus-visible{outline:3px solid #1F7EF2;outline-offset:2px}
  small{display:block;margin-top:20px;text-align:center;color:#8A85A6;font-size:12.5px}
</style>
</head>
<body>
  <main class="card">
    <div class="brand"><b>NETSTAR</b><span>COMPANION</span></div>
    <h1>Screen review</h1>
    <p>This review is private. Enter the password you were given to continue.</p>
    <form method="post" autocomplete="off">
      <input type="hidden" name="hash" id="hash">
      <label for="pw">PASSWORD</label>
      <input id="pw" name="password" type="password" required autofocus autocomplete="current-password" ${error ? 'aria-invalid="true" aria-describedby="err"' : ""}>
      ${error ? '<div class="err" id="err" role="alert">That password is not right. Please try again.</div>' : ""}
      <button type="submit">View the review</button>
    </form>
    <small>Need access? Ask the Versovate team for the password.</small>
  </main>
  <script>document.getElementById("hash").value = location.hash;</script>
</body>
</html>`;
  return new Response(html, {
    status: error ? 401 : 200,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}

export default async (request, context) => {
  if (hasAccess(request)) return context.next();

  if (request.method === "POST") {
    let password = "", hash = "";
    try {
      const form = await request.formData();
      password = String(form.get("password") || "");
      hash = String(form.get("hash") || "");
    } catch {
      // treated as a wrong password below
    }
    if ((await sha256(password)) === PASSWORD_SHA256) {
      const url = new URL(request.url);
      const safeHash = /^#[A-Za-z0-9_-]{1,40}$/.test(hash) ? hash : "";
      return new Response(null, {
        status: 303,
        headers: {
          location: url.pathname + safeHash,
          "set-cookie": COOKIE_NAME + "=" + COOKIE_VALUE + "; Path=/; Max-Age=" + COOKIE_DAYS * 86400 + "; HttpOnly; Secure; SameSite=Lax",
          "cache-control": "no-store",
        },
      });
    }
    return page(true);
  }

  return page(false);
};
