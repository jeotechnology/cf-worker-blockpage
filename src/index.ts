import { JEO_LOGO } from "./assets";
import { identityMiddleware, AuthContext } from "./auth/identity";

/**
 * Unified Cloudflare Worker for Custom Features
 * Now with OIDC Identity Protection, JEO Design DNA & Security Hardening
 */

interface ExecutionContext {
  waitUntil(promise: Promise<any>): void;
  passThroughOnException(): void;
}

const ONE_YEAR = 60 * 60 * 24 * 365;

function escapeHtml(str: string): string {
  return str.replace(/[&<>"']/g, (m) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  }[m] || m));
}

function applySecurityHeaders(response: Response): Response {
  const newResponse = new Response(response.body, response);
  newResponse.headers.set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; frame-ancestors 'none';");
  newResponse.headers.set("X-Frame-Options", "DENY");
  newResponse.headers.set("X-Content-Type-Options", "nosniff");
  newResponse.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  newResponse.headers.set("Strict-Transport-Security", `max-age=${ONE_YEAR}; includeSubDomains; preload`);
  return newResponse;
}

export default {
  async fetch(request: Request, env: any, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // 0. API Routes
    if (path === "/api/request-access" && method === "POST") {
      const auth: AuthContext = await identityMiddleware(request, env);
      if (!auth.isAuthenticated) {
        return new Response(JSON.stringify({ error: "Unauthorized" }), { 
          status: 401, 
          headers: { "Content-Type": "application/json" } 
        });
      }

      try {
        const data: any = await request.json();
        const rayId = request.headers.get("cf-ray") || "Unknown";
        
        const success = await sendAccessRequestEmail(auth, data, rayId, env);
        
        return new Response(JSON.stringify({ success }), { 
          status: success ? 200 : 500,
          headers: { "Content-Type": "application/json" } 
        });
      } catch (err) {
        return new Response(JSON.stringify({ error: "Invalid Request" }), { 
          status: 400,
          headers: { "Content-Type": "application/json" } 
        });
      }
    }

    // 1. Public Routes
    if (path === "/health") {
      const resp = new Response(JSON.stringify({ status: "ok", timestamp: new Date().toISOString() }), {
        headers: { "Content-Type": "application/json" },
      });
      return applySecurityHeaders(resp);
    }

    // 2. Identity Middleware (Optional for the block page)
    const auth: AuthContext = await identityMiddleware(request, env);

    // 3. Handle Explicit Authentication Request (Only if specifically requested)
    if (url.searchParams.has("authenticate") && !auth.isAuthenticated) {
      const orgName = env.ORGANIZATION_NAME || "jeotechnology";
      const loginUrl = `https://${orgName}.cloudflareaccess.com/cdn-cgi/access/login/${url.hostname}${url.pathname}`;
      return Response.redirect(loginUrl, 302);
    }

    // 3. Protected Routes
    if (path === "/info") {
      const ip = request.headers.get("cf-connecting-ip") || "0.0.0.0";
      const adminIp = env.ADMIN_IP || "";

      // Restrict /info to Admin IP
      if (adminIp && ip !== adminIp) {
        return getBlockPageResponse(request, auth);
      }

      const rayId = request.headers.get("cf-ray") || "Unknown";
      const cf = (request as any).cf || {};

      const info = {
        user: auth.user,
        client: {
          ip,
          rayId,
          colo: cf.colo || "Unknown",
        },
        cloudflare: cf,
      };

      return applySecurityHeaders(new Response(JSON.stringify(info, null, 2), {
        headers: { "Content-Type": "application/json" },
      }));
    }

    // Default Route: / -> Block Page (Access Denied / Information Dashboard)
    const response = await getBlockPageResponse(request, auth);
    return applySecurityHeaders(response);
  },
};

/**
 * MailChannels Integration for Cloudflare Workers
 */
async function sendAccessRequestEmail(auth: AuthContext, data: any, rayId: string, env: any): Promise<boolean> {
  const supportEmail = "support@jeotechnology.com.au";
  const userEmail = auth.user?.email || "Unknown User";
  const userName = auth.user?.name || "JEO Employee";
  
  const payload = {
    personalizations: [
      {
        to: [{ email: supportEmail, name: "JEO Support" }],
        subject: `[Access Request] ${userName} - ${rayId}`,
      },
      {
        to: [{ email: userEmail, name: userName }],
        subject: `Copy: Your Access Request - ${rayId}`,
      }
    ],
    from: { email: "no-reply@jeotechnology.com.au", name: "JEO Identity Gate" },
    content: [
      {
        type: "text/html",
        value: `
          <div style="font-family: sans-serif; color: #1d1d1f; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #d2d2d7; border-radius: 12px;">
            <h2 style="color: #0066cc;">Access Request Details</h2>
            <p><strong>User:</strong> ${userName} (${userEmail})</p>
            <p><strong>Mobile:</strong> ${data.mobile || "Not provided"}</p>
            <p><strong>Contact Method:</strong> ${data.contactMethod || "Not specified"}</p>
            <hr style="border: 0; border-top: 1px solid #d2d2d7; margin: 20px 0;" />
            <p><strong>Policy:</strong> ${data.policy || "Restricted Access"}</p>
            <p><strong>Ray ID:</strong> ${rayId}</p>
            <p><strong>IP:</strong> ${data.ip || "Unknown"}</p>
            <hr style="border: 0; border-top: 1px solid #d2d2d7; margin: 20px 0;" />
            <p><strong>User Comment:</strong></p>
            <div style="background: #f5f5f7; padding: 15px; border-radius: 8px;">${data.comment || "No comment provided."}</div>
            <p style="font-size: 12px; color: #86868b; margin-top: 30px;">This is an automated security report from the JEO Enriched Block Page.</p>
          </div>
        `,
      },
    ],
  };

  try {
    const response = await fetch("https://api.mailchannels.net/tx/v1/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    return response.status === 202 || response.status === 200;
  } catch (e) {
    console.error("MailChannels Error:", e);
    return false;
  }
}

/**
 * JEO Production Design DNA (Apple-inspired)
 * Sourced from jeotechnology-website-prod
 */
const JEO_CSS = `
:root {
  --color-apple-bg: #ffffff;
  --color-apple-surface: #f5f5f7;
  --color-apple-text: #1d1d1f;
  --color-apple-text-muted: #86868b;
  --color-apple-border: #d2d2d7;
  --color-apple-blue: #0066cc;
  --font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --font-display: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}

@media (prefers-color-scheme: dark) {
  :root {
    --color-apple-bg: #000000;
    --color-apple-surface: #1c1c1e;
    --color-apple-text: #f5f5f7;
    --color-apple-text-muted: #86868b;
    --color-apple-border: #38383a;
    --color-apple-blue: #0071e3;
  }
}

* { margin: 0; padding: 0; box-sizing: border-box; }

body {
  background-color: var(--color-apple-bg);
  color: var(--color-apple-text);
  font-family: var(--font-sans);
  -webkit-font-smoothing: antialiased;
  display: flex; align-items: center; justify-content: center;
  min-height: 100vh; padding: 20px;
}

.apple-glass {
  background-color: rgba(var(--color-apple-bg), 0.72);
  backdrop-filter: saturate(180%) blur(20px);
  -webkit-backdrop-filter: saturate(180%) blur(20px);
  border: 1px solid var(--color-apple-border);
  border-radius: 20px;
  padding: 40px;
  max-width: 520px;
  width: 100%;
  text-align: center;
  box-shadow: 0 20px 40px rgba(0, 0, 0, 0.1);
  animation: slideUp 0.8s cubic-bezier(0.2, 0.8, 0.2, 1);
}

@keyframes slideUp {
  from { opacity: 0; transform: translateY(30px) scale(0.98); }
  to { opacity: 1; transform: translateY(0) scale(1); }
}

.logo img { height: 32px; margin-bottom: 32px; filter: grayscale(1) invert(0); }
@media (prefers-color-scheme: dark) { .logo img { filter: grayscale(1) invert(1); } }

.status-badge {
  display: inline-block;
  padding: 6px 14px;
  border-radius: 980px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin-bottom: 24px;
}

.status-error { background: rgba(255, 59, 48, 0.1); color: #ff3b30; }
.status-info { background: rgba(0, 113, 227, 0.1); color: var(--color-apple-blue); }

h1 {
  font-family: var(--font-display);
  font-size: 32px;
  font-weight: 700;
  letter-spacing: -0.02em;
  margin-bottom: 12px;
}

p.description {
  color: var(--color-apple-text-muted);
  font-size: 17px;
  line-height: 1.5;
  margin-bottom: 32px;
}

.diagnostics {
  background: var(--color-apple-surface);
  border-radius: 14px;
  padding: 20px;
  margin-bottom: 32px;
  text-align: left;
}

.diag-row {
  display: flex;
  justify-content: space-between;
  padding: 10px 0;
  border-bottom: 1px solid var(--color-apple-border);
  font-size: 14px;
}

.diag-row:last-child { border-bottom: none; }
.diag-label { color: var(--color-apple-text-muted); font-weight: 500; }
.diag-value { color: var(--color-apple-text); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }

.btn-primary {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background-color: var(--color-apple-text);
  color: var(--color-apple-bg);
  padding: 12px 24px;
  border-radius: 980px;
  font-size: 16px;
  font-weight: 600;
  text-decoration: none;
  transition: all 0.2s ease;
}

.btn-primary:hover {
  transform: scale(1.02);
  opacity: 0.9;
}

/* Modal Styling */
.modal-overlay {
  position: fixed; top: 0; left: 0; right: 0; bottom: 0;
  background: rgba(0,0,0,0.4); backdrop-filter: blur(4px);
  display: none; align-items: center; justify-content: center; z-index: 1000;
  padding: 20px;
}
.modal-content {
  background: var(--color-apple-bg);
  border: 1px solid var(--color-apple-border);
  border-radius: 24px; padding: 32px;
  width: 100%; max-width: 440px;
  box-shadow: 0 30px 60px rgba(0,0,0,0.2);
  text-align: left;
  animation: modalPop 0.4s cubic-bezier(0.18, 0.89, 0.32, 1.28);
}
@keyframes modalPop { from { transform: scale(0.9); opacity: 0; } to { transform: scale(1); opacity: 1; } }
.modal-title { font-family: var(--font-display); font-size: 24px; font-weight: 700; margin-bottom: 24px; }
.form-group { margin-bottom: 16px; }
.form-label { display: block; font-size: 13px; font-weight: 600; color: var(--color-apple-text-muted); margin-bottom: 6px; }
.form-input {
  width: 100%; padding: 12px 16px; border-radius: 12px;
  border: 1px solid var(--color-apple-border); background: var(--color-apple-surface);
  color: var(--color-apple-text); font-family: var(--font-sans); font-size: 15px; outline: none;
}
.form-input:focus { border-color: var(--color-apple-blue); }
.modal-actions { display: flex; gap: 12px; margin-top: 32px; }
.btn-cancel {
  flex: 1; background: var(--color-apple-surface); color: var(--color-apple-text);
  padding: 12px; border-radius: 980px; text-align: center; border: none; font-weight: 600; cursor: pointer;
}
.btn-send {
  flex: 2; background: var(--color-apple-text); color: var(--color-apple-bg);
  padding: 12px; border-radius: 980px; text-align: center; border: none; font-weight: 600; cursor: pointer;
}
.btn-send:disabled { opacity: 0.5; cursor: not-allowed; }
`;

/**
 * Authentication Required (DNA Login Page)
 */
function getAuthRequiredResponse(error: string): Response {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Authentication Required | JEO</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">
    <style>${JEO_CSS}
    .status-badge { background: rgba(59, 130, 246, 0.1); color: var(--color-accent); }</style>
</head>
<body>
    <div class="bg-glow"></div>
    <div class="card">
        <div class="logo"><img src="${JEO_LOGO}" alt="JEO"></div>
        <div class="status-badge">Identity Required</div>
        <h1>Authenticate</h1>
        <p class="description">To access JEO Technology resources, you must verify your identity via Cloudflare Access.</p>
        <a href="?authenticate=true" class="btn btn-primary">Sign In with Access</a>
    </div>
</body>
</html>`;
  return new Response(html, { headers: { "Content-Type": "text/html" } });
}

/**
 * High-fidelity Access Denied Response
 */
async function getBlockPageResponse(request: Request, auth: AuthContext): Promise<Response> {
  const ip = request.headers.get("cf-connecting-ip") || "0.0.0.0";
  const rayId = request.headers.get("cf-ray") || "Unknown";
  const country = request.headers.get("cf-ipcountry") || "XX";
  
  // Extract Cloudflare Access Enriched Diagnostics (Privacy-aware)
  // Only use internal policy names for authenticated users
  const policyName = auth.isAuthenticated ? (request.headers.get("cf-access-policy-name") || "Restricted Access") : "Corporate Policy";
  const errorCode = request.headers.get("cf-access-error-code") || "";
  
  // Whitelist-based sanitization for dynamic fields
  const safeIp = escapeHtml(ip.replace(/[^\d\.:a-fA-F]/g, ""));
  const safeRay = escapeHtml(rayId.replace(/[^a-zA-Z0-9-]/g, ""));
  const safeCountry = escapeHtml(country.replace(/[^a-zA-Z]/g, ""));
  const safePolicy = escapeHtml(policyName);
  
  const userIdentification = auth.user 
    ? `Identified as <strong>${escapeHtml(auth.user.email)}</strong>`
    : `<strong>Unmanaged Connection</strong>`;

  // Determine view mode based on Instruction: 
  // "if unmanaged, standard generic blocked access page. only they [the authenticated] get the id"
  const isManaged = auth.isAuthenticated;

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${isManaged ? "Security Policy" : "Access Restricted"} | JEO</title>
    <style>${JEO_CSS}
    .technical-info { font-size: 12px; color: var(--color-apple-text-muted); margin-top: 40px; }
    </style>
</head>
<body>
    <div class="apple-glass">
        <div class="logo"><img src="${JEO_LOGO}" alt="JEO"></div>
        <div class="status-badge ${isManaged ? "status-info" : "status-error"}">${isManaged ? "Policy Violation" : "Access Denied"}</div>
        
        ${isManaged ? `
            <h1>Access Restricted</h1>
            <p class="description">${userIdentification}. Your current security posture does not meet the requirements for <strong>${safePolicy}</strong> from ${safeCountry}.</p>
            <div class="diagnostics">
                <div class="diag-row"><div class="diag-label">IP Address</div><div class="diag-value">${safeIp}</div></div>
                <div class="diag-row"><div class="diag-label">Policy</div><div class="diag-value">${safePolicy}</div></div>
                <div class="diag-row"><div class="diag-label">Ray ID</div><div class="diag-value">${safeRay}</div></div>
                <div class="diag-row"><div class="diag-label">ErrorCode</div><div class="diag-value">${errorCode || "403"}</div></div>
            </div>
            <button onclick="openModal()" class="btn-primary" style="border:none; cursor:pointer; width:100%;">Request Access</button>
        ` : `
            <h1>Access Restricted</h1>
            <p class="description">Your connection is unmanaged. Access to JEO Technology resources requires a certified identity. Please contact your administrator if you believe this is an error.</p>
            <div class="technical-info">Ray ID: ${safeRay}</div>
        `}
    </div>

    ${isManaged ? `
    <div id="modal" class="modal-overlay">
        <div class="modal-content">
            <div class="modal-title">Request Access</div>
            <div class="form-group">
                <label class="form-label">Name</label>
                <input type="text" class="form-input" value="${escapeHtml(auth.user?.name || "")}" disabled />
            </div>
            <div class="form-group">
                <label class="form-label">Mobile Number</label>
                <input type="text" id="mobile" class="form-input" placeholder="0400 000 000" />
                <div style="font-size: 11px; color: var(--color-apple-text-muted); margin-top: 4px;">AU Format preferred (e.g. 0421 000 000)</div>
            </div>
            <div class="form-group">
                <label class="form-label">Additional Comments</label>
                <textarea id="comment" class="form-input" style="height: 80px; resize: none;" placeholder="Explain why you need access..."></textarea>
            </div>
            <div class="modal-actions">
                <button onclick="closeModal()" class="btn-cancel">Cancel</button>
                <button id="sendBtn" onclick="submitRequest()" class="btn-send">Send Request</button>
            </div>
            <div id="statusMsg" style="margin-top: 16px; font-size: 13px; text-align: center; display: none;"></div>
        </div>
    </div>

    <script>
        function openModal() { document.getElementById('modal').style.display = 'flex'; }
        function closeModal() { document.getElementById('modal').style.display = 'none'; }
        
        async function submitRequest() {
            const btn = document.getElementById('sendBtn');
            const msg = document.getElementById('statusMsg');
            const mobile = document.getElementById('mobile').value;
            const comment = document.getElementById('comment').value;

            btn.disabled = true;
            btn.innerText = 'Sending...';
            msg.style.display = 'block';
            msg.style.color = 'var(--color-apple-text-muted)';
            msg.innerText = 'Processing your request...';

            try {
                const response = await fetch('/api/request-access', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        mobile,
                        comment,
                        policy: '${safePolicy}',
                        ip: '${safeIp}'
                    })
                });

                if (response.ok) {
                    msg.style.color = '#34c759';
                    msg.innerText = 'Request sent successfully. Check your email for a copy.';
                    btn.innerText = 'Sent';
                    setTimeout(closeModal, 2000);
                } else {
                    throw new Error();
                }
            } catch (e) {
                btn.disabled = false;
                btn.innerText = 'Send Request';
                msg.style.color = '#ff3b30';
                msg.innerText = 'Failed to send request. Please try again later.';
            }
        }
    </script>
    ` : ''}
</body>
</html>`;
  return new Response(html, { headers: { "Content-Type": "text/html" } });
}
