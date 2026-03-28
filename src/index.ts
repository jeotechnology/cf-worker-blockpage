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
 * Sourced from jeotechnology-website Design System
 */
const JEO_CSS = `
:root {
  --color-apple-bg: #ffffff;
  --color-apple-surface: #f5f5f7;
  --color-apple-text: #1d1d1f;
  --color-apple-text-muted: #86868b;
  --color-apple-border: #d2d2d7;
  --color-apple-blue: #0066cc;
  --color-apple-blue-hover: #0077ed;
  --color-apple-button-bg: #1d1d1f;
  --color-apple-button-text: #ffffff;
  --font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --font-display: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --color-apple-bg-rgb: 255, 255, 255;
}

.dark {
  --color-apple-bg: #000000;
  --color-apple-surface: #1c1c1e;
  --color-apple-text: #f5f5f7;
  --color-apple-text-muted: #86868b;
  --color-apple-border: #38383a;
  --color-apple-blue: #0071e3;
  --color-apple-blue-hover: #409cff;
  --color-apple-button-bg: #f5f5f7;
  --color-apple-button-text: #000000;
  --color-apple-bg-rgb: 0, 0, 0;
}

@media (prefers-color-scheme: dark) {
  :root {
    --color-apple-bg: #000000;
    --color-apple-surface: #1c1c1e;
    --color-apple-text: #f5f5f7;
    --color-apple-text-muted: #86868b;
    --color-apple-border: #38383a;
    --color-apple-blue: #0071e3;
    --color-apple-blue-hover: #409cff;
    --color-apple-button-bg: #f5f5f7;
    --color-apple-button-text: #000000;
    --color-apple-bg-rgb: 0, 0, 0;
  }
}

* { margin: 0; padding: 0; box-sizing: border-box; }

body {
  background-color: var(--color-apple-bg);
  color: var(--color-apple-text);
  font-family: var(--font-sans);
  -webkit-font-smoothing: antialiased;
  line-height: 1.5;
  letter-spacing: -0.01em;
}

h1, h2, h3, h4 {
  font-family: var(--font-display);
  letter-spacing: -0.02em;
}

/* JEO Authentic Header */
.jeo-header {
  position: fixed; top: 0; left: 0; right: 0; z-index: 50; width: 100%; height: 80px;
  background-color: rgba(var(--color-apple-bg-rgb), 0.72);
  backdrop-filter: saturate(180%) blur(20px);
  -webkit-backdrop-filter: saturate(180%) blur(20px);
  border-bottom: 1px solid rgba(var(--color-apple-border-rgb, 210, 210, 215), 0.5);
  display: flex; align-items: center;
}

.jeo-nav-container {
  max-width: 1200px; margin: 0 auto; width: 100%; px: 24px;
  display: flex; align-items: center; justify-content: space-between;
}

.jeo-logo { height: 48px; width: auto; transition: transform 0.5s ease; }
.jeo-logo:hover { transform: scale(1.05); }

.jeo-desktop-nav { display: flex; align-items: center; gap: 28px; }
.jeo-nav-link { 
  font-size: 12px; font-weight: 500; tracking-wide; text-decoration: none;
  color: var(--color-apple-text-muted); transition: color 0.2s ease;
}
.jeo-nav-link:hover { color: var(--color-apple-text); }

.jeo-btn-message {
  px: 16px; py: 6px; font-size: 12px; font-weight: 600; border-radius: 980px;
  background: var(--color-apple-button-bg); color: var(--color-apple-button-text);
  text-decoration: none; margin-left: 8px; transition: opacity 0.2s ease;
}

/* Main Content Area */
.shield-container {
  min-height: 100vh; pt: 120px; pb: 80px; px: 24px;
  display: flex; flex-direction: column; align-items: center;
}

.shield-card {
  max-width: 1000px; width: 100%;
  background: var(--color-apple-surface);
  border-radius: 32px; border: 1px solid var(--color-apple-border);
  padding: 48px; margin-bottom: 40px;
  animation: slideUp 0.8s cubic-bezier(0.2, 0.8, 0.2, 1);
}

@keyframes slideUp {
  from { opacity: 0; transform: translateY(30px) scale(0.98); }
  to { opacity: 1; transform: translateY(0) scale(1); }
}

.status-badge {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 8px 16px; border-radius: 980px; font-size: 13px; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 24px;
}
.status-error { background: rgba(255, 59, 48, 0.1); color: #ff3b30; }
.status-info { background: rgba(0, 113, 227, 0.1); color: var(--color-apple-blue); }

h1.hero-title { font-size: 40px; font-weight: 800; margin-bottom: 16px; }
p.hero-desc { font-size: 20px; color: var(--color-apple-text-muted); max-width: 600px; margin-bottom: 40px; }

/* Support-style Results Panel */
.results-grid {
  display: grid; grid-template-columns: 1fr 1fr; gap: 24px;
}

.card-dark {
  background: var(--color-apple-text); color: white; border-radius: 24px; padding: 28px;
  position: relative; overflow: hidden; box-shadow: 0 20px 40px rgba(0,0,0,0.15);
}
.card-light {
  background: white; border: 1px solid var(--color-apple-border); border-radius: 24px; padding: 28px;
}

.card-title { display: flex; align-items: center; gap: 8px; font-size: 17px; font-weight: 700; margin-bottom: 24px; }

.diag-item {
  display: flex; align-items: center; justify-content: space-between;
  border-bottom: 1px solid rgba(255,255,255,0.1); padding-bottom: 12px; margin-bottom: 12px;
}
.diag-item:last-child { border-bottom: none; margin-bottom: 0; }
.diag-key { font-size: 14px; color: rgba(255,255,255,0.6); font-weight: 500; }
.diag-status { font-size: 14px; font-weight: 700; }
.status-ok { color: #4ade80; }
.status-warn { color: #facc15; }

/* Modal Styling */
.modal-overlay {
  position: fixed; top: 0; left: 0; right: 0; bottom: 0;
  background: rgba(0,0,0,0.4); backdrop-filter: blur(8px);
  display: none; align-items: center; justify-content: center; z-index: 1000; padding: 24px;
}
.modal-content {
  background: var(--color-apple-bg); border: 1px solid var(--color-apple-border);
  border-radius: 32px; padding: 40px; width: 100%; max-width: 480px;
  box-shadow: 0 40px 100px -20px rgba(0,0,0,0.25);
}

/* JEO Footer */
.jeo-footer {
  width: 100%; background: var(--color-apple-bg); border-top: 1px solid var(--color-apple-border);
  padding: 80px 24px 48px;
}
.footer-container { max-width: 1200px; margin: 0 auto; display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 64px; }
.footer-title { font-size: 11px; font-weight: 800; text-transform: uppercase; tracking: 0.2em; margin-bottom: 24px; opacity: 0.8; }
.footer-text { font-size: 14px; color: var(--color-apple-text-muted); line-height: 1.6; }
.footer-link { font-size: 14px; color: var(--color-apple-text-muted); text-decoration: none; margin-bottom: 16px; display: flex; align-items: center; gap: 8px; }
.footer-link:hover { color: var(--color-apple-blue); }

@media (max-width: 768px) {
  .results-grid, .footer-container { grid-template-columns: 1fr; gap: 32px; }
  h1.hero-title { font-size: 32px; }
  .shield-card { padding: 32px; }
}
`;
`;
`;

/**
 * Authentication Required (DNA Login Page)
 */
function getAuthRequiredResponse(): Response {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Authentication Required | JEO</title>
    <style>${JEO_CSS}</style>
</head>
<body>
    <header class="jeo-header">
        <div class="jeo-nav-container">
            <a href="https://jeotechnology.com.au">
                <img src="/assets/logo-main.png" alt="JEO Technology" class="jeo-logo">
            </a>
        </div>
    </header>

    <main class="shield-container">
        <div class="shield-card" style="text-align: center; max-width: 520px;">
            <div class="status-badge status-info">Identity Required</div>
            <h1 class="hero-title">Authenticate</h1>
            <p class="hero-desc">To access JEO Technology resources, you must verify your identity via Cloudflare Access.</p>
            <a href="?authenticate=true" class="jeo-btn-message" style="display:inline-block; margin:0; padding:14px 40px; font-size:16px;">Sign In with Access</a>
        </div>
    </main>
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
  
  const policyName = auth.isAuthenticated ? (request.headers.get("cf-access-policy-name") || "Restricted Access") : "Corporate Policy";
  const errorCode = request.headers.get("cf-access-error-code") || "403";
  
  const safeIp = escapeHtml(ip.replace(/[^\d\.:a-fA-F]/g, ""));
  const safeRay = escapeHtml(rayId.replace(/[^a-zA-Z0-9-]/g, ""));
  const safeCountry = escapeHtml(country.replace(/[^a-zA-Z]/g, ""));
  const safePolicy = escapeHtml(policyName);
  
  const isManaged = auth.isAuthenticated;
  const currentYear = new Date().getFullYear();

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${isManaged ? "Security Policy" : "Access Restricted"} | JEO</title>
    <style>${JEO_CSS}</style>
</head>
<body>
    <header class="jeo-header">
        <div class="jeo-nav-container">
            <a href="https://jeotechnology.com.au">
                <img src="/assets/logo-main.png" alt="JEO Technology" class="jeo-logo">
            </a>
            <nav class="jeo-desktop-nav">
                <a href="https://jeotechnology.com.au/#services" class="jeo-nav-link">Services</a>
                <a href="https://jeotechnology.com.au/#approach" class="jeo-nav-link">Approach</a>
                <a href="https://jeotechnology.com.au/support" class="jeo-nav-link">Support</a>
                <a href="https://jeotechnology.com.au/#contact" class="jeo-nav-link">Contact</a>
                <a href="https://jeotechnology.com.au/#contact" class="jeo-btn-message">Send a Message</a>
            </nav>
        </div>
    </header>

    <main class="shield-container">
        <div class="shield-card">
            <div class="status-badge ${isManaged ? "status-info" : "status-error"}">
                ${isManaged ? "Identity Managed" : "Access Restricted"}
            </div>
            
            <h1 class="hero-title">${isManaged ? "Security Verification" : "Restricted Resource"}</h1>
            <p class="hero-desc">
                ${isManaged 
                  ? `Authenticated as <strong>${escapeHtml(auth.user?.email || "")}</strong>. You are attempting to access a resource protected by the <strong>${safePolicy}</strong>.`
                  : "Your connection is unmanaged. Access to JEO Technology internal systems requires a verified identity and a managed device."}
            </p>

            ${isManaged ? `
                <div class="results-grid">
                    <div class="card-dark">
                        <div class="card-title">Security Diagnostics</div>
                        <div class="diag-item">
                            <span class="diag-key">Policy Name</span>
                            <span class="diag-status status-ok">${safePolicy}</span>
                        </div>
                        <div class="diag-item">
                            <span class="diag-key">Ray ID</span>
                            <span class="diag-status">${safeRay}</span>
                        </div>
                        <div class="diag-item">
                            <span class="diag-key">IP Address</span>
                            <span class="diag-status">${safeIp}</span>
                        </div>
                        <div class="diag-item">
                            <span class="diag-key">Location</span>
                            <span class="diag-status">${safeCountry}</span>
                        </div>
                    </div>
                    <div class="card-light" style="display:flex; flex-direction:column; justify-content:center;">
                        <h4 style="margin-bottom:12px;">Need Access?</h4>
                        <p style="font-size:14px; color:var(--color-apple-text-muted); margin-bottom:24px;">
                            If your role requires access to this system, you can submit a request directly to the JEO security team.
                        </p>
                        <button onclick="openModal()" class="jeo-btn-message" style="margin:0; width:100%; padding:14px; font-size:14px; cursor:pointer; text-align:center;">
                            Request Access
                        </button>
                    </div>
                </div>
            ` : `
                <div style="background:var(--color-apple-bg); border:1px solid var(--color-apple-border); padding:24px; border-radius:20px; font-size:13px; color:var(--color-apple-text-muted);">
                    <strong>Connection ID:</strong> ${safeRay} <br>
                    <strong>Security Event:</strong> Access Denied (Unmanaged)
                </div>
            `}
        </div>
    </main>

    <footer class="jeo-footer">
        <div class="footer-container">
            <div>
                <img src="/assets/logo-main.png" alt="JEO" style="height:32px; margin-bottom:24px; opacity:0.8;">
                <p class="footer-text">
                    Technology for Business. Not Just IT.<br>
                    Strategic, human-centred leadership across AI, cloud, and cybersecurity.
                </p>
            </div>
            <div>
                <div class="footer-title">Our Commitments</div>
                <div class="footer-link"><img src="/assets/au-flag.png" alt="AU" style="height:14px;"> Independently Australian Owned</div>
                <div class="footer-link"><img src="/assets/pride-flag.png" alt="Pride" style="height:14px;"> Diversity & Inclusion</div>
            </div>
            <div>
                <div class="footer-title">Get in Touch</div>
                <a href="mailto:support@jeotechnology.com.au" class="footer-link">support@jeotechnology.com.au</a>
                <div class="footer-text">© ${currentYear} JEO Technology. All rights reserved.</div>
            </div>
        </div>
    </footer>

    ${isManaged ? `
    <div id="modal" class="modal-overlay">
        <div class="modal-content">
            <h2 class="hero-title" style="font-size:24px; margin-bottom:24px;">Request Access</h2>
            <div style="margin-bottom:20px;">
                <label style="font-size:12px; font-weight:700; color:var(--color-apple-text-muted); text-transform:uppercase; display:block; margin-bottom:8px;">JEO Identity</label>
                <div style="background:var(--color-apple-surface); padding:12px; border-radius:12px; border:1px solid var(--color-apple-border); font-size:14px; font-weight:600;">
                    ${escapeHtml(auth.user?.email || "")}
                </div>
            </div>
            <div style="margin-bottom:20px;">
                <label style="font-size:12px; font-weight:700; color:var(--color-apple-text-muted); text-transform:uppercase; display:block; margin-bottom:8px;">Contact Number (AU Mobile)</label>
                <input type="text" id="mobile" style="width:100%; padding:12px; border-radius:12px; border:1px solid var(--color-apple-border); background:var(--color-apple-surface); outline:none;" placeholder="0400 000 000" />
            </div>
            <div style="margin-bottom:32px;">
                <label style="font-size:12px; font-weight:700; color:var(--color-apple-text-muted); text-transform:uppercase; display:block; margin-bottom:8px;">Reason for Access</label>
                <textarea id="comment" style="width:100%; height:100px; padding:12px; border-radius:12px; border:1px solid var(--color-apple-border); background:var(--color-apple-surface); outline:none; resize:none;" placeholder="Explain why you need access to this system..."></textarea>
            </div>
            <div style="display:flex; gap:12px;">
                <button onclick="closeModal()" style="flex:1; padding:12px; border-radius:980px; border:none; background:var(--color-apple-surface); font-weight:600; cursor:pointer;">Cancel</button>
                <button id="sendBtn" onclick="submitRequest()" style="flex:2; padding:12px; border-radius:980px; border:none; background:var(--color-apple-text); color:var(--color-apple-bg); font-weight:600; cursor:pointer;">Send Request</button>
            </div>
            <div id="statusMsg" style="margin-top:20px; font-size:13px; text-align:center; display:none;"></div>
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

            if (!mobile || !comment) {
                msg.style.display = 'block';
                msg.style.color = '#ff3b30';
                msg.innerText = 'Please provide both a mobile number and a reason.';
                return;
            }

            btn.disabled = true;
            btn.innerText = 'Sending...';
            msg.style.display = 'block';
            msg.style.color = 'var(--color-apple-text-muted)';
            msg.innerText = 'Processing access request...';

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
                    msg.innerText = 'Request sent. Our security team will review it shortly.';
                    btn.innerText = 'Sent';
                    setTimeout(closeModal, 2500);
                } else {
                    throw new Error();
                }
            } catch (e) {
                btn.disabled = false;
                btn.innerText = 'Send Request';
                msg.style.color = '#ff3b30';
                msg.innerText = 'Failed to submit request. Please try again later.';
            }
        }
    </script>
    ` : ''}
</body>
</html>`;
  return new Response(html, { headers: { "Content-Type": "text/html" } });
}
