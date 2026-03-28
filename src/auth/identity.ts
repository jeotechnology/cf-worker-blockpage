/**
 * JEO Identity Middleware
 * Handles Cloudflare Access OIDC Identity extraction, local verification, and session caching.
 */

// Define local KVNamespace interface if the global isn't available to the linter
interface KVNamespace {
  get(key: string, type: "json"): Promise<any>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export interface Identity {
  user_uuid: string;
  email: string;
  name: string;
  idp: string;
  device_id?: string;
}

export interface AuthContext {
  isAuthenticated: boolean;
  user?: Identity;
  error?: string;
}

export interface Env {
  IDENTITY_SESSION_STORE: KVNamespace;
  ORGANIZATION_NAME: string;
  ACCESS_AUD?: string;
  ADMIN_IP?: string;
}

export async function identityMiddleware(
  request: Request,
  env: Env
): Promise<AuthContext> {
  const jwt = extractToken(request);

  if (!jwt) {
    return { isAuthenticated: false, error: "Missing Access Token" };
  }

  // 1. Check KV Session Store first to avoid redundant verification or API calls
  const jwtUint8 = new TextEncoder().encode(jwt);
  const hashBuffer = await crypto.subtle.digest("SHA-256", jwtUint8);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hashHex = hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
  const sessionKey = `session:${hashHex}`;

  if (env.IDENTITY_SESSION_STORE) {
    const cached = await env.IDENTITY_SESSION_STORE.get(sessionKey, "json");
    if (cached) {
      return { isAuthenticated: true, user: cached as Identity };
    }
  }

  const orgName = env.ORGANIZATION_NAME || "jeotechnology";

  // 2. Attempt Enterprise Local Verification if ACCESS_AUD is present
  if (env.ACCESS_AUD) {
    try {
      const payload = await verifyJwtLocally(jwt, orgName, env.ACCESS_AUD);
      const user: Identity = {
        user_uuid: payload.sub,
        email: payload.email,
        name: payload.name || payload.email.split("@")[0],
        idp: payload.idp?.type || "unknown",
        device_id: payload.device_id,
      };

      await cacheSession(env, sessionKey, user);
      return { isAuthenticated: true, user };
    } catch (err: any) {
      console.warn("Local JWT Verification Failed, falling back to API:", err.message);
      // Fall through to API check
    }
  }

  // 3. Fallback: Fetch Identity from Cloudflare Access API
  try {
    const identityUrl = `https://${orgName}.cloudflareaccess.com/cdn-cgi/access/get-identity`;

    const response = await fetch(identityUrl, {
      headers: {
        Cookie: `CF_Authorization=${jwt}`,
      },
    });

    if (!response.ok) {
      return { isAuthenticated: false, error: `Auth API Error: ${response.status}` };
    }

    const data: any = await response.json();
    const user: Identity = {
      user_uuid: data.user_uuid,
      email: data.email,
      name: data.name || data.email.split("@")[0],
      idp: data.idp?.type || "unknown",
      device_id: data.device_id,
    };

    await cacheSession(env, sessionKey, user);
    return { isAuthenticated: true, user };
  } catch (err: any) {
    console.error("Identity Fetch Error:", err);
    return { isAuthenticated: false, error: err.message };
  }
}

/**
 * Caches the user identity in KV.
 */
async function cacheSession(env: Env, key: string, user: Identity) {
  if (env.IDENTITY_SESSION_STORE) {
    await env.IDENTITY_SESSION_STORE.put(key, JSON.stringify(user), {
      expirationTtl: 300, // 5 minutes
    });
  }
}

/**
 * Extracts JWT from either the 'cf-access-jwt-assertion' header 
 * or the 'CF_Authorization' cookie.
 */
function extractToken(request: Request): string | null {
  const header = request.headers.get("cf-access-jwt-assertion");
  if (header) return header;

  const cookieHeader = request.headers.get("Cookie");
  if (cookieHeader) {
    const cookies = cookieHeader.split(";").reduce((acc, c) => {
      const parts = c.trim().split("=");
      if (parts.length === 2) acc[parts[0]] = parts[1];
      return acc;
    }, {} as Record<string, string>);
    return cookies["CF_Authorization"] || null;
  }

  return null;
}

/**
 * Local JWT Verification using Web Crypto API.
 */
async function verifyJwtLocally(token: string, orgName: string, aud: string): Promise<any> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("JWT must have 3 parts");

  const [headerB64, payloadB64, signatureB64] = parts;
  
  const header = JSON.parse(base64UrlDecode(headerB64));
  const payload = JSON.parse(base64UrlDecode(payloadB64));

  // Time-based claims
  const now = Math.floor(Date.now() / 1000);
  if (payload.exp && payload.exp < now) throw new Error("Token expired");
  if (payload.nbf && payload.nbf > now) throw new Error("Token not yet valid");
  
  // 2. Validate Org Name to prevent SSRF (alphanumeric and dashes only)
  if (!/^[a-z0-9-]+$/i.test(orgName)) {
    throw new Error("Invalid Organization Name provided");
  }

  // 3. Audience and Issuer
  if (payload.aud !== aud) throw new Error(`Audience mismatch: expected ${aud}, got ${payload.aud}`);
  const expectedIss = `https://${orgName}.cloudflareaccess.com`;
  if (payload.iss !== expectedIss) throw new Error(`Issuer mismatch: expected ${expectedIss}, got ${payload.iss}`);

  // 4. Signature verification
  const jwksUrl = `https://${orgName}.cloudflareaccess.com/cdn-cgi/access/certs`;
  const jwksResponse = await fetch(jwksUrl);
  if (!jwksResponse.ok) throw new Error("Failed to fetch JWKS");
  
  const jwks: any = await jwksResponse.json();
  const keyMatch = jwks.keys.find((k: any) => k.kid === header.kid);
  if (!keyMatch) throw new Error("Matching key not found in JWKS");

  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    keyMatch,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );

  const encoder = new TextEncoder();
  const data = encoder.encode(`${headerB64}.${payloadB64}`);
  const signature = base64UrlToUint8Array(signatureB64);

  const isValid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    signature as any,
    data as any
  );

  if (!isValid) throw new Error("Invalid JWT signature");

  return payload;
}

function base64UrlDecode(str: string): string {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  return atob(str);
}

function base64UrlToUint8Array(str: string): Uint8Array {
  const binaryString = base64UrlDecode(str);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0 ; i < binaryString.length ; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}
