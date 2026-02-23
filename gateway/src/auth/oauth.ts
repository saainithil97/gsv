import type { OAuthTokens } from "../config";

// Anthropic OAuth constants (same client ID used by Claude Code / OpenCode)
const ANTHROPIC_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const ANTHROPIC_AUTHORIZE_URL = "https://claude.ai/oauth/authorize";
const ANTHROPIC_TOKEN_URL = "https://console.anthropic.com/v1/oauth/token";
const ANTHROPIC_REDIRECT_URI =
  "https://console.anthropic.com/oauth/code/callback";
const ANTHROPIC_SCOPES = "org:create_api_key user:profile user:inference";

// Safety buffer subtracted from token expiry (5 minutes)
const EXPIRY_BUFFER_MS = 5 * 60 * 1000;

// PKCE pending flow TTL (10 minutes)
export const OAUTH_FLOW_TTL_MS = 10 * 60 * 1000;

export interface PendingOAuthFlow {
  provider: string;
  verifier: string;
  createdAt: number;
}

/**
 * Generate a PKCE code verifier and challenge using the Web Crypto API.
 * Compatible with Cloudflare Workers.
 */
export async function generatePKCE(): Promise<{
  verifier: string;
  challenge: string;
}> {
  // Generate 32 random bytes for the verifier
  const randomBytes = new Uint8Array(32);
  crypto.getRandomValues(randomBytes);
  const verifier = base64UrlEncode(randomBytes);

  // SHA-256 hash of the verifier for the challenge
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  const challenge = base64UrlEncode(new Uint8Array(hash));

  return { verifier, challenge };
}

/**
 * Build the OAuth authorize URL for a given provider.
 * Currently only supports Anthropic.
 *
 * @param stateNonce - An opaque CSRF token used as the `state` parameter.
 *   Must NOT be the PKCE verifier (the verifier must stay secret).
 */
export function buildAuthorizeUrl(
  provider: string,
  challenge: string,
  stateNonce: string,
): string {
  if (provider !== "anthropic") {
    throw new Error(`OAuth not supported for provider: ${provider}`);
  }

  const url = new URL(ANTHROPIC_AUTHORIZE_URL);
  url.searchParams.set("code", "true");
  url.searchParams.set("client_id", ANTHROPIC_CLIENT_ID);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("redirect_uri", ANTHROPIC_REDIRECT_URI);
  url.searchParams.set("scope", ANTHROPIC_SCOPES);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("state", stateNonce);

  return url.toString();
}

/**
 * Exchange an authorization code for OAuth tokens.
 * The code is in format `{code}#{state}` as pasted by the user.
 */
export async function exchangeCode(
  provider: string,
  rawCode: string,
  verifier: string,
): Promise<OAuthTokens> {
  if (provider !== "anthropic") {
    throw new Error(`OAuth not supported for provider: ${provider}`);
  }

  // The code may be in format "code#state" or just "code"
  const splits = rawCode.split("#");
  const code = splits[0];
  const state = splits.length > 1 ? splits[1] : undefined;

  const response = await fetch(ANTHROPIC_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      code,
      state,
      grant_type: "authorization_code",
      client_id: ANTHROPIC_CLIENT_ID,
      redirect_uri: ANTHROPIC_REDIRECT_URI,
      code_verifier: verifier,
    }),
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(
      `OAuth token exchange failed (${response.status}): ${text}`,
    );
  }

  const data = (await response.json()) as {
    access_token: string;
    refresh_token: string;
    expires_in: number;
  };

  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token,
    expiresAt: Date.now() + data.expires_in * 1000 - EXPIRY_BUFFER_MS,
  };
}

/**
 * Refresh an expired OAuth access token using the refresh token.
 */
export async function refreshOAuthToken(
  provider: string,
  refreshToken: string,
): Promise<OAuthTokens> {
  if (provider !== "anthropic") {
    throw new Error(`OAuth refresh not supported for provider: ${provider}`);
  }

  const response = await fetch(ANTHROPIC_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      grant_type: "refresh_token",
      client_id: ANTHROPIC_CLIENT_ID,
      refresh_token: refreshToken,
    }),
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`OAuth token refresh failed (${response.status}): ${text}`);
  }

  const data = (await response.json()) as {
    access_token: string;
    refresh_token: string;
    expires_in: number;
  };

  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token,
    expiresAt: Date.now() + data.expires_in * 1000 - EXPIRY_BUFFER_MS,
  };
}

/**
 * Check if an OAuth token is expired (or about to expire).
 */
export function isTokenExpired(tokens: OAuthTokens): boolean {
  return Date.now() >= tokens.expiresAt;
}

/**
 * List of providers that support OAuth authentication.
 */
export const OAUTH_PROVIDERS = ["anthropic"] as const;
export type OAuthProvider = (typeof OAUTH_PROVIDERS)[number];

export function isOAuthProvider(provider: string): provider is OAuthProvider {
  return (OAUTH_PROVIDERS as readonly string[]).includes(provider);
}

// ---------- Helpers ----------

function base64UrlEncode(bytes: Uint8Array): string {
  const binString = Array.from(bytes, (b) => String.fromCharCode(b)).join("");
  return btoa(binString).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
