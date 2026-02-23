import type { Handler } from "../../protocol/methods";
import { RpcError } from "../../shared/utils";
import {
  generatePKCE,
  buildAuthorizeUrl,
  exchangeCode,
  isOAuthProvider,
  OAUTH_FLOW_TTL_MS,
  OAUTH_PROVIDERS,
} from "../../auth/oauth";

export const handleAuthStartOAuth: Handler<"auth.startOAuth"> = async ({
  gw,
  params,
}) => {
  const provider = params?.provider;
  if (!provider) {
    throw new RpcError(400, "provider is required");
  }
  if (!isOAuthProvider(provider)) {
    throw new RpcError(
      400,
      `OAuth not supported for provider: ${provider}. Supported: ${OAUTH_PROVIDERS.join(", ")}`,
    );
  }

  // Clean up any expired pending OAuth flows to avoid unbounded storage growth
  const now = Date.now();
  for (const [key, flow] of Object.entries(gw.pendingOAuthFlows)) {
    if (now - flow.createdAt > OAUTH_FLOW_TTL_MS) {
      delete gw.pendingOAuthFlows[key];
    }
  }

  // Generate PKCE challenge + verifier
  const { verifier, challenge } = await generatePKCE();

  // Generate a nonce to identify this flow
  const nonce = crypto.randomUUID();

  // Store the pending flow (survives DO hibernation)
  gw.pendingOAuthFlows[nonce] = {
    provider,
    verifier,
    createdAt: Date.now(),
  };

  // Build the authorize URL (pass nonce as state for CSRF protection, NOT the verifier)
  const authorizeUrl = buildAuthorizeUrl(provider, challenge, nonce);

  return { authorizeUrl, nonce };
};

export const handleAuthCompleteOAuth: Handler<"auth.completeOAuth"> = async ({
  gw,
  params,
}) => {
  const { provider, code, nonce } = params ?? {};
  if (!provider || !code || !nonce) {
    throw new RpcError(400, "provider, code, and nonce are required");
  }

  // Look up the pending flow
  const pending = gw.pendingOAuthFlows[nonce];
  if (!pending) {
    throw new RpcError(404, "OAuth flow not found or expired. Please start a new login.");
  }

  // Verify the provider matches
  if (pending.provider !== provider) {
    throw new RpcError(400, `Provider mismatch: expected ${pending.provider}, got ${provider}`);
  }

  // Check TTL
  if (Date.now() - pending.createdAt > OAUTH_FLOW_TTL_MS) {
    delete gw.pendingOAuthFlows[nonce];
    throw new RpcError(410, "OAuth flow expired. Please start a new login.");
  }

  // Exchange the code for tokens
  try {
    const tokens = await exchangeCode(provider, code, pending.verifier);

    // Store the tokens in config
    gw.setOAuthTokens(provider, tokens);

    // Clean up the pending flow
    delete gw.pendingOAuthFlows[nonce];

    console.log(
      `[Gateway] OAuth login complete for provider: ${provider}, expires at: ${new Date(tokens.expiresAt).toISOString()}`,
    );

    return { ok: true as const, provider, expiresAt: tokens.expiresAt };
  } catch (e) {
    // Clean up the pending flow on failure too
    delete gw.pendingOAuthFlows[nonce];
    const message = e instanceof Error ? e.message : String(e);
    throw new RpcError(502, `OAuth token exchange failed: ${message}`);
  }
};

export const handleAuthStatus: Handler<"auth.status"> = ({ gw }) => {
  const config = gw.getSafeConfig();

  const providers: Record<string, { type: "oauth" | "apiKey" | "none"; expiresAt?: number }> = {};

  // Check all known providers
  const allProviders = new Set([
    ...Object.keys(config.apiKeys),
    ...Object.keys(config.oauthTokens ?? {}),
    "anthropic",
    "openai",
    "google",
    "openrouter",
  ]);

  for (const provider of allProviders) {
    const oauthCreds = config.oauthTokens?.[provider];
    const apiKey = (config.apiKeys as Record<string, string | undefined>)[provider];

    if (oauthCreds) {
      providers[provider] = {
        type: "oauth",
        expiresAt: oauthCreds.expiresAt,
      };
    } else if (apiKey) {
      providers[provider] = { type: "apiKey" };
    } else {
      providers[provider] = { type: "none" };
    }
  }

  return { providers };
};

export const handleAuthLogout: Handler<"auth.logout"> = ({ gw, params }) => {
  const provider = params?.provider;
  if (!provider) {
    throw new RpcError(400, "provider is required");
  }

  gw.deleteOAuthTokens(provider);

  console.log(`[Gateway] OAuth logout for provider: ${provider}`);

  return { ok: true as const, provider };
};
