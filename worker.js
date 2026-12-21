const MP_AUTH_URL = "https://auth.mercadopago.com/authorization";
const MP_API_URL = "https://api.mercadopago.com";

const STATE_PREFIX = "mp_oauth_state:";
const GLOBAL_ACCOUNT_KEY = "mp_account:global";

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;"
  })[char]);
}

function html(title, message, status = 200) {
  return new Response(`<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="theme-color" content="#080a10">
  <title>${escapeHtml(title)} · Return System</title>
  <style>
    *{box-sizing:border-box}
    body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#080a10;color:#f5f6fa;font-family:Arial,sans-serif}
    .card{width:100%;max-width:480px;padding:36px;border:1px solid #29243c;border-radius:22px;background:#111522;text-align:center;box-shadow:0 24px 90px #0009}
    .brand{font-size:12px;letter-spacing:4px;color:#b8a6ff;margin-bottom:28px}
    h1{font-size:26px}
    p{color:#a6adc0;line-height:1.7;overflow-wrap:anywhere}
  </style>
</head>
<body>
  <main class="card">
    <div class="brand">RETURN SYSTEM</div>
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
  </main>
</body>
</html>`, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function missingConfig(env, needsBotSecret = true) {
  const missing = [];
  if (!env.MP_CLIENT_ID) missing.push("MP_CLIENT_ID");
  if (!env.MP_CLIENT_SECRET) missing.push("MP_CLIENT_SECRET");
  if (!env.MP_REDIRECT_URI) missing.push("MP_REDIRECT_URI");
  if (!env.MP_KV) missing.push("MP_KV");
  if (needsBotSecret && !String(env.BOT_API_SECRET || "").trim()) {
    missing.push("BOT_API_SECRET");
  }
  return missing;
}

function authorized(request, env) {
  const secret = String(env.BOT_API_SECRET || "").trim();
  const authorization = String(request.headers.get("Authorization") || "").trim();
  return Boolean(secret) && authorization === `Bearer ${secret}`;
}

function base64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function randomString(size = 32) {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes);
  return base64Url(bytes);
}

async function createChallenge(verifier) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier)
  );
  return base64Url(new Uint8Array(hash));
}

async function mpRequest(url, options = {}) {
  const response = await fetch(url, options);
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const message = data.message || data.error_description || data.error ||
      `Mercado Pago respondeu com HTTP ${response.status}.`;
    throw new Error(String(message));
  }

  return data;
}

async function exchangeCode(env, code, verifier) {
  return mpRequest(`${MP_API_URL}/oauth/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Accept": "application/json"
    },
    body: JSON.stringify({
      client_id: env.MP_CLIENT_ID,
      client_secret: env.MP_CLIENT_SECRET,
      grant_type: "authorization_code",
      code,
      redirect_uri: env.MP_REDIRECT_URI,
      code_verifier: verifier
    })
  });
}

function tokenExpiration(data) {
  const seconds = Number(data.expires_in);
  return Number.isFinite(seconds) && seconds > 0
    ? Date.now() + seconds * 1000
    : 0;
}

async function refreshToken(env, account) {
  const data = await mpRequest(`${MP_API_URL}/oauth/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Accept": "application/json"
    },
    body: JSON.stringify({
      client_id: env.MP_CLIENT_ID,
      client_secret: env.MP_CLIENT_SECRET,
      grant_type: "refresh_token",
      refresh_token: account.refresh_token
    })
  });

  return {
    ...account,
    access_token: data.access_token,
    // O Mercado Pago pode emitir um refresh_token novo a cada renovação.
    refresh_token: data.refresh_token || account.refresh_token,
    public_key: data.public_key || account.public_key || null,
    granted_scopes: data.scope || account.granted_scopes || "",
    live_mode: typeof data.live_mode === "boolean" ? data.live_mode : account.live_mode,
    expires_at: tokenExpiration(data),
    updated_at: new Date().toISOString()
  };
}

async function getAccount(env) {
  const raw = await env.MP_KV.get(GLOBAL_ACCOUNT_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function saveAccount(env, account) {
  await env.MP_KV.put(GLOBAL_ACCOUNT_KEY, JSON.stringify(account));
}

async function getValidAccount(env) {
  const account = await getAccount(env);
  if (!account) {
    return {
      error: "Nenhuma conta Mercado Pago foi conectada à gateway global.",
      status: 404
    };
  }

  const expiresAt = Number(account.expires_at || 0);
  const expiresSoon = !Number.isFinite(expiresAt) ||
    expiresAt <= Date.now() + 120000;

  if (!expiresSoon) return { account };

  if (!account.refresh_token) {
    return {
      error: "Autorização expirada. Conecte o Mercado Pago novamente.",
      status: 401
    };
  }

  try {
    const updated = await refreshToken(env, account);
    await saveAccount(env, updated);
    return { account: updated };
  } catch (error) {
    return {
      error: "Não foi possível renovar o token. Conecte novamente.",
      status: 401
    };
  }
}

// Inicia uma única autorização global. Não recebe nem exige guild_id.
// A rota é protegida pelo BOT_API_SECRET para impedir que terceiros
// substituam a conta central da gateway.
async function startOAuth(request, env) {
  if (!authorized(request, env)) {
    return json({ error: "Não autorizado. Confira o BOT_API_SECRET." }, 401);
  }

  const missing = missingConfig(env);
  if (missing.length) {
    return json({ error: "Configuração incompleta.", missing }, 500);
  }

  const state = randomString(32);
  const verifier = randomString(64);
  const challenge = await createChallenge(verifier);

  await env.MP_KV.put(`${STATE_PREFIX}${state}`, JSON.stringify({
    verifier,
    created_at: Date.now()
  }), { expirationTtl: 600 });

  const authorizationUrl = new URL(MP_AUTH_URL);
  authorizationUrl.searchParams.set("client_id", env.MP_CLIENT_ID);
  authorizationUrl.searchParams.set("response_type", "code");
  authorizationUrl.searchParams.set("platform_id", "mp");
  authorizationUrl.searchParams.set("state", state);
  authorizationUrl.searchParams.set("redirect_uri", env.MP_REDIRECT_URI);
  authorizationUrl.searchParams.set("code_challenge", challenge);
  authorizationUrl.searchParams.set("code_challenge_method", "S256");
  // Os escopos são concedidos conforme as permissões habilitadas na aplicação MP.

  return json({
    ok: true,
    authorization_url: authorizationUrl.toString(),
    connection: "global"
  });
}

async function oauthCallback(request, env) {
  const missing = missingConfig(env, false);
  if (missing.length) {
    return html(
      "Configuração incompleta",
      `Configure no Cloudflare Worker: ${missing.join(", ")}`,
      500
    );
  }

  const url = new URL(request.url);
  if (url.searchParams.get("error")) {
    return html(
      "Conexão não autorizada",
      "A autorização do Mercado Pago foi cancelada ou recusada. Você pode iniciar novamente.",
      400
    );
  }

  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (!code || !state) {
    return html(
      "Retorno incompleto",
      "O Mercado Pago não retornou o código e o estado necessários. Inicie a conexão novamente.",
      400
    );
  }

  const stateKey = `${STATE_PREFIX}${state}`;
  const rawState = await env.MP_KV.get(stateKey);
  if (!rawState) {
    return html(
      "Solicitação inválida",
      "Essa autorização expirou ou já foi utilizada. Inicie novamente.",
      400
    );
  }

  // State de uso único: impede reutilização do mesmo retorno OAuth.
  await env.MP_KV.delete(stateKey);

  let stateData;
  try {
    stateData = JSON.parse(rawState);
  } catch {
    return html("Falha na conexão", "Não foi possível validar a solicitação.", 400);
  }

  const age = Date.now() - Number(stateData.created_at || 0);
  if (!stateData.verifier || !Number.isFinite(age) || age < 0 || age > 10 * 60 * 1000) {
    return html(
      "Solicitação expirada",
      "A tentativa de autorização expirou. Inicie uma nova conexão.",
      400
    );
  }

  try {
    const tokenData = await exchangeCode(env, code, stateData.verifier);
    if (!tokenData.access_token || !tokenData.refresh_token) {
      throw new Error(
        "O Mercado Pago não retornou access_token e refresh_token. Confira a autorização offline_access."
      );
    }
    const grantedScopes = String(tokenData.scope || '').split(/\s+/).filter(Boolean);
    if (!grantedScopes.includes('offline_access')) {
      throw new Error('A conta não concedeu o escopo offline_access. Refaça a autorização com a permissão de renovação habilitada.');
    }
    if (!grantedScopes.includes('write') || !grantedScopes.includes('read')) {
      throw new Error('A conta autorizada não concedeu as permissões read/write necessárias para consultar a conta e criar pagamentos. Revise as permissões da aplicação Mercado Pago.');
    }

    const profile = await mpRequest(`${MP_API_URL}/users/me`, {
      method: "GET",
      headers: {
        "Authorization": `Bearer ${tokenData.access_token}`,
        "Accept": "application/json"
      }
    });

    const now = new Date().toISOString();
    await saveAccount(env, {
      connection: "global",
      mp_user_id: profile.id || tokenData.user_id || null,
      nickname: profile.nickname || null,
      access_token: tokenData.access_token,
      refresh_token: tokenData.refresh_token,
      public_key: tokenData.public_key || null,
      granted_scopes: String(tokenData.scope || ""),
      live_mode: Boolean(tokenData.live_mode),
      expires_at: tokenExpiration(tokenData),
      connected_at: now,
      updated_at: now
    });

    const accountName = profile.nickname
      ? `Conta ${profile.nickname} conectada à gateway global do Return System.`
      : "Sua conta foi conectada à gateway global do Return System.";

    return html("Conta conectada!", `${accountName} Você já pode fechar esta página.`);
  } catch (error) {
    // A mensagem não inclui tokens; não registrar nem devolver credenciais.
    return html(
      "Não foi possível conectar",
      error.message || "Ocorreu um erro durante a autorização.",
      400
    );
  }
}

async function getToken(request, env) {
  if (!authorized(request, env)) return json({ error: "Não autorizado." }, 401);

  const missing = missingConfig(env);
  if (missing.length) {
    return json({ error: "Configuração incompleta.", missing }, 500);
  }

  const result = await getValidAccount(env);
  if (result.error) return json({ error: result.error }, result.status);

  const account = result.account;
  return json({
    ok: true,
    connected: true,
    scope: "global",
    access_token: account.access_token,
    public_key: account.public_key,
    mp_user_id: account.mp_user_id,
    nickname: account.nickname,
    live_mode: account.live_mode,
    expires_at: account.expires_at
  });
}

async function accountStatus(request, env) {
  if (!authorized(request, env)) return json({ error: "Não autorizado." }, 401);
  if (!env.MP_KV) return json({ error: "KV não configurado." }, 500);

  const account = await getAccount(env);
  if (!account) {
    return json({ ok: true, connected: false, scope: "global" });
  }

  return json({
    ok: true,
    connected: true,
    scope: "global",
    mp_user_id: account.mp_user_id,
    nickname: account.nickname,
    live_mode: account.live_mode,
    connected_at: account.connected_at,
    expires_at: account.expires_at
  });
}

async function disconnectAccount(request, env) {
  if (!authorized(request, env)) return json({ error: "Não autorizado." }, 401);
  if (!env.MP_KV) return json({ error: "KV não configurado." }, 500);

  await env.MP_KV.delete(GLOBAL_ACCOUNT_KEY);
  return json({ ok: true, disconnected: true, scope: "global" });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method.toUpperCase();

    try {
      if (path === "/health" && method === "GET") {
        return json({
          ok: true,
          service: "Return System",
          gateway: "Mercado Pago OAuth",
          connection: "global"
        });
      }

      // Diagnóstico público sem revelar valores de segredos.
      if (path === "/debug/config" && method === "GET") {
        const configured = {
          bot_secret_configured: Boolean(String(env.BOT_API_SECRET || "").trim()),
          mp_client_id_configured: Boolean(String(env.MP_CLIENT_ID || "").trim()),
          mp_client_secret_configured: Boolean(String(env.MP_CLIENT_SECRET || "").trim()),
          redirect_uri_configured: Boolean(String(env.MP_REDIRECT_URI || "").trim()),
          kv_configured: Boolean(env.MP_KV),
          assets_configured: Boolean(env.ASSETS)
        };

        const missing = Object.entries(configured)
          .filter(([key, value]) => key.endsWith("_configured") && !value)
          .map(([key]) => key.replace("_configured", ""));

        return json({
          ...configured,
          missing,
          available_bindings: Object.keys(env).sort()
        });
      }

      if (path === "/auth/mercadopago/start" && method === "POST") {
        return await startOAuth(request, env);
      }

      if (path === "/auth/mercadopago/start" && method === "GET") {
        return json({
          error: "Esta rota exige POST autenticado pelo bot ou Termux.",
          method_required: "POST",
          body_required: false
        }, 405);
      }

      if (path === "/auth/mercadopago/callback" && method === "GET") {
        return await oauthCallback(request, env);
      }

      if (path === "/internal/mp/token" && method === "POST") {
        return await getToken(request, env);
      }

      // GET e POST são aceitos para facilitar a integração do bot existente.
      if (path === "/internal/mp/status" && (method === "GET" || method === "POST")) {
        return await accountStatus(request, env);
      }

      if (path === "/internal/mp/disconnect" && method === "POST") {
        return await disconnectAccount(request, env);
      }

      if (
        env.ASSETS &&
        method === "GET" &&
        !path.startsWith("/auth/") &&
        !path.startsWith("/internal/")
      ) {
        return await env.ASSETS.fetch(request);
      }

      if (path === "/" && method === "GET") {
        return html(
          "Return System",
          "Gateway global do Mercado Pago ativa. A autorização deve ser iniciada pelo bot ou por uma chamada autenticada."
        );
      }

      return json({ error: "Rota não encontrada." }, 404);
    } catch (error) {
      return json({ error: error.message || "Erro desconhecido." }, 500);
    }
  }
};
