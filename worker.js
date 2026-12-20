
const MP_AUTH_URL = "https://auth.mercadopago.com/authorization";
const MP_API_URL = "https://api.mercadopago.com";

const STATE_PREFIX = "mp_oauth_state:";
const ACCOUNT_PREFIX = "mp_account:";

// ========================================
// RESPOSTAS
// ========================================

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function html(title, message, status = 200) {
  const safeTitle = escapeHtml(title);
  const safeMessage = escapeHtml(message);

  return new Response(`<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${safeTitle} - Return System</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 24px;
      background: #080b12;
      color: #f5f7ff;
      font-family: Arial, sans-serif;
    }
    .card {
      width: 100%;
      max-width: 440px;
      padding: 35px;
      border: 1px solid #252c3a;
      border-radius: 18px;
      background: #111722;
      text-align: center;
      box-shadow: 0 20px 70px #0008;
    }
    .logo {
      font-size: 13px;
      letter-spacing: 4px;
      color: #aab5ca;
      margin-bottom: 25px;
    }
    h1 { font-size: 25px; margin-bottom: 12px; }
    p { color: #aab5ca; line-height: 1.6; }
    .status {
      display: inline-block;
      margin-bottom: 18px;
      padding: 9px 14px;
      border-radius: 20px;
      background: #143526;
      color: #68e5a2;
      font-size: 13px;
    }
  </style>
</head>
<body>
  <main class="card">
    <div class="logo">RETURN SYSTEM</div>
    <div class="status">● Sistema de integração</div>
    <h1>${safeTitle}</h1>
    <p>${safeMessage}</p>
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

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;"
  })[char]);
}

// ========================================
// CONFIGURAÇÕES E SEGURANÇA
// ========================================

function missingConfig(env, needsBotSecret = true) {
  const missing = [];

  if (!env.MP_CLIENT_ID) missing.push("MP_CLIENT_ID");
  if (!env.MP_CLIENT_SECRET) missing.push("MP_CLIENT_SECRET");
  if (!env.MP_REDIRECT_URI) missing.push("MP_REDIRECT_URI");
  if (!env.MP_KV) missing.push("MP_KV");

  if (needsBotSecret && !env.BOT_API_SECRET) {
    missing.push("BOT_API_SECRET");
  }

  return missing;
}

function authorized(request, env) {
  if (!env.BOT_API_SECRET) return false;

  return request.headers.get("Authorization") ===
    `Bearer ${env.BOT_API_SECRET}`;
}

function validGuildId(value) {
  return /^\d{5,25}$/.test(String(value || ""));
}

async function readBody(request) {
  const length = Number(request.headers.get("Content-Length") || 0);

  if (length > 10000) {
    throw new Error("Corpo da requisição muito grande.");
  }

  try {
    return await request.json();
  } catch {
    throw new Error("JSON inválido.");
  }
}

// ========================================
// PKCE E STATE
// ========================================

function base64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function randomString(size = 32) {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes);
  return base64Url(bytes);
}

async function createChallenge(verifier) {
  const data = new TextEncoder().encode(verifier);

  const hash = await crypto.subtle.digest("SHA-256", data);

  return base64Url(new Uint8Array(hash));
}

// ========================================
// MERCADO PAGO API
// ========================================

async function mpRequest(url, options = {}) {
  const response = await fetch(url, options);
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const message =
      data.message ||
      data.error_description ||
      data.error ||
      `Erro no Mercado Pago: HTTP ${response.status}`;

    throw new Error(String(message));
  }

  return data;
}

async function exchangeCode(env, code, verifier) {
  return await mpRequest(`${MP_API_URL}/oauth/token`, {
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

async function refreshToken(env, currentAccount) {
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
      refresh_token: currentAccount.refresh_token
    })
  });

  const updatedAccount = {
    ...currentAccount,
    access_token: data.access_token,
    refresh_token: data.refresh_token || currentAccount.refresh_token,
    public_key: data.public_key || currentAccount.public_key,
    expires_at: tokenExpiration(data),
    updated_at: new Date().toISOString()
  };

  return updatedAccount;
}

function tokenExpiration(data) {
  const seconds = Number(data.expires_in);

  if (!Number.isFinite(seconds) || seconds <= 0) {
    return 0;
  }

  return Date.now() + seconds * 1000;
}

// ========================================
// CONTAS NO KV
// ========================================

async function getAccount(env, guildId) {
  const raw = await env.MP_KV.get(
    `${ACCOUNT_PREFIX}${guildId}`
  );

  if (!raw) return null;

  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function saveAccount(env, guildId, account) {
  await env.MP_KV.put(
    `${ACCOUNT_PREFIX}${guildId}`,
    JSON.stringify(account)
  );
}

async function getValidAccount(env, guildId) {
  const account = await getAccount(env, guildId);

  if (!account) {
    return {
      error: "Este servidor ainda não conectou uma conta Mercado Pago.",
      status: 404
    };
  }

  const expiresSoon =
    account.expires_at &&
    account.expires_at <= Date.now() + 120000;

  if (!expiresSoon) {
    return { account };
  }

  if (!account.refresh_token) {
    return {
      error: "A autorização expirou. Conecte novamente o Mercado Pago.",
      status: 401
    };
  }

  try {
    const updated = await refreshToken(env, account);

    await saveAccount(env, guildId, updated);

    return { account: updated };
  } catch {
    return {
      error: "Não foi possível renovar a autorização. Reconecte o Mercado Pago.",
      status: 401
    };
  }
}

// ========================================
// INICIAR CONEXÃO OAUTH
// POST /auth/mercadopago/start
// ========================================

async function startOAuth(request, env) {
  if (!authorized(request, env)) {
    return json({ error: "Não autorizado." }, 401);
  }

  const missing = missingConfig(env);

  if (missing.length) {
    return json({
      error: "Configuração incompleta.",
      missing
    }, 500);
  }

  const body = await readBody(request);
  const guildId = String(body.guild_id || body.guildId || "");

  if (!validGuildId(guildId)) {
    return json({
      error: "guild_id inválido."
    }, 400);
  }

  const state = randomString(32);
  const verifier = randomString(64);
  const challenge = await createChallenge(verifier);

  await env.MP_KV.put(
    `${STATE_PREFIX}${state}`,
    JSON.stringify({
      guild_id: guildId,
      verifier,
      created_at: Date.now()
    }),
    { expirationTtl: 600 }
  );

  const authorizationUrl = new URL(MP_AUTH_URL);

  authorizationUrl.searchParams.set(
    "client_id",
    env.MP_CLIENT_ID
  );

  authorizationUrl.searchParams.set(
    "response_type",
    "code"
  );

  authorizationUrl.searchParams.set(
    "platform_id",
    "mp"
  );

  authorizationUrl.searchParams.set(
    "state",
    state
  );

  authorizationUrl.searchParams.set(
    "redirect_uri",
    env.MP_REDIRECT_URI
  );

  authorizationUrl.searchParams.set(
    "code_challenge",
    challenge
  );

  authorizationUrl.searchParams.set(
    "code_challenge_method",
    "S256"
  );

  return json({
    ok: true,
    authorization_url: authorizationUrl.toString()
  });
}

// ========================================
// CALLBACK DO MERCADO PAGO
// GET /auth/mercadopago/callback
// ========================================

async function oauthCallback(request, env) {
  const missing = missingConfig(env, false);

  if (missing.length) {
    return html(
      "Configuração incompleta",
      `Configure as variáveis do Worker: ${missing.join(", ")}`,
      500
    );
  }

  const url = new URL(request.url);

  const error = url.searchParams.get("error");

  if (error) {
    return html(
      "Conexão cancelada",
      "A autorização do Mercado Pago não foi concluída.",
      400
    );
  }

  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");

  if (!code || !state) {
    return html(
      "Falha na conexão",
      "O Mercado Pago não retornou os dados necessários.",
      400
    );
  }

  const stateKey = `${STATE_PREFIX}${state}`;
  const rawState = await env.MP_KV.get(stateKey);

  if (!rawState) {
    return html(
      "Solicitação inválida",
      "Esta autorização expirou ou já foi utilizada. Inicie a conexão novamente.",
      400
    );
  }

  // O state é de uso único.
  await env.MP_KV.delete(stateKey);

  let stateData;

  try {
    stateData = JSON.parse(rawState);
  } catch {
    return html(
      "Falha na conexão",
      "Não foi possível validar a solicitação.",
      400
    );
  }

  const guildId = String(stateData.guild_id || "");

  if (!validGuildId(guildId) || !stateData.verifier) {
    return html(
      "Falha na conexão",
      "Os dados da autorização são inválidos.",
      400
    );
  }

  try {
    // Troca o código de autorização pelos tokens.
    const tokenData = await exchangeCode(
      env,
      code,
      stateData.verifier
    );

    if (!tokenData.access_token || !tokenData.refresh_token) {
      throw new Error("O Mercado Pago não retornou os tokens necessários.");
    }

    // Consulta a conta autorizada.
    const profile = await mpRequest(`${MP_API_URL}/users/me`, {
      method: "GET",
      headers: {
        "Authorization": `Bearer ${tokenData.access_token}`,
        "Accept": "application/json"
      }
    });

    const account = {
      guild_id: guildId,
      mp_user_id: profile.id || tokenData.user_id || null,
      nickname: profile.nickname || null,
      access_token: tokenData.access_token,
      refresh_token: tokenData.refresh_token,
      public_key: tokenData.public_key || null,
      expires_at: tokenExpiration(tokenData),
      connected_at: new Date().toISOString(),
      updated_at: new Date().toISOString()
    };

    await saveAccount(env, guildId, account);

    return html(
      "Conta conectada!",
      "Sua conta Mercado Pago foi vinculada com sucesso ao servidor Discord. Você já pode fechar esta página."
    );
  } catch (error) {
    return html(
      "Não foi possível conectar",
      error.message || "Ocorreu um erro durante a autorização.",
      400
    );
  }
}

// ========================================
// BUSCAR TOKEN PARA O BOT
// POST /internal/mp/token
// ========================================

async function getToken(request, env) {
  if (!authorized(request, env)) {
    return json({ error: "Não autorizado." }, 401);
  }

  const missing = missingConfig(env);

  if (missing.length) {
    return json({
      error: "Configuração incompleta.",
      missing
    }, 500);
  }

  const body = await readBody(request);
  const guildId = String(body.guild_id || body.guildId || "");

  if (!validGuildId(guildId)) {
    return json({ error: "guild_id inválido." }, 400);
  }

  const result = await getValidAccount(env, guildId);

  if (result.error) {
    return json({ error: result.error }, result.status);
  }

  const account = result.account;

  return json({
    ok: true,
    access_token: account.access_token,
    public_key: account.public_key,
    mp_user_id: account.mp_user_id,
    nickname: account.nickname,
    expires_at: account.expires_at
  });
}

// ========================================
// VERIFICAR CONTA CONECTADA
// POST /internal/mp/status
// ========================================

async function accountStatus(request, env) {
  if (!authorized(request, env)) {
    return json({ error: "Não autorizado." }, 401);
  }

  if (!env.MP_KV) {
    return json({ error: "KV não configurado." }, 500);
  }

  const body = await readBody(request);
  const guildId = String(body.guild_id || body.guildId || "");

  if (!validGuildId(guildId)) {
    return json({ error: "guild_id inválido." }, 400);
  }

  const account = await getAccount(env, guildId);

  if (!account) {
    return json({
      ok: true,
      connected: false
    });
  }

  return json({
    ok: true,
    connected: true,
    mp_user_id: account.mp_user_id,
    nickname: account.nickname,
    connected_at: account.connected_at
  });
}

// ========================================
// DESVINCULAR CONTA
// POST /internal/mp/disconnect
// ========================================

async function disconnectAccount(request, env) {
  if (!authorized(request, env)) {
    return json({ error: "Não autorizado." }, 401);
  }

  if (!env.MP_KV) {
    return json({ error: "KV não configurado." }, 500);
  }

  const body = await readBody(request);
  const guildId = String(body.guild_id || body.guildId || "");

  if (!validGuildId(guildId)) {
    return json({ error: "guild_id inválido." }, 400);
  }

  await env.MP_KV.delete(`${ACCOUNT_PREFIX}${guildId}`);

  return json({
    ok: true,
    disconnected: true
  });
}

// ========================================
// WORKER PRINCIPAL
// ========================================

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
          gateway: "Mercado Pago OAuth"
        });
      }

      if (path === "/auth/mercadopago/start" && method === "POST") {
        return await startOAuth(request, env);
      }

      if (path === "/auth/mercadopago/callback" && method === "GET") {
        return await oauthCallback(request, env);
      }

      if (path === "/internal/mp/token" && method === "POST") {
        return await getToken(request, env);
      }

      if (path === "/internal/mp/status" && method === "POST") {
        return await accountStatus(request, env);
      }

      if (path === "/internal/mp/disconnect" && method === "POST") {
        return await disconnectAccount(request, env);
      }

      // Mantém o site estático disponível, quando configurado.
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
          "Gateway de integração com o Mercado Pago ativo."
        );
      }

      return json({
        error: "Rota não encontrada."
      }, 404);

    } catch (error) {
      return json({
        error: error.message || "Erro interno do servidor."
      }, 500);
    }
  }
};
