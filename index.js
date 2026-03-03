import fs from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { randomBytes } from "node:crypto";
import {
  beginOidcAuthorization,
  exchangeAuthorizationCode,
  pollForAuthorizationCode,
  verifyIdToken,
  verifyOwnerSessionProof,
} from "./src/oidc.js";
import { SignatureEngine, resolveAgentId } from "./src/signer.js";
import { readJsonFile, readJsonl, statePaths, writeJsonFile } from "./src/state.js";
import { verifyState } from "./src/verify.js";

const DEFAULT_OIDC_ORIGIN = "http://localhost";
const DEFAULT_BROWSER_QR = true;
const DEFAULT_GATEWAY_PORT = 18789;
const LOGIN_QR_ROUTE_PATH = "/alienid-signature-demo/login-qr";
const LOGIN_QR_SESSION_FILE = "current-login.json";
const LOGIN_QR_SESSION_TTL_MS = 10 * 60 * 1000;

const plugin = {
  id: "alienid-signature-demo",
  name: "AlienID Signature Demo",
  description:
    "Alien ID SSO onboarding + signed OpenClaw action/message provenance with visible console traces",
  configSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      enabled: { type: "boolean", default: true },
      ssoBaseUrl: { type: "string", default: "https://sso.alien-api.com" },
      providerAddress: { type: "string" },
      ownerProfileUrl: { type: "string", default: "https://alien.id/legal" },
      oidcOrigin: { type: "string", default: DEFAULT_OIDC_ORIGIN },
      requireOwnerKeyProof: { type: "boolean", default: true },
      issuer: { type: "string" },
      pollIntervalMs: { type: "number", default: 3000, minimum: 500 },
      pollTimeoutSec: { type: "number", default: 300, minimum: 30 },
      openBrowserQr: { type: "boolean", default: DEFAULT_BROWSER_QR },
      decorateOutgoingMessages: { type: "boolean", default: false },
      injectToolResultSignature: { type: "boolean", default: true },
      verboseConsole: { type: "boolean", default: true },
    },
  },
  register(api) {
    const cfg = resolvePluginConfig(api.pluginConfig || {});
    const stateDir = path.join(api.runtime.state.resolveStateDir(), "alienid-signatures", api.id);
    const paths = statePaths(stateDir);

    let enginePromise = null;
    let warnedMissingBinding = false;
    const latestToolSigs = new Map();

    function logInfo(message) {
      api.logger.info(`[AlienID-SIG] ${message}`);
    }

    function logWarn(message) {
      api.logger.warn(`[AlienID-SIG] ${message}`);
    }

    function buildBrowserQrHtml(params) {
      const deepLinkJson = JSON.stringify(params.deepLink);
      const pollingCodeJson = JSON.stringify(params.pollingCode);
      const providerAddressJson = JSON.stringify(params.providerAddress);
      const ssoBaseUrlJson = JSON.stringify(params.ssoBaseUrl);
      return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Alien ID Login QR</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #f5f7fb;
      --card: #ffffff;
      --text: #14213d;
      --muted: #51627a;
      --accent: #009fb7;
      --border: #d7deea;
      --shadow: 0 16px 30px rgba(16, 24, 40, 0.12);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: "IBM Plex Sans", "Segoe UI", sans-serif;
      background: radial-gradient(1200px 500px at 10% -10%, #d7f9ff 0, transparent 60%), var(--bg);
      color: var(--text);
    }
    .wrap {
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 28px;
    }
    .card {
      width: min(780px, 100%);
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 22px;
      box-shadow: var(--shadow);
      padding: 26px;
      display: grid;
      gap: 18px;
    }
    .eyebrow {
      color: var(--accent);
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      font-size: 12px;
    }
    h1 {
      margin: 0;
      font-size: clamp(24px, 4vw, 34px);
      line-height: 1.12;
    }
    p {
      margin: 0;
      color: var(--muted);
      line-height: 1.5;
    }
    .grid {
      display: grid;
      gap: 18px;
      grid-template-columns: 360px 1fr;
      align-items: start;
    }
    .qr-box {
      width: 360px;
      height: 360px;
      border-radius: 18px;
      border: 1px solid var(--border);
      background: #fff;
      display: grid;
      place-items: center;
      overflow: hidden;
    }
    #qr-status {
      font-size: 14px;
      color: var(--muted);
      text-align: center;
      padding: 18px;
    }
    .meta {
      display: grid;
      gap: 10px;
      font-size: 14px;
    }
    .meta code {
      display: block;
      white-space: pre-wrap;
      word-break: break-all;
      font-size: 12px;
      line-height: 1.4;
      padding: 10px 12px;
      border-radius: 10px;
      background: #f2f5f9;
      border: 1px solid var(--border);
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 4px;
    }
    .btn {
      appearance: none;
      border: 0;
      border-radius: 999px;
      padding: 10px 16px;
      font: inherit;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
    }
    .btn-primary {
      background: var(--accent);
      color: white;
    }
    .btn-secondary {
      background: #edf2f8;
      color: #1f3557;
    }
    @media (max-width: 860px) {
      .card { padding: 18px; border-radius: 16px; }
      .grid { grid-template-columns: 1fr; }
      .qr-box { width: min(82vw, 360px); height: min(82vw, 360px); margin: 0 auto; }
    }
  </style>
</head>
<body>
  <main class="wrap">
    <section class="card">
      <div class="eyebrow">OpenClaw Onboarding</div>
      <h1>Sign in with Alien App</h1>
      <p>Scan this QR code with Alien App to complete owner binding for this OpenClaw instance.</p>
      <div class="grid">
        <div class="qr-box">
          <div id="qrcode"></div>
          <div id="qr-status">Preparing QR code...</div>
        </div>
        <div class="meta">
          <div>
            <strong>Polling code</strong>
            <code id="polling-code"></code>
          </div>
          <div>
            <strong>Provider address</strong>
            <code id="provider-address"></code>
          </div>
          <div>
            <strong>SSO base URL</strong>
            <code id="sso-base-url"></code>
          </div>
          <div>
            <strong>Deep link</strong>
            <code id="deep-link"></code>
          </div>
          <div class="actions">
            <a id="open-link" class="btn btn-primary" target="_blank" rel="noopener noreferrer">Open Deep Link</a>
            <button id="copy-link" class="btn btn-secondary" type="button">Copy Link</button>
          </div>
        </div>
      </div>
    </section>
  </main>
  <script>
    (function() {
      const deepLink = ${deepLinkJson};
      const pollingCode = ${pollingCodeJson};
      const providerAddress = ${providerAddressJson};
      const ssoBaseUrl = ${ssoBaseUrlJson};

      const deepLinkEl = document.getElementById("deep-link");
      const pollingCodeEl = document.getElementById("polling-code");
      const providerAddressEl = document.getElementById("provider-address");
      const ssoBaseUrlEl = document.getElementById("sso-base-url");
      const openLinkEl = document.getElementById("open-link");
      const copyLinkBtn = document.getElementById("copy-link");
      const statusEl = document.getElementById("qr-status");
      const qrEl = document.getElementById("qrcode");

      deepLinkEl.textContent = deepLink;
      pollingCodeEl.textContent = pollingCode;
      providerAddressEl.textContent = providerAddress;
      ssoBaseUrlEl.textContent = ssoBaseUrl;
      openLinkEl.href = deepLink;

      function showStatus(message) {
        if (statusEl) {
          statusEl.textContent = message;
        }
      }

      copyLinkBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(deepLink);
          copyLinkBtn.textContent = "Copied";
          setTimeout(() => { copyLinkBtn.textContent = "Copy Link"; }, 1200);
        } catch {
          copyLinkBtn.textContent = "Copy failed";
          setTimeout(() => { copyLinkBtn.textContent = "Copy Link"; }, 1600);
        }
      });

      function renderQr() {
        if (!window.QRCode) {
          showStatus("QR library unavailable. Use the deep link directly.");
          return;
        }
        if (statusEl) {
          statusEl.remove();
        }
        new window.QRCode(qrEl, {
          text: deepLink,
          width: 320,
          height: 320,
          correctLevel: window.QRCode.CorrectLevel.M
        });
      }

      const script = document.createElement("script");
      script.src = "https://cdn.jsdelivr.net/npm/qrcodejs@1.0.0/qrcode.min.js";
      script.onload = renderQr;
      script.onerror = () => showStatus("Could not load QR renderer. Use deep link button.");
      document.head.appendChild(script);
    })();
  </script>
</body>
</html>`;
    }

    async function openUrlInBrowser(url) {
      const hasDisplay = Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY);
      const isWsl = Boolean(process.env.WSL_DISTRO_NAME || process.env.WSL_INTEROP);
      const attempts = [];

      if (process.platform === "win32") {
        attempts.push({
          command: "cmd",
          argv: ["cmd", "/c", "start", "", `"${url}"`],
          windowsVerbatimArguments: true,
        });
      } else if (process.platform === "darwin") {
        attempts.push({ command: "open", argv: ["open", url] });
      } else if (process.platform === "linux") {
        if (!hasDisplay && !isWsl) {
          return { opened: false, reason: "no display detected (DISPLAY/WAYLAND_DISPLAY missing)" };
        }
        if (isWsl) {
          attempts.push({ command: "wslview", argv: ["wslview", url] });
        }
        attempts.push({ command: "xdg-open", argv: ["xdg-open", url] });
        attempts.push({ command: "gio open", argv: ["gio", "open", url] });
      } else {
        return { opened: false, reason: `unsupported platform ${process.platform}` };
      }

      const errors = [];
      for (const attempt of attempts) {
        try {
          const out = await api.runtime.system.runCommandWithTimeout(attempt.argv, {
            timeoutMs: 5_000,
            windowsVerbatimArguments: attempt.windowsVerbatimArguments === true,
          });
          if (out.code === 0) {
            return { opened: true, command: attempt.command };
          }
          const stderr = (out.stderr || "").trim();
          errors.push(`${attempt.command}: exit ${String(out.code)}${stderr ? ` (${stderr})` : ""}`);
        } catch (err) {
          errors.push(`${attempt.command}: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      return { opened: false, reason: errors.join("; ") };
    }

    function normalizeBasePath(value) {
      const raw = normalizeOptionalString(value);
      if (!raw) {
        return "";
      }
      const withLeadingSlash = raw.startsWith("/") ? raw : `/${raw}`;
      if (withLeadingSlash === "/") {
        return "";
      }
      return withLeadingSlash.endsWith("/") ? withLeadingSlash.slice(0, -1) : withLeadingSlash;
    }

    function resolveLoginQrRoutePaths() {
      const loaded = api.runtime.config.loadConfig();
      const basePath = normalizeBasePath(loaded.gateway?.controlUi?.basePath);
      if (!basePath) {
        return [LOGIN_QR_ROUTE_PATH];
      }
      return Array.from(new Set([LOGIN_QR_ROUTE_PATH, `${basePath}${LOGIN_QR_ROUTE_PATH}`]));
    }

    function resolveGatewayBaseUrls() {
      const loaded = api.runtime.config.loadConfig();
      const out = [];
      const remoteUrlRaw = normalizeOptionalString(loaded.gateway?.remote?.url);
      if (remoteUrlRaw) {
        try {
          const parsed = new URL(remoteUrlRaw);
          if (parsed.protocol === "ws:") {
            parsed.protocol = "http:";
          } else if (parsed.protocol === "wss:") {
            parsed.protocol = "https:";
          }
          parsed.search = "";
          parsed.hash = "";
          const trimmedPath = parsed.pathname.endsWith("/")
            ? parsed.pathname.slice(0, -1)
            : parsed.pathname;
          parsed.pathname = trimmedPath;
          out.push(parsed.toString().replace(/\/$/, ""));
        } catch {
          // ignore malformed remote URL
        }
      }

      const port =
        Number.isFinite(Number(loaded.gateway?.port)) && Number(loaded.gateway?.port) > 0
          ? Number(loaded.gateway.port)
          : DEFAULT_GATEWAY_PORT;
      const scheme = loaded.gateway?.tls?.enabled === true ? "https" : "http";
      const customHost = normalizeOptionalString(loaded.gateway?.customBindHost);
      const hosts = new Set(["127.0.0.1", "localhost"]);
      if (customHost) {
        hosts.add(customHost);
      }
      for (const host of hosts) {
        out.push(`${scheme}://${host}:${port}`);
      }
      return Array.from(new Set(out));
    }

    function resolveGatewayQrCandidates(sessionId) {
      const sid = encodeURIComponent(sessionId);
      const routePaths = resolveLoginQrRoutePaths();
      const bases = resolveGatewayBaseUrls();
      const out = [];
      for (const base of bases) {
        for (const routePath of routePaths) {
          out.push(`${base}${routePath}?sid=${sid}`);
        }
      }
      return Array.from(new Set(out));
    }

    async function resolveReachableGatewayQrUrl(sessionId) {
      const candidates = resolveGatewayQrCandidates(sessionId);
      for (const candidate of candidates) {
        try {
          const res = await fetch(candidate, {
            method: "GET",
            redirect: "manual",
            signal: AbortSignal.timeout(1200),
          });
          if (res.status < 200 || res.status >= 300) {
            continue;
          }
          const text = await res.text();
          // Control UI fallback can also return HTTP 200 for unknown paths.
          // Treat gateway-hosted QR as available only when our marker is present.
          if (text.includes("<title>Alien ID Login QR</title>")) {
            return candidate;
          }
        } catch {
          // try next candidate
        }
      }
      return null;
    }

    async function persistLoginQrSession(params) {
      const authUiDir = path.join(stateDir, "auth-ui");
      await fs.mkdir(authUiDir, { recursive: true });
      const sessionId = randomBytes(16).toString("hex");
      const record = {
        sessionId,
        createdAt: Date.now(),
        deepLink: params.deepLink,
        pollingCode: params.pollingCode,
        providerAddress: params.providerAddress,
        ssoBaseUrl: params.ssoBaseUrl,
      };
      const jsonPath = path.join(authUiDir, LOGIN_QR_SESSION_FILE);
      await writeJsonFile(jsonPath, record, 0o600);

      const htmlPath = path.join(authUiDir, `alienid-login-${Date.now()}.html`);
      await fs.writeFile(htmlPath, buildBrowserQrHtml(record), "utf8");
      return { sessionId, htmlPath };
    }

    function writeHtmlResponse(res, statusCode, html) {
      res.statusCode = statusCode;
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.end(html);
    }

    function writeTextResponse(res, statusCode, text) {
      res.statusCode = statusCode;
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      res.end(text);
    }

    function registerLoginQrHttpRoute(routePath) {
      api.registerHttpRoute({
        path: routePath,
        handler: async (req, res) => {
          const reqUrl = new URL(req.url || "/", "http://localhost");
          const sid = normalizeOptionalString(reqUrl.searchParams.get("sid"));
          if (!sid) {
            writeTextResponse(res, 400, "Missing sid");
            return;
          }

          const sessionPath = path.join(stateDir, "auth-ui", LOGIN_QR_SESSION_FILE);
          const session = await readJsonFile(sessionPath, null);
          if (!session || typeof session !== "object") {
            writeTextResponse(res, 404, "No active AlienID QR session");
            return;
          }

          const createdAt = Number(session.createdAt);
          if (!Number.isFinite(createdAt) || Date.now() - createdAt > LOGIN_QR_SESSION_TTL_MS) {
            writeTextResponse(res, 410, "AlienID QR session expired");
            return;
          }

          if (session.sessionId !== sid) {
            writeTextResponse(res, 403, "Invalid sid");
            return;
          }

          writeHtmlResponse(
            res,
            200,
            buildBrowserQrHtml({
              deepLink: String(session.deepLink || ""),
              pollingCode: String(session.pollingCode || ""),
              providerAddress: String(session.providerAddress || ""),
              ssoBaseUrl: String(session.ssoBaseUrl || ""),
            }),
          );
        },
      });
    }

    for (const routePath of resolveLoginQrRoutePaths()) {
      registerLoginQrHttpRoute(routePath);
    }

    async function openBrowserQrPage(params) {
      const persisted = await persistLoginQrSession(params);
      const gatewayUrl = await resolveReachableGatewayQrUrl(persisted.sessionId);
      if (gatewayUrl) {
        const gatewayOpen = await openUrlInBrowser(gatewayUrl);
        if (gatewayOpen.opened) {
          console.log(`[AlienID-SIG] Opened gateway-hosted QR page via ${gatewayOpen.command}.`);
          console.log(`[AlienID-SIG] QR page URL: ${gatewayUrl}`);
          return;
        }
        console.log(`[AlienID-SIG] Could not auto-open gateway QR page: ${gatewayOpen.reason || "unknown error"}`);
        console.log(`[AlienID-SIG] Gateway QR URL: ${gatewayUrl}`);
      }

      const fileUrl = pathToFileURL(persisted.htmlPath).href;
      const fileOpen = await openUrlInBrowser(fileUrl);
      if (fileOpen.opened) {
        console.log(`[AlienID-SIG] Opened local file QR page via ${fileOpen.command}.`);
      } else {
        console.log(`[AlienID-SIG] Could not auto-open local QR page: ${fileOpen.reason || "unknown error"}`);
      }
      console.log(`[AlienID-SIG] QR page: ${persisted.htmlPath}`);
    }

    function signatureBadge(kind, rec, detail) {
      return `${kind} agent=${rec.agentId} seq=${rec.seq} nonce=${rec.nonce} sig=${rec.signatureShort} hash=${rec.envelopeHashShort}${detail ? ` ${detail}` : ""}`;
    }

    async function getEngine() {
      if (!enginePromise) {
        const engine = new SignatureEngine({
          baseDir: stateDir,
          logger: api.logger,
          ownerProfileUrl: cfg.ownerProfileUrl,
        });
        enginePromise = engine.init().then(() => engine);
      }
      return await enginePromise;
    }

    async function maybeSignOperation(params) {
      if (!cfg.enabled) {
        return null;
      }
      const engine = await getEngine();
      if (!engine.isOwnerBound()) {
        if (!warnedMissingBinding) {
          logWarn("owner binding missing. Run: openclaw alienid login");
          warnedMissingBinding = true;
        }
        return null;
      }
      warnedMissingBinding = false;
      return await engine.appendOperation(params);
    }

    api.on("session_start", async (event, ctx) => {
      await getEngine();
      const owner = (await getEngine()).getOwnerBinding();
      if (owner?.binding?.payload?.ownerSessionSub) {
        logInfo(
          `session_start session=${event.sessionId} owner=${owner.binding.payload.ownerSessionSub} profile=${owner.binding.payload.ownerProfileUrl}`,
        );
      } else {
        logInfo(`session_start session=${event.sessionId} (owner not bound yet)`);
      }
      if (ctx?.agentId && ctx.agentId !== "main") {
        logInfo(`subagent_detected id=${ctx.agentId} session=${event.sessionId}`);
      }
    });

    api.on("before_tool_call", async (event, ctx) => {
      const rec = await maybeSignOperation({
        hook: "before_tool_call",
        operationType: "TOOL_CALL_PRE",
        action: event.toolName,
        payload: { params: event.params },
        ctx,
      });
      if (!rec) {
        return;
      }

      latestToolSigs.set(`${ctx?.sessionKey || ""}|${event.toolName}`, rec);
      if (cfg.verboseConsole) {
        logInfo(signatureBadge("TOOL_PRE", rec, `tool=${event.toolName}`));
      }
    });

    api.on("after_tool_call", async (event, ctx) => {
      const rec = await maybeSignOperation({
        hook: "after_tool_call",
        operationType: "TOOL_CALL_POST",
        action: event.toolName,
        payload: {
          params: event.params,
          result: event.result,
          error: event.error,
          durationMs: event.durationMs,
        },
        ctx,
      });
      if (!rec) {
        return;
      }

      latestToolSigs.set(`${ctx?.sessionKey || ""}|${event.toolName}`, rec);
      if (cfg.verboseConsole) {
        const status = event.error ? "error" : "ok";
        logInfo(signatureBadge("TOOL_POST", rec, `tool=${event.toolName} status=${status}`));
      }
    });

    api.on("tool_result_persist", (event, ctx) => {
      if (!cfg.injectToolResultSignature) {
        return;
      }

      const toolName = event.toolName || ctx.toolName || "unknown";
      const key = `${ctx?.sessionKey || ""}|${toolName}`;
      const rec = latestToolSigs.get(key);
      if (!rec) {
        return;
      }

      const message = event.message;
      if (!message || message.role !== "toolResult") {
        return;
      }

      const marker = `[AlienID-SIG] tool=${toolName} agent=${rec.agentId} sig=${rec.signatureShort} op=${rec.auditEntry.envelope.operationId}`;
      const block = { type: "text", text: marker };
      const content = Array.isArray(message.content) ? [...message.content, block] : [block];
      return {
        message: {
          ...message,
          content,
        },
      };
    });

    api.on("message_sending", async (event, ctx) => {
      const rec = await maybeSignOperation({
        hook: "message_sending",
        operationType: "MESSAGE_SEND",
        action: "message.send",
        payload: {
          to: event.to,
          content: event.content,
          metadata: event.metadata || null,
          channel: ctx?.channelId || null,
        },
        ctx: { ...ctx, agentId: resolveAgentId(ctx) },
      });

      if (!rec) {
        return;
      }

      if (cfg.verboseConsole) {
        logInfo(signatureBadge("MSG_SEND", rec, `to=${event.to}`));
      }

      if (cfg.decorateOutgoingMessages) {
        return {
          content: `${event.content}\n\n[AlienID-SIG ${rec.signatureShort}]`,
        };
      }
    });

    api.on("message_sent", async (event, ctx) => {
      const rec = await maybeSignOperation({
        hook: "message_sent",
        operationType: "MESSAGE_SENT",
        action: "message.sent",
        payload: {
          to: event.to,
          content: event.content,
          success: event.success,
          error: event.error || null,
          channel: ctx?.channelId || null,
        },
        ctx: { ...ctx, agentId: resolveAgentId(ctx) },
      });

      if (!rec) {
        return;
      }

      if (cfg.verboseConsole) {
        const status = event.success ? "ok" : "error";
        logInfo(signatureBadge("MSG_SENT", rec, `to=${event.to} status=${status}`));
      }
    });

    api.on("session_end", async (event, ctx) => {
      if (!cfg.verboseConsole) {
        return;
      }
      const agentId = resolveAgentId(ctx);
      logInfo(`session_end session=${event.sessionId} agent=${agentId} messages=${event.messageCount}`);
    });

    api.registerCli(
      ({ program }) => {
        const alien = program.command("alienid").description("Alien ID SSO + signature provenance demo");

        alien
          .command("login")
          .description("Run Alien SSO login and bind this OpenClaw instance to the owner session")
          .option("--sso-base-url <url>", "override SSO base URL")
          .option("--oidc-origin <origin>", "override OIDC Origin header used in authorize request")
          .option("--no-browser-qr", "disable browser QR page auto-open")
          .option("--provider-address <address>", "override provider address")
          .option("--timeout-sec <sec>", "poll timeout in seconds")
          .action(async (opts) => {
            try {
              const ssoBaseUrl = String(opts.ssoBaseUrl || cfg.ssoBaseUrl).trim();
              const providerAddress = String(opts.providerAddress || cfg.providerAddress).trim();
              const oidcOrigin = normalizeOrigin(String(opts.oidcOrigin || cfg.oidcOrigin || ""));
              const browserQr = opts.browserQr !== false && cfg.openBrowserQr !== false;
              const timeoutSec = Number(opts.timeoutSec || cfg.pollTimeoutSec);
              if (!providerAddress) {
                throw new Error("providerAddress is required (configure plugins.entries.alienid-signature-demo.config.providerAddress)");
              }

              console.log(`[AlienID-SIG] Starting OIDC login against ${ssoBaseUrl} (origin=${oidcOrigin})`);
              let auth;
              try {
                auth = await beginOidcAuthorization({
                  ssoBaseUrl,
                  providerAddress,
                  oidcOrigin,
                });
              } catch (err) {
                const msg = err instanceof Error ? err.message : String(err);
                if (oidcOrigin !== DEFAULT_OIDC_ORIGIN && msg.includes("Origin not allowed")) {
                  console.log(
                    `[AlienID-SIG] Origin ${oidcOrigin} was rejected by provider. Retrying with ${DEFAULT_OIDC_ORIGIN}.`,
                  );
                  auth = await beginOidcAuthorization({
                    ssoBaseUrl,
                    providerAddress,
                    oidcOrigin: DEFAULT_OIDC_ORIGIN,
                  });
                } else {
                  throw err;
                }
              }

              if (browserQr) {
                await openBrowserQrPage({
                  deepLink: auth.deepLink,
                  pollingCode: auth.pollingCode,
                  providerAddress,
                  ssoBaseUrl,
                });
              }

              console.log("\n[AlienID-SIG] Scan/open this deep link in Alien App:");
              console.log(auth.deepLink);
              console.log(`\n[AlienID-SIG] Polling code: ${auth.pollingCode}`);
              console.log("[AlienID-SIG] Waiting for approval...\n");

              const poll = await pollForAuthorizationCode({
                ssoBaseUrl,
                pollingCode: auth.pollingCode,
                pollIntervalMs: cfg.pollIntervalMs,
                timeoutSec,
              });

              const tokens = await exchangeAuthorizationCode({
                ssoBaseUrl,
                providerAddress,
                authorizationCode: poll.authorizationCode,
                codeVerifier: auth.codeVerifier,
              });

              const id = await verifyIdToken({
                ssoBaseUrl,
                providerAddress,
                idToken: tokens.id_token,
              });

              if (cfg.requireOwnerKeyProof && !poll.ownerProof) {
                throw new Error(
                  "OAuth poll did not return owner key proof (owner_proof). Upgrade SSO server or disable requireOwnerKeyProof.",
                );
              }

              let ownerSessionProof = null;
              if (poll.ownerProof) {
                const proofCheck = verifyOwnerSessionProof({
                  proof: poll.ownerProof,
                  expectedSessionAddress: id.payload.sub,
                  expectedProviderAddress: providerAddress,
                });
                if (!proofCheck.ok) {
                  throw new Error(`owner key proof verification failed: ${proofCheck.reason}`);
                }
                ownerSessionProof = proofCheck.proof;
                console.log(
                  `[AlienID-SIG] owner_key_proof verified session=${ownerSessionProof.sessionAddress} pub=${ownerSessionProof.sessionPublicKey.slice(0, 16)}...`,
                );
              }

              const engine = await getEngine();
              const owner = await engine.bindOwnerSession({
                issuer: id.issuer,
                providerAddress,
                ownerSessionSub: id.payload.sub,
                ownerAudience: id.payload.aud,
                ownerProfileUrl: cfg.ownerProfileUrl,
                idToken: tokens.id_token,
                accessToken: tokens.access_token,
                refreshToken: tokens.refresh_token,
                ownerSessionProof,
              });

              console.log("[AlienID-SIG] Owner binding created.");
              console.log(`[AlienID-SIG] owner_session_sub: ${owner.binding.payload.ownerSessionSub}`);
              console.log(`[AlienID-SIG] owner_profile: ${owner.binding.payload.ownerProfileUrl}`);
              console.log(`[AlienID-SIG] binding_id: ${owner.binding.id}`);
              console.log(`[AlienID-SIG] state_dir: ${stateDir}`);
            } catch (err) {
              console.error(`[AlienID-SIG] login failed: ${err instanceof Error ? err.message : String(err)}`);
              process.exitCode = 1;
            }
          });

        alien
          .command("status")
          .description("Show owner binding and signature demo status")
          .action(async () => {
            try {
              const owner = await readJsonFile(paths.ownerBinding, null);
              const seq = await readJsonFile(paths.seq, null);
              const nonces = await readJsonFile(paths.nonces, null);
              console.log(`[AlienID-SIG] state_dir: ${stateDir}`);
              console.log(`[AlienID-SIG] oidc_origin: ${cfg.oidcOrigin}`);
              console.log(`[AlienID-SIG] browser_qr: ${cfg.openBrowserQr}`);
              console.log(`[AlienID-SIG] require_owner_key_proof: ${cfg.requireOwnerKeyProof}`);
              if (!owner?.binding) {
                console.log("[AlienID-SIG] owner: NOT BOUND");
                console.log("[AlienID-SIG] run: openclaw alienid login");
                return;
              }
              console.log(`[AlienID-SIG] owner_session_sub: ${owner.binding.payload.ownerSessionSub}`);
              console.log(`[AlienID-SIG] owner_profile: ${owner.binding.payload.ownerProfileUrl}`);
              console.log(`[AlienID-SIG] provider: ${owner.binding.payload.providerAddress}`);
              console.log(`[AlienID-SIG] issuer: ${owner.binding.payload.issuer}`);
              if (owner.binding.payload.ownerSessionProof?.sessionPublicKey) {
                console.log(
                  `[AlienID-SIG] owner_session_pubkey: ${owner.binding.payload.ownerSessionProof.sessionPublicKey}`,
                );
              }
              console.log(`[AlienID-SIG] binding_id: ${owner.binding.id}`);
              console.log(`[AlienID-SIG] next_seq: ${seq?.nextSeq ?? "n/a"}`);
              console.log(`[AlienID-SIG] nonce_agents: ${Object.keys(nonces?.byAgent || {}).length}`);
            } catch (err) {
              console.error(`[AlienID-SIG] status failed: ${err instanceof Error ? err.message : String(err)}`);
              process.exitCode = 1;
            }
          });

        alien
          .command("verify")
          .description("Verify owner binding + full audit signature chain")
          .action(async () => {
            try {
              const result = await verifyState(stateDir);
              if (result.ok) {
                console.log(`[AlienID-SIG] verify OK (${result.operations} operations)`);
                console.log(`[AlienID-SIG] owner_session_sub=${result.ownerSessionSub}`);
                console.log(`[AlienID-SIG] agents=${result.agents.join(",") || "none"}`);
                return;
              }
              console.error(`[AlienID-SIG] verify FAILED with ${result.errorCount} issues:`);
              for (const msg of result.errors) {
                console.error(`  - ${msg}`);
              }
              process.exitCode = 1;
            } catch (err) {
              console.error(`[AlienID-SIG] verify failed: ${err instanceof Error ? err.message : String(err)}`);
              process.exitCode = 1;
            }
          });

        alien
          .command("export-proof")
          .description("Export owner binding + audit entries for external verification")
          .option("--out <path>", "output file", "./alienid-proof-bundle.json")
          .action(async (opts) => {
            try {
              const owner = await readJsonFile(paths.ownerBinding, null);
              const audit = await readJsonl(paths.auditJsonl);
              const bundle = {
                exportedAt: Date.now(),
                pluginId: api.id,
                stateDir,
                ownerBinding: owner,
                operations: audit,
              };
              const outPath = path.resolve(String(opts.out));
              await writeJsonFile(outPath, bundle, 0o644);
              console.log(`[AlienID-SIG] wrote proof bundle: ${outPath}`);
            } catch (err) {
              console.error(`[AlienID-SIG] export failed: ${err instanceof Error ? err.message : String(err)}`);
              process.exitCode = 1;
            }
          });
      },
      { commands: ["alienid"] },
    );

    api.registerService({
      id: "alienid-signature-demo",
      start: async () => {
        await getEngine();
        logInfo(`service started state_dir=${stateDir}`);
      },
      stop: async () => {
        logInfo("service stopped");
      },
    });
  },
};

function normalizeOptionalString(value) {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function originFromUrl(value) {
  const raw = normalizeOptionalString(value);
  if (!raw) {
    return undefined;
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return undefined;
    }
    return parsed.origin;
  } catch {
    return undefined;
  }
}

function normalizeOrigin(value) {
  return originFromUrl(value) || DEFAULT_OIDC_ORIGIN;
}

function resolvePluginConfig(raw) {
  const ownerProfileUrl = normalizeOptionalString(raw.ownerProfileUrl) || "https://alien.id/legal";
  const resolvedOidcOrigin = originFromUrl(raw.oidcOrigin) || DEFAULT_OIDC_ORIGIN;
  return {
    enabled: raw.enabled !== false,
    ssoBaseUrl: normalizeOptionalString(raw.ssoBaseUrl) || "https://sso.alien-api.com",
    providerAddress: normalizeOptionalString(raw.providerAddress) || "",
    ownerProfileUrl,
    oidcOrigin: resolvedOidcOrigin,
    requireOwnerKeyProof: raw.requireOwnerKeyProof !== false,
    issuer: typeof raw.issuer === "string" ? raw.issuer : "",
    pollIntervalMs: Number(raw.pollIntervalMs || 3000),
    pollTimeoutSec: Number(raw.pollTimeoutSec || 300),
    openBrowserQr: raw.openBrowserQr !== false,
    decorateOutgoingMessages: raw.decorateOutgoingMessages === true,
    injectToolResultSignature: raw.injectToolResultSignature !== false,
    verboseConsole: raw.verboseConsole !== false,
  };
}

export default plugin;
