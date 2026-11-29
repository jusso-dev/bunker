import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import https from "node:https";
import {
  mkdtempSync,
  writeFileSync,
  chmodSync,
  symlinkSync,
  rmSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { protectedFile, gatewayKey } from "../src/identity/files";
import { providers } from "../src/identity/federation";
import { createGateway } from "../src/gateway/server";
import { fixtures, listen, close, tlsCall } from "./identity-fixtures";
test("identity configuration fails closed on unsafe files, redirects, issuers, and remote upstreams", () => {
  const dir = mkdtempSync(join(tmpdir(), "bunker-config-")),
    path = join(dir, "config");
  const prior = {
    origin: process.env.BUNKER_ORIGIN,
    providers: process.env.BUNKER_IDENTITY_PROVIDERS_FILE,
    key: process.env.BUNKER_GATEWAY_SECRET_FILE,
  };
  try {
    writeFileSync(path, "test", { mode: 0o600 });
    assert.equal(protectedFile(path).toString(), "test");
    chmodSync(path, 0o644);
    assert.throws(() => protectedFile(path));
    chmodSync(path, 0o600);
    symlinkSync(path, join(dir, "link"));
    assert.throws(() => protectedFile(join(dir, "link")));
    assert.throws(() => protectedFile("relative"));
    assert.throws(() => protectedFile(dir));
    process.env.BUNKER_GATEWAY_SECRET_FILE = path;
    assert.throws(() => gatewayKey());
    process.env.BUNKER_ORIGIN = "https://bunker.example.test";
    process.env.BUNKER_IDENTITY_PROVIDERS_FILE = path;
    const valid = {
      id: "entra",
      name: "Entra",
      kind: "oidc",
      issuer: "https://issuer.example.test/tenant",
      clientId: "fixture",
      clientSecretFile: join(dir, "provider-secret"),
      redirectUri:
        "https://bunker.example.test/api/auth/federated/entra/callback",
    };
    for (const data of [
      [{ ...valid, issuer: "http://issuer.example.test" }],
      [{ ...valid, redirectUri: "https://evil.example.test/callback" }],
      [valid, valid],
      [{ ...valid, kind: "github" }],
    ]) {
      writeFileSync(path, JSON.stringify(data));
      assert.throws(() => providers());
    }
    writeFileSync(path, JSON.stringify([valid]));
    assert.equal(providers().length, 1);
    assert.throws(() =>
      createGateway({
        origin: "https://bunker.example.test",
        upstream: "http://192.0.2.1:3000",
        secret: Buffer.alloc(32),
        key: Buffer.alloc(0),
        cert: Buffer.alloc(0),
        ca: Buffer.alloc(0),
        clientAuth: "required",
      }),
    );
  } finally {
    for (const [key, value] of Object.entries({
      BUNKER_ORIGIN: prior.origin,
      BUNKER_IDENTITY_PROVIDERS_FILE: prior.providers,
      BUNKER_GATEWAY_SECRET_FILE: prior.key,
    })) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test("TLS gateway enforces HSTS, rejects GET body, closes oversized requests, and survives mid-stream upstream aborts", async () => {
  const f = fixtures();
  const upstream = http.createServer((req, res) => {
    if (req.url === "/abort") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("partial-");
      setTimeout(() => res.socket?.destroy(), 20);
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
  });
  const upstreamPort = await listen(upstream);
  const gateway = createGateway({
    key: f.read("server.key"),
    cert: f.read("server.pem"),
    ca: f.read("ca.pem"),
    secret: f.read("gateway.secret"),
    origin: "https://localhost",
    upstream: `http://127.0.0.1:${upstreamPort}`,
    clientAuth: "public",
  });
  const port = await listen(gateway);
  const base = `https://127.0.0.1:${port}`;
  try {
    // 1. Normal response includes HSTS header.
    const ok = await tlsCall(`${base}/ok`, f.read("ca.pem"));
    assert.equal(ok.status, 200);
    assert.equal(
      ok.headers["strict-transport-security"],
      "max-age=31536000; includeSubDomains",
    );

    // 2. GET with non-empty body returns 400 (with HSTS) instead of crashing upstream Request().
    const getWithBody = await tlsCall(`${base}/ok`, f.read("ca.pem"), {
      method: "GET",
      headers: { "content-length": "10" },
      body: "unexpected",
    });
    assert.equal(getWithBody.status, 400);
    assert.equal(
      getWithBody.headers["strict-transport-security"],
      "max-age=31536000; includeSubDomains",
    );

    // 3. Oversized body (>256 KiB) returns 413 with Connection: close.
    const tooLarge = await tlsCall(`${base}/ok`, f.read("ca.pem"), {
      method: "POST",
      body: "x".repeat(260000),
    });
    assert.equal(tooLarge.status, 413);
    assert.equal(tooLarge.headers.connection, "close");

    // 4. Mid-stream upstream socket abort does not crash the gateway or append JSON error to the 200 body.
    const aborted = await new Promise<{ body: string; errored: boolean }>(
      (resolve) => {
        let body = "";
        let settled = false;
        const done = (errored: boolean) => {
          if (settled) return;
          settled = true;
          resolve({ body, errored });
        };
        const req = https.request(
          `${base}/abort`,
          { ca: f.read("ca.pem"), servername: "localhost" },
          (res) => {
            res.setEncoding("utf8");
            res.on("data", (chunk) => (body += chunk));
            res.on("aborted", () => done(true));
            res.on("error", () => done(true));
            res.on("end", () => done(false));
          },
        );
        req.on("error", () => done(true));
        req.end();
      },
    );
    assert.ok(
      !aborted.body.includes("Upstream unavailable"),
      `unexpected error JSON appended to partial 200 stream: ${aborted.body}`,
    );

    // 5. Gateway remains healthy and serves subsequent requests after the mid-stream abort.
    const afterAbort = await tlsCall(`${base}/ok`, f.read("ca.pem"));
    assert.equal(afterAbort.status, 200);
  } finally {
    await close(gateway);
    await close(upstream);
    f.cleanup();
  }
});
