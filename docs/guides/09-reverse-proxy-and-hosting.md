# 09 — Reverse proxy, CDN and hosting

Web Bot Auth signs the request **as seen by the origin**. A proxy or CDN that changes the URL or covered headers between the signer and verifier will cause `signature_mismatch` or `signature_base_error`.

## 1. Preserve what the signature covers

The built-in signer covers `@authority`, `@method`, `@path`, unique `@query-param`s, `signature-agent;key="label"` and `content-digest`. The origin must derive the same values:

- The signer signs the public URL (scheme + host + path + query).
- The origin must see the original public **scheme**, **host** (including non-default port), **path**, **query** and **method**.
- Covered custom headers must pass through unchanged.
- `Signature`, `Signature-Input`, `Signature-Agent` and `Content-Digest` must not be rewritten, stripped or normalized.
- The body must not be modified or re-encoded before `Content-Digest` validation (JSON re-serialization changes bytes).

## 2. Forwarded headers in ASP.NET Core

If TLS terminates at a proxy/CDN and the origin receives plain HTTP or an internal host name, enable forwarded headers **before** `UseWebBotAuth`, and trust forwarded headers only from your proxy:

```csharp
using System.Net;
using Microsoft.AspNetCore.HttpOverrides;

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor
        | ForwardedHeaders.XForwardedProto
        | ForwardedHeaders.XForwardedHost;
    // Trust only your proxy/CDN. Never clear KnownProxies or the known-networks list
    // without re-adding every proxy that is allowed to set forwarded headers.
    options.KnownProxies.Add(IPAddress.Parse("203.0.113.10"));
    // For proxy CIDR ranges, add the network too: KnownNetworks on .NET 8/9,
    // KnownIPNetworks on .NET 10.
});

var app = builder.Build();
app.UseForwardedHeaders();
app.UseWebBotAuth(/* ... */);
```

`ForwardedHeadersMiddleware` maps `X-Forwarded-Proto` to `Request.Scheme` and `X-Forwarded-Host` to `Request.Host`, which `WebBotAuthMiddleware` uses to build the target URI. Do not accept forwarded headers from arbitrary clients; trust only your proxy. For YARP, gateway-verification and multiple-proxy topologies, see [12 — ASP.NET Core: verified-agent authorization and rate limiting](12-aspnetcore-authorization-rate-limiting.md#7-forwarded-headers-reverse-proxy-and-yarp).

Example nginx settings:

```nginx
proxy_set_header Host $host;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host $host;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_pass_request_headers on;
proxy_request_buffering on;
```

If nginx rewrites paths, query strings, or changes the body encoding, signatures over the original URL or digest will not verify. Configure path preservation or align the URI the signer uses with what the origin reconstructs.

## 3. Directory fetching from the origin

The verifier itself makes outbound HTTPS requests to `Signature-Agent` directories:

- Allow outbound TCP 443 from the origin (or from a shared egress proxy) to the public internet.
- Keep DNS resolution working; the default `SocketsHttpHandler` uses `ConnectCallback` and blocks private/loopback/reserved addresses. Do not place the verifier behind an egress proxy that resolves all public hosts to a private IP unless you configure the resolver accordingly.
- Do not block `/.well-known/` paths on your WAF, bot protection or CDN for inbound requests served by your own directory endpoint.
- The resolver does not follow redirects and has a 5-second default timeout, 256 KiB body limit, 100 key limit, 8 concurrent fetches and 4 connections per server. Adjust `WebBotAuthDirectoryOptions` only within your resource budget.

## 4. Caching the directory at a CDN

The well-known directory is public and cacheable. If you front it with a CDN:

- Preserve `ETag`, `Cache-Control`, `Last-Modified`, `Content-Type`, `Content-Digest`, `Signature`, `Signature-Input`.
- Do not transform the response body (no automatic minification / HTML rewriting — the body is JSON, but content-encoding changes are handled by HTTP).
- Respect `Cache-Control: no-store` when `CacheMaxAge = 0`.
- Conditional requests (`If-None-Match`) should reach an origin that can answer `304`; cached `304` without validators is fine only if the CDN handles validators correctly.
- Keep the directory endpoint free of authentication, CAPTCHA and bot challenges.

## 5. Self-hosted edge cases

- **Cloudflare Tunnel / ngrok / reverse proxies:** terminate TLS at the edge; the origin should trust only that edge's forwarded headers. For local tests, `ForwardedHeaders` plus `AllowPrivateNetwork` may be needed — never enable `AllowPrivateNetwork` on a public production verifier.
- **Kubernetes ingress:** ensure `X-Forwarded-Host`/`X-Forwarded-Proto` are passed and trusted; do not let arbitrary clients spoof them (use ingress-controller-verified headers or network policies).
- **Load balancers:** TLS termination at ALB/Front Door must preserve `Host` or set `X-Forwarded-Host`; configure ASP.NET Core accordingly.
- **Multi-tenant hosts:** host matching is part of `@authority`; a tenant-specific hostname changes the signature base. Sign and verify the same public host.
- **Cloudflare/AWS WAF/Akamai:** their bot-management features may block the `Signature-Agent` fetch or strip headers. Exempt the `.well-known` directory URL for your own directory and ensure inbound API requests pass signature headers unmodified.

## 6. Verification checklist

- [ ] `UseForwardedHeaders` configured with trusted proxies before `UseWebBotAuth`.
- [ ] A request signed for `https://public.example/api/items?x=1` arrives with scheme `https`, host `public.example`, path `/api/items`, query `?x=1`.
- [ ] Proxy does not modify covered custom headers or body.
- [ ] Outbound 443 allowed for directory fetches.
- [ ] Directory endpoint not blocked by bot protection and cached with validators.
- [ ] Tested through the actual proxy/CDN path (not only localhost), including a POST with `Content-Digest`.
