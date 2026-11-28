# Staliaswarden (Rust)

A privacy-focused email alias bridge between Bitwarden and Stalwart mail server.

This is a Rust port of [goingdark-social/staliaswarden](https://github.com/goingdark-social/staliaswarden) (v2.1.0), itself a rewrite of [romdim/staliaswarden](https://github.com/romdim/staliaswarden).

## Requirements

- **Stalwart Mail Server v0.16+** — the JMAP API used by this service replaced the REST API in v0.16.0.
- **Stalwart Enterprise Edition** — Masked Email is an Enterprise-only feature.

> **Upgrading from the previous version?** See [CHANGELOG.md](CHANGELOG.md). Remove `API_TOKEN`, `ALIAS_DOMAIN`, `FORWARD_TO`, `STALWART_USERNAME` and `STALWART_PASSWORD` from your `.env` and keep only `STALWART_URL` (without the `/api` suffix). Authentication now uses each user's own Stalwart API key, passed straight from Bitwarden.

## Problem and Solution

This application lets you create masked email addresses automatically through Bitwarden, which asks your Stalwart email server to create the alias. This helps combat spam on your main email by using a unique masked address for each service.

Every time you create a new login, just generate a new username through Bitwarden and a masked email is created in your Stalwart instance that you can use immediately.

- **Per-user authentication**: each user authenticates with their own Stalwart API key. No shared credentials.
- **Masked Email via JMAP**: uses Stalwart's `x:MaskedEmail/set` method. The address is generated server-side and shows up in Stalwart's Account Manager.
- **Secret redaction**: request/response logs never contain the `Authorization` header.

## Setup

Clone this repo on your server and create a `.env` like `.env.example`:

- `STALWART_URL` — base URL of your Stalwart instance, e.g. `https://stalwart.example.com`. Include the protocol; no `/api` suffix — the JMAP endpoint is discovered automatically.
- `PORT` — the app's HTTP port (default `3000`).
- `LOG_DIR` — optional. Directory for request/response logs, default `./logs`. If it is not writable the service logs to stdout only.

Run `docker compose up -d`.

The service speaks plain HTTP. Put a reverse proxy in front of it if you want to expose it over HTTPS.

## Usage

Generate a masked email through the Bitwarden browser extension.

1. Go to **Generator → Username → Forwarded email alias**.
2. Select **Addy.io** in the Service field (staliaswarden implements the same API shape).
3. Fill in your email domain — the domain your masked addresses will use (e.g. `mail.example.com`).
4. In the **API key** field, enter your personal Stalwart API key. It is passed as a Bearer token directly to Stalwart and is never stored.
5. In the **API URL** field, enter the URL of this service (e.g. `https://aliases.example.com`).

### Creating the Stalwart API key

In Stalwart's self-service portal, go to **API Keys** and create a key. The secret is shown **once** at creation — copy it straight into Bitwarden's API key field.

The key needs the `sysMaskedEmailCreate` permission. A key in *Inherit* mode gets it as long as the owning account has it; a key in *Replace* mode must list it explicitly.

Name the key something recognisable (for example `Bitwarden`): Stalwart uses the key's description as the masked email's `createdBy` in the Account Manager.

## Troubleshooting

| Error surfaced in Bitwarden | Cause | Fix |
|---|---|---|
| `Missing Stalwart API key. Bitwarden sent no Authorization header` | The **API key** field in Bitwarden's forwarder settings is empty. | Paste your Stalwart API key into it. |
| `Stalwart rejected the API key (HTTP 401)` | Key is wrong, expired, or restricted to other IP addresses. | Issue a new key in Stalwart's self-service portal. |
| `Stalwart accepted the API key but denied the request (HTTP 403)` | Key lacks the `sysMaskedEmailCreate` permission. | Grant the permission, or use a key in *Inherit* mode. |
| `JMAP session discovery failed for all candidate paths` | `STALWART_URL` points at the wrong host/port, or no JMAP-enabled HTTP listener is configured. | Check `STALWART_URL` (root URL, protocol included, no `/api`) and Stalwart's listener config. |
| `unknownMethod` for `x:MaskedEmail/set` | Masked Email is an Enterprise-only feature. | Requires a Stalwart Enterprise license. |

## Development

```bash
cargo test
```

The tests run against a mock Stalwart; no live instance is needed.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## Credits

- Original author: [romdim](https://github.com/romdim/staliaswarden)
- JMAP rewrite: [goingdark-social/staliaswarden](https://github.com/goingdark-social/staliaswarden), developed for [goingdark.social](https://goingdark.social)
- v0.16 JMAP migration inspired by [metaton8086](https://github.com/metaton8086/random)
