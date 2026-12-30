# Developer Guide

This document provides a technical overview of the project and highlights the most important packages and concepts.

## Overview

`openvpn-auth-oauth2` is a Go application that acts as a management client for OpenVPN. It handles user authentication through OIDC/OAuth2. The [`README.md`](README.md) lists example OIDC providers and points to the installation and configuration guides.

The entry point is `main.go`, which starts either the daemon or the `state` helper program based on the first command-line argument.

## How It Works

1. When an OpenVPN client connects, the server notifies this application via the management interface (for example with `>CLIENT:CONNECT` or `>CLIENT:REAUTH`).
2. The application replies on the management interface with a `WEBAUTH` message that contains the authentication URL. The OpenVPN server forwards this message to the client, and it is the client's responsibility to launch a browser window and open that URL.
3. The browser is redirected to the OAuth2 provider where the user logs in.
4. After authentication, the provider calls the `/oauth2/callback` endpoint with an authorization code.
5. The application exchanges the code for tokens, stores the refresh token if present and informs the OpenVPN server to accept the client.
6. During session refresh, the stored refresh token allows a non-interactive login; otherwise the user is redirected through the same flow again.

For a step-by-step sequence diagram see `docs/Home.md`.

## Key Packages

1. **`internal/config`** – Loads configuration from files, environment variables and command-line flags. It defines structures for the HTTP server, logging, OAuth2 and OpenVPN settings.
2. **`internal/httpserver`** – Provides an HTTP server with optional TLS support. It can load certificates dynamically and performs graceful shutdown when required.
3. **`internal/httphandler`** – Registers HTTP routes such as `/oauth2/start` and `/oauth2/callback`, and serves static assets.
4. **`internal/oauth2`** – Implements OAuth2 logic. The `New` function creates the client and configures options like scopes and nonce generation. Sub-packages (`generic`, `github`, `google`) handle provider-specific behaviour.
5. **`internal/openvpn`** – Manages the connection to the OpenVPN management interface, parses events and sends commands to the server. It decides whether a client should be accepted or rejected.
6. **`internal/state`** – Generates and validates the OAuth2 `state` parameter. It stores information such as IP address, ports and OpenVPN IDs using AES-256-GCM authenticated encryption and timestamp validation.
7. **`internal/tokenstorage`** – Stores encrypted refresh tokens (for example in memory) so that a user can log in again without manual interaction.
8. **`internal/deny`** – Defines `deny.Reason`, the single source for the OpenVPN `client-deny` text, the HTTP status of the browser error page, and the log level of a denied authentication.
9. **`internal/utils`** – Helper functions including HTTP transport with custom user-agent and filesystem helpers.

## Documentation

All Markdown files in `docs/` are mirrored in the GitHub wiki. The file `Home.md` explains the authentication sequence using a diagram. `Configuration.md` contains an extensive YAML configuration example and documents all command-line options and environment variables.

## Releases

[semrel](https://www.semrel.io/guide/release-pr/) prepares releases from the commits on `main`. Its configuration is in `.semrel.yaml`, and the `semrel` job in `.github/workflows/ci.yaml` runs it on every push to `main` after the other jobs passed:

1. semrel keeps one pull request named `chore(release): vX.Y.Z` open. It contains the new `CHANGELOG.md` entry and is updated with every merge. `feat` commits raise the minor version, `fix` commits raise the patch version, and `!` marks a breaking change that raises the major version. Other commits don't cause a release.
2. A maintainer selects **Approve workflows to run** on that pull request, because GitHub holds back the checks of pull requests opened by a workflow, and merges it. Keep the title: squash merges have no commit body, so semrel recognizes the release by its title.
3. semrel tags the merged commit and starts CI on the tag. GoReleaser builds and publishes the release with the release notes from `.github/release.yml`.

If a tag exists but CI did not start on it, run the CI workflow on that tag by hand. The Create Tag workflow still creates tags by hand, for example for prereleases. `semrel plugin update` updates the plugin versions in `.semrel.lock`.

The major version is part of the Go module path. Before merging a release pull request for a new major version, change the path in `go.mod`, all imports and `.goreleaser.yaml`.

## What to Learn

- **Go basics** – The codebase uses Go modules; use the Go version specified in [`go.mod`](go.mod).
- **HTTP server & OIDC/OAuth2** – Understand how TLS is enabled, and how the OAuth2 flow works with nonce, PKCE and refresh tokens.
- **OpenVPN management interface** – Communication with the OpenVPN server happens over Unix or TCP sockets. Learn which commands and events are exchanged.
- **Configuration** – Behaviour is driven by YAML files or environment variables. See `config.example.yaml` or `Configuration.md` for examples.
- **State handling** – Secure handling of the OAuth2 `state` parameter is essential for protecting the login flow.
