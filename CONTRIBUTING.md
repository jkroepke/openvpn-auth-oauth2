# Contributing

Contributions are welcome through GitHub pull requests.

These guidelines apply to everyone, whether a change is written by hand or with
the help of AI tools. AI agents read the same rules through
[`AGENTS.md`](AGENTS.md).

## Before You Start

Small fixes and documentation improvements can go directly to a pull request.
Before starting a large feature, breaking change, or substantial refactoring,
[open an issue](https://github.com/jkroepke/openvpn-auth-oauth2/issues/new/choose)
to discuss the proposal with the maintainer.

Read the [developer guide](DEVELOPER.md) for an overview of the project and its
requirements.

Use the Go version specified in [`go.mod`](go.mod). Never update the Go version
in `go.mod`.

## Required Checks

Before committing a change, run:

```shell
make fmt
make lint
make test
```

If Markdown files are changed, also run:

```shell
make textlint
```

If a check cannot run because of missing dependencies or network restrictions,
state that limitation in the pull request's testing notes.

GitHub security alerts are the primary mechanism for dependency CVE tracking.
Do not add or require `govulncheck` as a mandatory local or CI check unless the
maintainer explicitly requests it. It may be used as an optional diagnostic
when investigating a specific Go vulnerability or dependency risk.

## Submit a Pull Request

1. Fork the repository and create a branch for your change.
2. Keep the change focused, and update tests and documentation when needed.
3. Sign off each commit with `git commit -s` to certify the
   [Developer Certificate of Origin](https://developercertificate.org/).
4. Open a pull request and explain the change, its reason, and how you tested
   it. Cite relevant files or lines and include the required check results.

Pull request titles are published in user-facing release notes. Write each title
as a concise description of the user-visible change and start it with `feat:`,
`fix:`, `docs:`, or `chore:` as required by CI. Use the `!` form, such as
`feat!:`, for a breaking change.

## AI Guidance

Using AI tools to help write your pull request is acceptable, but as the author,
you are responsible for understanding every change. If you used AI tools in
preparing your pull request, you must disclose this in its description. For
example, including "This PR was written in part with the assistance of
generative AI" in the pull request description is sufficient.

Listing AI tooling as a co-author, co-signing commits using an AI tool, or using
the assisted-by, co-developed-by or similar commit trailer is not allowed.

The commit message or the pull request description is the primary way in which
you communicate the intention of a pull request to maintainers and other
contributors. Please do not use AI to generate the commit message, as it can
often turn into an unnecessary wall of text, with code-level details about the
change, without capturing the original motivation for it. If such a description
is raised, it will be ignored for review until rectified.

Do not leave the first review of AI-generated changes to the reviewers. Verify
the changes (code review, testing, etc.) before submitting your pull request.
Reviewers may ask questions about your AI-assisted code, and if you cannot
explain why a change was made, the pull request will be closed.

When responding to review comments, you must do so without relying on AI tools.
Reviewers want to engage directly with you, not with generated responses. If you
do not engage directly with reviewers, the pull request will be closed.

## Documentation

Documentation must follow the
[textlint terminology rules](https://github.com/sapegin/textlint-rule-terminology/blob/master/terms.jsonc).
