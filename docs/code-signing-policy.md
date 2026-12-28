# Code signing policy

**Status: application to the SignPath Foundation in preparation. The current releases are not
code-signed.** Once the application is accepted, the Windows programs will be signed under these
rules: free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by
[SignPath Foundation](https://signpath.org/).

## What is signed

- `qhagent.exe`, `qhctl.exe` and the plugins `qh-plugin-*.exe`, x64 and x86;
- the installer `qhagent-setup-X.Y.Z.exe`.

Only files built from this repository by its public GitHub Actions workflows, from a release tag, are
submitted. Nothing built on a personal computer is. Every program has the product name `qhagent` and
the version of the release. Third-party programs are neither included nor signed.

## Roles

| Role | Members |
|---|---|
| Committers and reviewers | [Mariano Mancini (Qhawaq)](https://github.com/Qhawaq) |
| Approvers | [Mariano Mancini (Qhawaq)](https://github.com/Qhawaq) |

Changes proposed by anyone else are reviewed by a committer before they are merged. Every signing
request is approved by hand, release by release. Parts of the code are written with Claude, an AI
model by Anthropic; it has no role here and cannot approve or publish a release.

Multi-factor authentication is required for everyone with a role, on GitHub and on SignPath.

## Plugin signatures

The plugins also have a signed manifest (Ed25519), which the agent checks every time it starts them.
That signature is separate: its key belongs to the organization that manages the computers.

## Privacy

What the agent collects, and where it sends it: [Privacy policy](privacy.md).

## Reporting a problem

If you think a signed file is malicious or was not built from this repository, use *Security* →
*Report a vulnerability* on GitHub, or contact the [SignPath Foundation](https://signpath.org/).
