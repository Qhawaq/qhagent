# Code signing

**Status: the Windows programs and the installer are not code-signed.** No certificate vouches for who
published them: Windows shows *Unknown publisher*, SmartScreen warns, and an antivirus may block a
file. This page says how to check what you downloaded, and which rules will apply if signing starts.

## Checking a download

1. Download only from the [releases of this repository](https://github.com/Qhawaq/qhagent/releases).
2. Compare the SHA-256 with `SHA256SUMS`, published in the same release:

   ```powershell
   (Get-FileHash .\qhagent-setup-X.Y.Z.exe).Hash
   ```

   The same value means that the file is the one in the release. It does not prove who published it:
   if you install for others, get the value also from the administrator who sends the activation code.

Programs and installer are built by the public GitHub Actions workflows of this repository, from the
tag of the release. Nothing built on a personal computer is published.

If an antivirus blocks a file, see [what to do](windows-setup.md#antivirus-and-smartscreen).

## Plugin signatures

This is a different signature, always active. Every plugin has a manifest signed with Ed25519, with the
SHA-256 of its program. The agent checks both every time it starts a plugin, and does not run one that
was replaced or changed. The published installer has manifests signed with the key of the maintainer;
an organization can sign the same plugins with its own. The activation code tells the agent which key
to trust.

## Roles

| Role | Members |
|---|---|
| Committers and reviewers | [Mariano Mancini (Qhawaq)](https://github.com/Qhawaq) |
| Release approval | [Mariano Mancini (Qhawaq)](https://github.com/Qhawaq) |

Changes proposed by anyone else are reviewed by a committer before they are merged. Parts of the code
are written with Claude, an AI model by Anthropic; it cannot approve or publish a release.

## If signing starts

- Only files built by the public workflows from a release tag will be signed: `qhagent.exe`,
  `qhctl.exe`, the plugins `qh-plugin-*.exe` and the installer.
- Every signature will be approved by hand, release by release.
- This page will name the publisher shown by Windows and the first signed version.

## Reporting a problem

If a file does not match, or you think it is malicious, use *Security* → *Report a vulnerability* on
GitHub.

What the agent collects, and where it sends it: [Privacy policy](privacy.md).
