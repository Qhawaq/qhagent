# Releasing

The private key that signs the plugins stays on the maintainer's computer, so a release has two steps.

1. Set the version in `Cargo.toml`, commit, then `git tag vX.Y.Z && git push origin vX.Y.Z`. GitHub
   builds and tests the Windows programs and creates a **draft** release.
2. On the maintainer's computer, at that tag:
   `scripts/sign-release.sh vX.Y.Z plugins.key`. It downloads the programs, signs the plugin
   manifests, uploads only the signatures and starts the build of the installer.
3. Try `qhagent-setup-X.Y.Z.exe` from the draft, write the notes, publish.

The programs are not code-signed (see [Code signing](code-signing-policy.md)). If that changes, they
must be signed **before** step 2, because the plugin manifests contain their SHA-256; the installer
after it is built.

The installer trusts no key by itself: the public key comes with the activation code. Another
organization can sign the same plugins with its own key and build its own installer.
