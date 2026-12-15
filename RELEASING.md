# Stable releases

In the npm package settings for Vibefort, add GitHub Actions as a trusted
publisher. Use owner `rajcracker`, repository `vibefort` and workflow filename
`release.yml`. Leave the environment empty and allow direct `npm publish`.
The workflow uses short-lived OIDC credentials. No npm token is needed.

1. Update the version in package.json and package-lock.json together.
   Use a stable version above the npm latest tag. Run the checks in the README.
2. Merge the reviewed changes to main. For signed commits, use GitHub's
   squash and merge option. Verify that main's CI run is green.
3. Select **Actions → Stable release → Run workflow** on main. Enter the
   version without a leading v, for example `0.2.0`.
4. Verify the installed CLI with `npx vibefort@latest --version`, inspect
   `npm view vibefort@latest version license` and check GitHub Releases.

The workflow tests the package, publishes it with provenance and verifies the
npm latest tarball before creating the v-prefixed GitHub tag and release.
If publishing succeeded but the GitHub step failed, rerun just the failed
job. Never repoint a published release tag or reuse an npm version.
