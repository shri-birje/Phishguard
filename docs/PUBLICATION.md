# Publish PhishGuard

Use **phishguard** as the repository name.

Use this GitHub description. **Local-first inspection of suspicious URLs, messages, recruitment offers, and QR codes, with explainable findings and a Chrome/Edge extension.**

## Resume description

Built a TypeScript and Vite security-inspection app with a Manifest V3 extension, a shared URL engine, Unicode and public-suffix checks, and bounded QR decoding in a Web Worker. Verified browser parity, keyboard use, CSP boundaries, and transient scan handling with automated browser tests.

## Licensing

The owner's original code remains `UNLICENSED`. Preserve the [third-party notices](../public/third-party-notices.txt) with the source and deployment packages.

## Create a clean GitHub root

1. In GitHub, choose **New repository**, select the intended owner, enter `phishguard`, and choose the approved visibility. Leave initial README, ignore file, and licence generation off so GitHub creates an empty repository. [Create a repository](https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository)
2. Check the ZIP against the release checksum and extract `phishguard-source.zip` into a new empty directory outside any existing repository. Open a terminal in the extracted root. Confirm that the first-party metadata says `UNLICENSED` and the third-party notices are present before staging.

```powershell
git init -b main
git add --all
git -c core.whitespace=cr-at-eol diff --cached --check
git diff --cached --name-only
```

3. Compare the staged paths with the `source_files` inventory in `phishguard-verification.json` . After owner approval, use the HTTPS URL from the new empty repository.

```powershell
git commit -m "Publish PhishGuard"
git remote add origin https://github.com/shri-birje/Phishguard.git
git push -u origin main
```

## Publish the static site on Cloudflare Pages

Cloudflare's dashboard Direct Upload accepts a ZIP, with a limit of 1,000 files per upload and 25 MiB per file. The Pages Free plan allows up to 20,000 files per site and 500 builds per month when using Git builds. This release uses static asset requests, which Cloudflare describes as free and unlimited. [Direct Upload](https://developers.cloudflare.com/pages/get-started/direct-upload/) ? [Pages limits](https://developers.cloudflare.com/pages/platform/limits/) ? [Pricing](https://developers.cloudflare.com/pages/functions/pricing/)

1. In Cloudflare, open **Workers & Pages**, select **Create application**, then **Get started** and **Drag and drop your files**.
2. Enter the approved project name and upload `phishguard-site.zip`. Its root contains `index.html`, `_headers`, and `assets/`. Choose **Deploy site**. Use the assigned `pages.dev` hostname. A later move to Git integration requires a separate project. [Direct Upload](https://developers.cloudflare.com/pages/get-started/direct-upload/)
3. Open the assigned HTTPS origin. Check the response headers with the command below after replacing `YOUR_PROJECT`.

```powershell
curl.exe --fail --silent --show-error --head https://YOUR_PROJECT.pages.dev/
```

Check for `Content-Security-Policy` with `connect-src 'none'` and `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and the packaged `Permissions-Policy`. Confirm HTTP redirects to HTTPS. [Pages response headers](https://developers.cloudflare.com/pages/configuration/headers/)

4. Use inert samples to exercise all four tools. Inspect `https://support.paypal.com.accounts.example.org/` as a URL, use ?Reply to confirm receipt, and never share your OTP? in the message tool, paste a mock training-fee request in the job tool, and choose a local image of a QR code containing `https://example.org/`. Verify the exact domain, evidence, form clearing, mobile navigation, and direct loading of `/#inspect-url`. In DevTools, confirm the Network panel shows only assets from the deployed origin and the Application panel shows no scan storage.
5. Save the verified URL, deployment ID, ZIP checksum, and ZIP. In the new repository's README, add a **Live website** Markdown link beneath the introduction using the verified HTTPS origin. Review the one-file diff, commit that change, and push it to the new repository.

## Production verification

The [live deployment](https://phishguard-dwy.pages.dev/) returned all 15 public files byte-for-byte from the approved release. The HTTP request redirected to HTTPS and the five configured security headers matched on every served file.

The SHA-256 of the deployed ZIP is `46821ae8452e28b0118b5f020b1d3aef358bfcb30f2eaf6bf7fd47d683f7bf6f`. Cloudflare shows the deployment ID and production history in the Pages dashboard.

## Rollback

In the Pages project, open **Deployments**, open the menu for a previous successful production deployment, and choose **Rollback to this deployment**. If the earlier deployment has expired, upload the retained known-good ZIP as a new production deployment. Repeat the HTTPS, headers, navigation, and tool checks. The first production deployment has no earlier production target. Keep each verified ZIP and its checksum for a manual redeployment. [Cloudflare rollback guide](https://developers.cloudflare.com/pages/configuration/rollbacks/)

## Chrome and Edge extension scope

The public unpacked extension requests only `activeTab`. Its toolbar action checks the current URL. A separate local page-inspection build requires owner approval before any distribution.

## External reputation

The public release is deliberately static. The private non-commercial integration validates consented prefixes and confirms exact full hashes locally. A hosted broker would need a stable provider-approved outbound IP for the restricted key, independent abuse controls, an enforceable shared provider quota, and verification that request data stays out of logs. The free Pages documentation does not establish those guarantees for Worker egress. [Google Safe Browsing usage](https://developers.google.com/safe-browsing/reference/Appropriate.Usage) ? [Google key restrictions](https://docs.cloud.google.com/api-keys/docs/add-restrictions-api-keys) ? [Cloudflare dedicated egress](https://developers.cloudflare.com/smart-shield/configuration/dedicated-egress-ips/other-products/)
