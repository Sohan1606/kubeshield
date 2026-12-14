# Copy-paste commands: Windows CMD, Bash and PowerShell

KubeShield AI uses a single source tree. If you already have a checkout or extracted project, open a terminal **in the folder that contains `docker-compose.yml`** and skip extraction. Run the console, edit the project, and use Git from that same directory. `demo` uses synthetic data and dry-run responses, not a different codebase.

For a fresh install, `kubeshield-ai.zip` contains one top-level `kubeshield-ai/` directory. Use the commands for your shell only. Start Docker Desktop (Linux containers) or Docker Engine and install Compose 2.24 or newer. The first build downloads Linux images, Python wheels and Node packages.

If you also downloaded `kubeshield-ai.zip.sha256`, verify the archive **before** extracting. On Linux run `sha256sum -c kubeshield-ai.zip.sha256`; on macOS run `shasum -a 256 -c kubeshield-ai.zip.sha256`. On Windows:

```powershell
$expected = ((Get-Content -LiteralPath .\kubeshield-ai.zip.sha256 -Raw) -split '\s+')[0]
if ((Get-FileHash -LiteralPath .\kubeshield-ai.zip -Algorithm SHA256).Hash -ne $expected) { throw 'ZIP checksum mismatch' }
```

A checksum checks file integrity, not the identity of the publisher. For every command below, stop on the first error, resolve it and only repeat the failed step. Review [artwork rights](THIRD_PARTY.md) before uploading any source or images, including to a private code host.

## Windows Command Prompt (CMD)

For a first extraction only, in the directory containing `kubeshield-ai.zip`, run `tar -xf kubeshield-ai.zip` followed by `cd kubeshield-ai`. For an existing checkout, do not extract a second copy. Run these commands in the project root:

```cmd
docker compose up -d --build --wait demo
docker compose ps demo
curl.exe -fsS http://127.0.0.1:8090/readyz
start "" "http://127.0.0.1:8090/#/overview"
```

In the dashboard select a threat, then **Impact**. Changing the four preview choices does not queue an action. The separate **Override** button is not required. `docker compose stop demo` stops the demo. Demo data is temporary. Before rebuilding, export any training reports you want to keep.

For a **new** repository only, in the extracted directory, review the files and stage the known source. Windows ZIP extraction can lose the executable bits on Linux shell scripts. Restore them in the Git index:

```cmd
git init -b main --object-format=sha1
git add -- .
git update-index --chmod=+x .githooks/pre-commit deploy/database/10-runtime.sh deploy/helm/kubeshield/files/10-runtime.sh scripts/audit-locks.sh scripts/build-image.sh scripts/generate-wire.sh tests/kind-e2e.sh
git diff --cached --check
git diff --cached --shortstat
git write-tree
```

The tree ID addresses the staged content and Git modes; it is different from the ZIP's SHA-256. A mismatch with an expected fresh tree warrants reviewing **all** staged paths. Do not push unintended changes, secrets or unlicensed material. If available, run `gitleaks git --pre-commit --staged --redact --no-banner`. A public push will expose the commit name and email; choose an appropriate verified or no-reply Git author email. After reviewing and confirming the authorized remote is empty, run the next two blocks separately. Paste a plain HTTPS or SSH clone URL when prompted. No credentials in the URL.

```cmd
set "KS_REPO="
set /p "KS_REPO=Empty repository clone URL: "
```

```cmd
git ls-remote --refs "%KS_REPO%"
```

Only on success with no refs:

```cmd
git commit -m "Initial KubeShield AI runtime detection and response impact preview" && git remote add origin "%KS_REPO%" && git push -u origin main
```

## 1 · Bash (Linux, macOS or WSL)

```bash
unzip -n kubeshield-ai.zip && cd kubeshield-ai
docker compose version
docker compose up -d --build --wait demo
docker compose ps demo
curl -fsS http://127.0.0.1:8090/readyz
```

Open <http://127.0.0.1:8090/> and click **Overview**, or visit <http://127.0.0.1:8090/#/overview>. The demo does not need an account. To stop it later:

```bash
docker compose stop demo
```

### Push from Bash

Create a new, **empty private repository** under your own account. Do not initialize it with a README, .gitignore or license. Copy its SSH or HTTPS clone URL. Do not paste an access token into the URL. Stay inside `kubeshield-ai/`.

```bash
git init -b main
git add -- .
git update-index --chmod=+x .githooks/pre-commit deploy/database/10-runtime.sh deploy/helm/kubeshield/files/10-runtime.sh scripts/audit-locks.sh scripts/build-image.sh scripts/generate-wire.sh tests/kind-e2e.sh
git diff --cached --check
git status --short
git diff --cached --stat
```

Review what will be sent. Do not proceed with keys, environment files, `.secrets/`, `.runtime/`, cluster data, a kubeconfig, builds, ZIPs or unlicensed artwork. If installed, run `gitleaks git --pre-commit --staged --redact --no-banner`. Then:

```bash
read -r -p 'Empty repository clone URL: ' repo
git commit -m 'Initial KubeShield AI platform' &&
  git remote add origin "$repo" &&
  git push -u origin main
```

## 2 · PowerShell (Windows)

```powershell
Expand-Archive -LiteralPath .\kubeshield-ai.zip -DestinationPath . -ErrorAction Stop
Set-Location .\kubeshield-ai
docker compose version
docker compose up -d --build --wait demo
docker compose ps demo
Invoke-RestMethod 'http://127.0.0.1:8090/readyz'
Start-Process 'http://127.0.0.1:8090/'
```

Click **Overview** at the bottom of the scene. To stop later:

```powershell
docker compose stop demo
```

### Push from PowerShell

As above, create an **empty private repository** first. From inside `kubeshield-ai`:

```powershell
git init -b main
git add -- .
git update-index --chmod=+x .githooks/pre-commit deploy/database/10-runtime.sh deploy/helm/kubeshield/files/10-runtime.sh scripts/audit-locks.sh scripts/build-image.sh scripts/generate-wire.sh tests/kind-e2e.sh
git diff --cached --check
git status --short
git diff --cached --stat
```

Review the files before continuing. Use a credential manager or SSH agent, not a password/token in the remote URL.

```powershell
$repo = Read-Host 'Empty repository clone URL'
git commit -m 'Initial KubeShield AI platform'
if ($LASTEXITCODE -ne 0) { throw 'Commit failed; inspect the Git message above.' }
git remote add origin $repo
if ($LASTEXITCODE -ne 0) { throw 'Check existing remotes with git remote -v.' }
git push -u origin main
if ($LASTEXITCODE -ne 0) { throw 'Push failed. Check the remote, access and branch protections.' }
```

## If a command fails

- **Already extracted?** Start at `cd kubeshield-ai` or `Set-Location .\kubeshield-ai` from its parent. If you are already there, start with `docker compose version`.
- **Docker unavailable?** Verify `docker info`, update Docker Desktop / Compose, or follow the [native path](SETUP.md#native-development). No Windows eBPF sensor runs in this demo.
- **Port in use?** `KS_DEMO_PORT` can override the default 8090. Set it to an unused local port in the shell that runs Compose and open the matching URL. Keep the loopback address.
- **`invalid mount path: 'mode=1777'` after a successful build?** In older copies of `docker-compose.yml` replace the entire `tmpfs:` line under `x-runtime` with `tmpfs: ["/tmp:rw,noexec,nosuid,size=128m,mode=1777"]` using two leading spaces. The quotes keep all options in one mount. Save and run `docker compose up -d --no-build --pull never --wait demo` from that directory. This uses the image you just built. No cleanup or rebuild is required.
- **Startup unhealthy?** `docker compose logs --tail 100 demo`. A proxy blocking registries or an old Compose plugin will not be corrected by disabling TLS verification.
- **Git asks who you are?** Set your real author name and email for this folder with `git config user.name "Your Name"` and `git config user.email "your-email@example.com"`. Retry the failed step only.
- **Existing remote or non-empty repo?** Stop. Check `git remote -v` and `git status`. Clone the intended repository into another folder, integrate the sources on a branch, review and open a pull request. Do not force-push or overwrite someone else's history.
- **After pushing:** review the CI and security workflow results on your host. Pushing `main` does not install a cluster. Version tags can publish container images and a chart; protect release tags and configure the approval environment first.
