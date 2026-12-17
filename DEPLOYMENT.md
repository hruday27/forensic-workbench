# Docker and GitHub

The Compose deployment serves the Workbench on [localhost port 5180](http://127.0.0.1:5180/dashboard). Nginx serves the built React app and forwards API requests to FastAPI. PostgreSQL and Neo4j run on the Compose network. The Docker stack starts with its own database and evidence key volumes. Existing native Windows cases are available on [port 5173](http://127.0.0.1:5173/dashboard).

## Start the Docker deployment

On a Windows PC that needs WSL, open PowerShell as Administrator and install WSL. Restart the PC if prompted. Then install and start Docker Desktop with the Linux engine. Use a new PowerShell window after installation. [Microsoft WSL commands](https://learn.microsoft.com/en-us/windows/wsl/basic-commands) · [Docker Desktop for Windows](https://docs.docker.com/desktop/setup/install/windows-install/)

```powershell
wsl --install --no-distribution
```

Open a terminal in this project folder and run the following commands. The initializer creates `.env` with six independent random secrets on the first run and preserves it on later runs.

```powershell
docker info --format '{{.OSType}}'
docker compose version
powershell.exe -NoProfile -File ".\scripts\Initialize-Compose.ps1"
docker compose config --quiet
docker compose up --build --wait --wait-timeout 180
docker compose ps --all
Invoke-RestMethod 'http://127.0.0.1:5180/api/health'
```

Expect `linux` from the first command, **healthy** for PostgreSQL, Neo4j, backend and frontend, and **Exited (0)** for `migrate` and `initialize-keys`. The health response shows `ok` and `forensic-workbench`. The backend waits for migrations, the active evidence key, and Neo4j before it starts. [Compose startup order](https://docs.docker.com/compose/how-tos/startup-order/) · [Compose wait option](https://docs.docker.com/reference/cli/docker/compose/up/)

Sign in from the [Docker Dashboard](http://127.0.0.1:5180/dashboard) with an investigator account. Follow the [workstation guide](WORKSTATION-EXPORTS.md) to upload six files into a fresh case and select **Build graph**. The suspicious case should show **63 artifacts and 46 relationships**.

The automated smoke test also checks AES-GCM and SHA-256 verification, restricted original access, masked graph search, PDF export, and the case audit chain. It creates an account and case with synthetic data in the selected deployment.

```powershell
py -3.12 scripts\smoke_compose.py
```

If `py` is unavailable, the browser check above verifies the main deployment path. If the stack fails to start, collect logs with `docker compose logs --tail 50 postgres neo4j migrate initialize-keys backend frontend`. To use another local web port, edit `FORENSICS_WEB_PORT` in `.env` and use that port in the browser and the smoke script's `--url` argument.

## Operate the local stack

```powershell
docker compose exec backend python -m alembic current
docker compose exec backend python -m app.create_admin --email demo-admin@example.com --name "Demo Administrator"
docker compose exec backend python -m app.evidence_keys rotate
docker compose down
```

The first command displays `0010_investigation_reports (head)`. The second creates the administrator you choose and asks for its password. The third rotates the key used to wrap newly uploaded originals and prints its identifier. Keep earlier keys for the evidence they protect. `docker compose down` stops the containers and preserves the PostgreSQL, Neo4j, and evidence key volumes. Keep protected backups of those volumes and `.env`. [Docker volumes](https://docs.docker.com/engine/storage/volumes/)

## Prepare a private GitHub repository

The project folder contains a local Git repository on `main`. It includes source, migrations, tests, synthetic samples, evaluation results, and the Compose workflow. Generated settings, wrapping keys, local environments, and dependencies are ignored.

When you are ready to share the source, create an empty **Private** repository named `forensic-workbench` in your GitHub account. Leave its initial README, license, and ignore-file options unchecked. Copy the HTTPS clone URL. From this project folder, add that URL to Git and push `main`. Sign in through Git Credential Manager if prompted. [GitHub import guide](https://docs.github.com/en/migrations/importing-source-code/using-the-command-line-to-import-source-code/adding-locally-hosted-code-to-github)

```powershell
$repositoryUrl = Read-Host 'Paste the HTTPS clone URL'
git remote add origin $repositoryUrl
git push -u origin main
```

The **Compose smoke test** workflow builds the stack and tests it on GitHub's Linux runner for pushes and pull requests to `main`. A run creates disposable credentials and synthetic evidence on its runner. Check its result in the repository's **Actions** tab. [Workflow file](.github/workflows/compose-smoke.yml)

## Verification on the provisioned Windows PC

Docker Desktop built and started the Linux containers. The migration and evidence key initializer completed successfully, and only the web port was published on loopback. The deployment smoke passed through the Docker Dashboard with an uploaded invoice sample, a Neo4j graph, protected search, PDF export, and an intact case audit chain. A second key initialization preserved the active key. The GitHub workflow runs after the repository is published.
