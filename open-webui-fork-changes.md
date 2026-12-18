# Welcome to the ICT OpenWebUI Fork

# `jp_dev`, `prod`, and Upstream Differences

## Overview

The `jp_dev` and `prod` branches are based on Open WebUI with custom modifications for ICT / Salas O'Brien deployment.

### Upstream 0.14.3 integration — local validation (pre-publication)

**Pre-publication snapshot; not committed, published or deployed.**

- Original fork `jp_dev` = `origin/jp_dev`: `1c2d54689b`. Prior upstream `v0.14.2`: `e18db2e4ba`. Official lightweight `v0.14.3`: `dd63cdd5ee1124ca10ac73bdea8fae7744dc5be5` (matches `git ls-remote https://github.com/open-webui/open-webui`; no signature check). 40 upstream commits.
- Candidate `integrate-v0.14.3`: `git merge --no-commit --no-ff v0.14.3`. No conflicts; 8 files auto-merged on both sides (`main.py`, `routers/machines.py`, `utils/middleware.py`, `utils/subagents.py`, `Chat.svelte`, `MessageInput.svelte`, `ResponseMessage.svelte`, `Tabs.svelte`), reviewed: both intents kept. One Alembic head (`a8c3e5f2d917`, unchanged).
- **Upgrade warning (upstream):** unlisted security fixes. Non-browser sign-ins are no longer renewable and end with their access token (15m); voice calls on such sessions end then too (item 34). CORS sends credentials only for explicit `CORS_ALLOW_ORIGIN` origins.
- Checks: `backend/open_webui/ext` **280 passed**. Root `test/`: 57 passed / 25 failed, the same 25 as `jp_dev`. Ruff F821/F811/F823/F401 on the auto-merged backend files: same findings as `v0.14.3`. Vitest **160 passed / 12 files**; production Vite build passed. `package.json`/lock: version bump only. Sub Agent tool (`../sobe-ai-tools`, `63ad27c`): **83 passed**, no change needed. Orchestrator (`dev` `e7f8df0`) and runtime (`dev` `1baa99e`): source audit, compatible, no rebuild needed.
- Item 11 (fixed in this candidate): gateway tokens now record the login (`session_stamp`, `sid`) and each use re-checks it plus the machine's `enabled` and Open WebUI Access, like upstream's tunnel (#36724) and view links (#36745). Disabling the machine, turning off access (or Tether, for tether machines), deleting the machine, signing out or a revoked session ends the token on its next use, not after 4h. Template IDs map to their base connection. A per-tether-device check is a `shortcut:` until token seeding stores the instance user. Tokens issued before the upgrade lack the stamp and are rejected; machines get a fresh one on their next call. `ext/test_terminal_tool_gateway_auth.py`.
- Not run: browser UI checks, Docker build, svelte-check, deployment.

### Upstream 0.14.2 integration — local validation (pre-publication)

**Pre-publication snapshot; not committed, published or deployed.**

- Original fork `jp_dev` = `origin/jp_dev`: `f6ed21bd4f`. Prior upstream `v0.14.1`: `1a60bc562b`. Official lightweight `v0.14.2`: `e18db2e4badac10eb50c219483694b6cccf1faea` (matches `git ls-remote https://github.com/open-webui/open-webui`; no signature check). 136 upstream commits.
- Candidate `integrate-v0.14.2`: `git merge --no-commit --no-ff v0.14.2`. 2 conflicts: `utils/machines/__init__.py` (upstream tether/`Config` lookup split kept; the fork's 409 "Ambiguous machine ID" check now applies to the `Config` list) and `en-US/translation.json` (upstream's, which now fills values; the one fork-only key was unused). One Alembic head (`a8c3e5f2d917`, nonce table).
- **Upgrade warning (upstream):** security fixes (unlisted) and a schema change; back up and upgrade all workers together.
- **Browser auth moved to cookies (upstream):** `localStorage.token` no longer exists. Fork frontend code (items 6, 8, 13, 26, 32) now passes `getAccessToken()` from `$lib/stores/session` and its API helpers add `Authorization` only when a token exists; otherwise a browser session sent `Bearer undefined` and got 401. The sub-agent viewer no longer refuses to fetch without a token (backend auth and ownership checks remain). The unused frontend `addMemoriesBatch` was removed.
- Item 15: edit-image decoding uses upstream's `IMAGE_FORMATS` allowlist (#36601).
- Item 25: upstream #36677 `can_use_session_machine` now runs after the fork check, so a reply on another user's chat never reuses that owner's agent-session machine (stricter; accepted by the user).
- **Machines (upstream #36606):** "Open WebUI Access" is off by default per connection. Until an admin enables it, there is no `/tunnel` (the `owui` command cannot reach Open WebUI) and `read_file` skips PDF/DOCX text extraction. The fork tool gateway (item 11) does not use the tunnel, but its URL/token are now seeded only when Open WebUI Access is on. Existing connections lack the key, so after deploy the gateway stays off for Config, SSH, local, managed and template machines until an admin turns it on (tether machines always have it).
- Checks: `uv lock --check` passes; `requirements*.txt`, both `.lock` files, `pyproject.toml` and `uv.lock` equal upstream's plus `azure-keyvault-secrets` only (lock recompile not run: needs network). `backend/open_webui/ext` **272 passed** (harness updates for upstream's `BLOCKED_PATHS`, `socket_token`, `Config` lookup and `open_webui_access`). Root `test/`: 57 passed / 25 failed, the same 25 as `jp_dev`. Ruff F821/F811/F823/F401 on touched backend files: no new findings versus `jp_dev` and upstream. Vitest **160 passed / 12 files**; production Vite build passed; svelte-check missing-name/export errors only in files identical to upstream. Local uvicorn on a fresh SQLite DB: migrations ran, `/health`, `/ready`, `/health/db`, `/api/version` and `/` 200; cookie-only requests to `/api/v1/usage/limit` and `/api/v1/memories/` 200 (`Bearer undefined` 401).
- Not run: backend `.venv` sync to upstream's bumped PyJWT/authlib/joserfc/sentence-transformers (tests ran on the older installed versions), browser UI checks, Docker build, `/api/version/updates` live call, deployment.

### Upstream 0.14.1 integration — local validation (pre-publication)

- Original fork `jp_dev` = `origin/jp_dev`: `5022f5825`. Prior upstream `v0.14.0`: `f8e9e6cef`. Official `v0.14.1`: `1a60bc562b5f002cefe136332f30d54bfefac7c5` (matches `git ls-remote https://github.com/open-webui/open-webui`). 368 upstream commits.
- Candidate `integrate-v0.14.1`: `git merge --no-ff v0.14.1`. 12 conflicts resolved; one more break found by ruff (`utils/tools.py` content extraction used upstream's `call_headers`/`cks`; now the fork's per-call `operation_headers`/`operation_cookies`).
- **Upgrade warning (upstream):** schema changes; back up and upgrade all workers together. Folder memories now belong to the folder and are visible to everyone with folder access; Personalization lists only account memories.
- **Update check (fork, new):** upstream 0.14.0 moved `/api/version/updates` to `update.openwebui.com`, which still reported 0.14.0 a day after 0.14.1 shipped, so "Check for updates" said we were current. `main.py` now calls `ext/version_updates.py`, which reads `api.github.com/repos/open-webui/open-webui/releases/latest` (as before 0.14.0), keeps upstream's response shape (`latest`, `released_at`, `notes`) and caches a success per process for an hour (unauthenticated GitHub allows 60 requests/hour per IP; About calls this for every user).
- Item 6: imports no longer restore a folder scope. With shared folder memories, restoring an exported folder ID would publish a private memory to the folder's members; imported memories are account memories. `MemoryOperationModel.folder_id` and the frontend `folder_id` import/export handling (`src/lib/ext/memory-import-export.ts`, `memory-ops-api.ts`) removed; old exports with `folder_id` still import.
- Admin Models: fork hide-unavailable/tag behavior kept; tag state moved to upstream's `filters.tag` (tag filtering itself is now upstream's render-time filter).
- Capture Audio: upstream now marks uploads whose processing failed as `error` (#36121); a known full-context transcript still counts as uploaded. The filesystem media-upload error path returns `false` (fork boolean contract).
- Other reconciliations: `ResponseMessage` keeps the sub-agent bridge with upstream's `onOpenPreview`/`onOpenPath`; `Tabs.svelte` keeps model-viewer and sub-agent tabs with upstream's artifacts→preview / preview→source rename and new tab actions; `OnBoarding` keeps listener cleanup plus upstream reduced-motion; images keep normalization plus upstream mask upload; `MessageInput` keeps the machine upload path check with upstream edited-image replacement.
- Checks: `uv lock --check` and both `requirements*.lock` recompile with no diff (`azure-keyvault-secrets` kept). `backend/open_webui/ext` **269 passed**; the 2 failures are in the untracked local `test_prompt_cache_system_merge.py` (its AST harness misses upstream's new `FILE_CONTEXT_RE`). Root `test/`: 57 passed / 25 failed, same 25 as `jp_dev`. Ruff F821/F811/F823 on touched backend files: same findings as upstream. Vitest **160 passed / 12 files**; production Vite build passed; svelte-check shows no missing-name/export errors in touched files. Local uvicorn on a fresh SQLite DB: migrations ran, `/health` and `/api/version` OK, `/api/version/updates` returned `latest` 0.14.1 from GitHub.
- Not run: browser UI checks, Docker build, sibling repos (Sub Agent tool, orchestrator, runtime), deployment.

### Upstream 0.14.0 integration — pending local validation (pre-publication)

**Pre-publication snapshot; not committed, published or deployed.** Historical snapshots below are unchanged.

- Original fork `jp_dev` = `origin/jp_dev`: `3fd8005c917e90ef3c3ae04cc82de36f226ab914`. Prior upstream `v0.13.5`: `926f826eaef6179c092a936eede6c7363e425975`. Official lightweight `v0.14.0`: `f8e9e6cef585b4bb83029d717ac4bef47ddb2a28`, checked with `git ls-remote https://github.com/open-webui/open-webui`; no signature check. 635 upstream commits.
- Candidate `integrate-v0.14.0`: `git merge --no-commit --no-ff v0.14.0`. 13 conflicts resolved; zero unmerged paths or markers; one Alembic head (`3b7e1c9a5f20`).
- **Upgrade warning (upstream):** schema changes; back up and upgrade all workers together. API keys are now stored hashed and shown once.
- Upstream deleted `tasks.py` (now `runs.py`: `create_run`, `run_id`, `/api/v1/runs`). Item 26's registration-gated start and Redis-tolerant cleanup were ported into `runs.create_run`/`cleanup_run`; `main.py` still registers internal sub-agent runs under the child chat before awaiting them. Root `test/test_internal_response_stream_tracking.py` renamed to the new API.
- Other reconciliations: `utils/tools.py` keeps per-call fail-closed revalidation and gains upstream background `run_command` delivery and `get_tunnel`; `AddToolServerModal` keeps callback-proxy/gateway fields (now inside Advanced, like upstream's filter list) plus upstream profile images; Usage keeps the allowance section and gains upstream's year export (per-page heading removed, like upstream); memories API keeps batch add and gains `folderId`; chat views keep `model-viewer` plus upstream `git`; docker workflow keeps the `jp_dev` channel mapping plus upstream `NODE_OPTIONS`; `uv.lock` is upstream's plus `azure-keyvault-secrets` only (`uv lock --check` passes).
- Item 24 **retired** (user decision): `POST /api/v1/memories/reset/all` removed in favor of upstream's background Reindex Vectors.
- Item 6: memory export now includes `folder_id`; import (`source='import'`) keeps it only if the user can still read that folder (upstream `check_folder_read_access`), otherwise the memory becomes account-wide (user decision). Other sources ignore a client `folder_id`.
- FastAPI 0.163 nests included routers; two ext route tests now use `fastapi.routing.iter_route_contexts`.
- Independent review fixes: template/personal machine tools fail closed if the machine endpoint changes after discovery (fresh credentials never reach the old endpoint); `create_run` raises instead of returning a run stopped during Redis registration (no leaked sub-agent capacity); `chat_completion` finishes the saved reply when run registration fails.
- Checks: Windows `.venv` 3.11.9 (synced to `backend/requirements.txt` with approval), isolated synthetic env: `backend/open_webui/ext` **259 passed**. Root `test/`: 57 passed / 25 failed, the same 25 failures as `jp_dev` (stale fork tests, not new). Ruff F821/F811/F823/F401 on touched core files: same 8 findings as upstream v0.14.0. Node 22.23.2 `npm ci --ignore-scripts` (manifests unchanged), Vitest **157 passed / 12 files**, production Vite build **passed**. Local uvicorn on loopback served the exact built `index.html` (SHA-256 match); `/health`, `/ready`, `/health/db`, `/api/version` 200; authenticated memory import kept a readable folder and dropped an unknown one; no tracebacks.
- Docker: `docker build` of the working tree (`BUILD_CHANNEL=main`) **passed**; image `owui-candidate:v0.14.0-local` `sha256:df1ed711…`. The container on loopback returned 200 for health/ready/db/version/index, ran the same memory import check, imports `azure.keyvault.secrets` 4.9.0 and the `open_webui.runs` API, and has no `memory_admin_router`; no tracebacks.
- **Sub Agent tool 1.4.3 (`../sobe-ai-tools`, local, uncommitted):** ported to `open_webui.runs`, requires Open WebUI 0.14.0, gains upstream #35157 default sub-agent models and #35790 image-author filtering. **82 passed**.
- **Orchestrator (`../open-webui-terminals`, branch `integrate-owui-v0.14.0` from `dev` `46e2f5d`, staged, uncommitted):** `/tunnel` and `/p/{policy_id}/tunnel` WebSocket relay; always consumes the first auth frame (JSON, ≤64 KiB, within 10 s), forwards it with only `token` replaced (keeps `local_token`). **584 passed** (baseline 527).
- **Runtime (`../open-terminal-internal`, branch `integrate-v0.19.0` from `dev` `774bf80`, uncommitted merge of official 0.19.0 `44e733f`):** 3 conflicts resolved. Keeps the fork's bounded reads (no `NormalizeNullQueryMiddleware`), skills routes, compare limits, atomic uploads, cwd validation and `oom_message`; gains `/tunnel`, `owui`, `/sessions`, desktop protocol and multi-user fixes. The bundled `owui` skill is installed as a real file, never a symlink: an atomic `mkdir` claim and no-replace `link`, so an existing user `owui` is never touched. Upload temp files are created synchronously (no fd leak on cancel). Windows **131 passed, 40 skipped** (baseline 126/39); Linux (WSL Ubuntu, Python 3.12, disposable venv) **170 passed, 1 skipped** (optional `fastmcp`). Offline wheel `open_terminal-0.19.0-py3-none-any.whl` includes the `owui` console script. Fork `main` mirror not changed.
- Not run: browser UI checks, svelte-check, dependency audit, sibling Docker images, live `owui` tunnel end to end, deployment.

### Upstream 0.13.5 integration — pending local validation (pre-publication)

**Pre-publication snapshot; not committed, published or deployed.** Historical snapshots below are unchanged.

- Original fork `jp_dev` = `origin/jp_dev`: `6fd952d128cc5ddc260aab9a1ea6e19db01c76c6`. Prior upstream `v0.13.4`: `0666e59d26a4d056e0bacee41742486badd71cf8`. Official lightweight `v0.13.5`: `926f826eaef6179c092a936eede6c7363e425975`, checked with `git ls-remote https://github.com/open-webui/open-webui`; no signature check. 358 upstream commits. Fork `main` fast-forwarded to the tag.
- Candidate `integrate-v0.13.5`: `git merge --no-commit --no-ff v0.13.5`. 17 conflicts resolved; zero unmerged paths or markers; one Alembic head (`5e7a2c9d4b13`).
- **Upgrade warning (upstream):** chat history moves from the `chat.chat` JSON into `chat_message` rows. Back up the database first and upgrade all workers together; old and new versions are incompatible. Existing `chat_message.usage` is kept and newly moved rows get `usage = NULL`, so items 12/13 totals do not change.
- Upstream renamed terminals to machines (`routers/machines.py`, `utils/machines/`, `/api/v1/machines`, `MACHINE_PROXY_HEADERS` with `TERMINAL_PROXY_HEADERS` fallback, `machine_id` with `terminal_id` fallback). Fork ext code and tests follow the new names; the orchestrator API (`api/v1/terminals/*`) OWUI calls is unchanged.
- Item 25 follows upstream #35031: internal (sub-agent) chats no longer bypass `ENABLE_ADMIN_CHAT_ACCESS` for terminal context. It now uses `get_chat_metadata_by_id`. Item 23 raw upload proxy runs only for `http(s)://` machines; Tether, SSH and local machines use the client relay.
- Checks: Windows `.venv` 3.11.9, isolated synthetic env: `backend/open_webui/ext` **213 passed** (gateway schema and model viewer excluded: no `re2`/`asyncssh` in env). Ruff F821/F811/F823 clean in touched files. Node 22.23.2 Vitest **152 passed / 10 files**; production Vite build **passed**. svelte-check: 5379 errors repo-wide (no baseline run); none in fork-changed files are missing-name or missing-export errors except one that upstream also has.
- **Sub Agent tool 1.4.0 (`../sobe-ai-tools` `jp_dev`):** before this, background reports read and wrote `parent.chat['history']` on the ORM row, which 0.13.5 no longer keeps, so the busy-parent branch choice (#34542) was lost. Reports now read the parent's `chat_message` rows and write the report plus its parent reply there in the same locked transaction, matching upstream `insert_internal_message` (and the #35035 lock order). Requires Open WebUI >= 0.13.5. **72 passed** (version test updated).
- **Runtime (`../open-terminal-internal`):** fork `main` fast-forwarded to official Open Terminal `main` (`3e8ffa2`, v0.18.1; identical tree). The push ran the fork's mirror workflows: PyPI skipped (version exists), and the release workflow created fork tag/release `v0.18.1` on the same commit as the official tag. `dev` merged upstream v0.18.1 (3 conflicts). The fork keeps its bounded `/skills` routes and gains upstream's workspace skills (`X-Workspace-Directory`, workspace first, scope `workspace`). It also keeps its `/files/compare`, the `cwd` validation (now defaulting to upstream's start directory) and the removal of `NormalizeNullQueryMiddleware` (it would turn `max_bytes=null` into an unbounded read). Workspace shell scoping (`X-Workspace-Id`), the desktop package and the new agents come from upstream. Windows `.venv`: **118 passed, 39 skipped** (Linux descriptor tests not validated; `test_owui_tool.py` needs `requests`). Image rebuild required.
- Not run: backend app boot/migration on a synthetic DB (new deps `asyncssh` and `google-re2` are not installed), gateway-schema and model-viewer tests, dependency audit, browser/live checks, Docker build, deployment.

### Upstream 0.13.4 integration — pending local validation (pre-publication)

**Pre-publication snapshot; not committed, published or deployed.** Historical snapshots below are unchanged.

- Original fork `jp_dev` = `origin/jp_dev`: `25feb5344e5f5299e6a8a62f89271ea1520ed000`. Prior upstream `v0.13.3`: `b0e6098e940942281d9c83f3529ea117287a3a22`. Official lightweight `v0.13.4`: `0666e59d26a4d056e0bacee41742486badd71cf8`, checked with `git ls-remote https://github.com/open-webui/open-webui`; no signature check. 330 upstream commits.
- Candidate `integrate-v0.13.4`: `git merge --no-commit --no-ff v0.13.4`. 17 conflicts resolved; zero unmerged paths or markers.
- **Breaking upstream change, adopted (user decision):** "Terminals 0.4.0 required". Policies, `/p/{policy}`, `X-Terminal-Context-Id` and Terminal Contexts are gone; upstream now uses Terminals templates (`template:<connection>:<id>`, `X-Terminal-Template-Id`/`-Chat-Id`/`-Model-Id`) and the central authorizer `find_terminal_connection`. Our `open-webui-terminals` orchestrator still implements only the policy API, so **terminals through it stop working until the orchestrator implements the template API**; the user chose to change the orchestrator. Plain Open Terminal and Tether connections are unaffected. Existing models, folders, automations and chats that reference the old connection need a new terminal selected (upstream note).
- Fork terminal behavior moved onto the new authorizer: item 25 (deviation documented there), ambiguous-ID refusal, item 29 floor extended to `template_id`, per-call fail-closed revalidation in `get_terminal_tools` (fingerprint, `find_terminal_connection`, config knobs, access, gateway seed headers, current request auth), WebSocket identity watcher (fingerprint + trusted terminal headers), raw `files/upload-stream` upload (item 23, now with upstream target headers), AGENTS.md `max_bytes`. Shared cache skips orchestrator connections, as upstream does.
- Other reconciliations: direct tool servers/terminals removed upstream → item 1 user-settings toast dropped; item 4 `__content_blocks__` kept on upstream's tool path; item 15 normalization kept in upstream's connection-based image edit; item 22 Responses handler kept with upstream's Tether `relay`; item 26 Sub-agents tab moved into upstream's renamed `Tabs.svelte`/`Tabs/tabs.ts` (excluded from tab persistence); item 27 keeps upstream `dragstart` close; item 28 prompt template gets upstream's `maxSize`; item 18 filter-list parsing moved into upstream's shared OpenAPI/Tether spec loop.
- Item 20: upstream Docker images now install from hash-locked `backend/requirements*.lock`. With user approval, `backend/update-locks.sh` (run as equivalent `uv pip compile` commands on Windows) added only `azure-keyvault-secrets==4.9.0` to both locks (+7 lines each); without it the image would lack Key Vault support (items 2, 9).
- Checks: Windows `.venv` 3.11.9, isolated synthetic env: `backend/open_webui/ext` **210 passed** (gateway schema excluded, no `re2`); the three terminal test files were rewritten for the template/authorizer design (obsolete policy/context cases deleted). Ruff F821 clean; no new F-class findings vs upstream in touched files. Node 22.23.3 Vitest **142 passed / 8 files** (upstream deleted `ChatTabs/tabs.test.ts`; Capture Audio harness updated for upstream's `$temporary` store and target-based terminal upload; the removed user-configured terminal case deleted). Sub Agent 1.3.2 **69 passed**. Synthetic WSL Conda 3.11.14 boot (fresh SQLite, all migrations): `/health`, `/ready`, `/health/db`, `/api/version` (0.13.4), `/api/config` all 200, no tracebacks.
- Sub Agent tool: core fixes for browser questions during sub-agents and the sub-agent terminal sharing its parent chat's machine apply to the tool's child chats automatically (same internal/subagent meta). Local, uncommitted Sub Agent 1.3.3 in `../sobe-ai-tools` ports #34542 (busy-parent report placement on the parent branch); **72 passed**.
- Orchestrator (`../open-webui-terminals` `dev` at `08d6c1e` plus local, uncommitted changes): new `orchestrator/templates.py` implements the Terminals 0.4 template API (template = policy with the same ID; `default` keeps legacy unscoped runtimes, other templates use policy-keyed scoped identities `user:`/`shared:all`/`chat:`/`model:`) and root routing by `X-Terminal-Template-Id`. Template headers and the incoming `X-User-Id` are not forwarded to runtimes. Shortcut: instance stop/restart/reset/delete act per template and user, not per chat/model context. Templates (writable by non-admins with connection write access) may use only the default runtime image or an admin-set one, and may not set `OPEN_TERMINAL_*` env other than start dir/setup script. Full orchestrator suite **519 passed** (WSL Conda, temporary HOME); independent review findings (Docker cross-template reuse, PATCH field loss, duplicate user header, 500 on invalid data) fixed with regressions. Image rebuild and deployment required; WebSocket template routing has no dedicated test.
- Item 23: `uploadToTerminal` falls back to upstream multipart `/files/upload` when `/files/upload-stream` returns 404/405 (official Open Terminal and Tether have no streaming endpoint); Vitest regression added, **144 passed / 9 files**.
- Approved `npm ci --ignore-scripts` (Node 22.23.3) left manifests unchanged; production Vite build **passed** with `APP_BUILD_CHANNEL=main` (`build/index.html` SHA-256 `1e4ece259eb065e92ca358b63a2163804dbc248f2938e8b74dafe87b0dcfffe0`).
- Not run: svelte-check, gateway-schema test, dependency audit, runtime (`open-terminal-internal`, still 0.17.5; upstream recommends Open Terminal 0.17.20+ for multi-user uploads) tests against the new contract, browser/live checks, Docker build, deployment.

### Upstream 0.13.3 integration — pending local validation (pre-publication)

**Pre-publication validation snapshot.** The user authorized committing and pushing the OWUI source merge to `jp_dev` with the outstanding checks below; that authorization is not a completed validation, production promotion or deployment claim. Historical snapshots below are unchanged.

- Original fork `jp_dev` = `origin/jp_dev`: `f8242a246be45588e7293ab9fac966c0d408a822`. Prior upstream `v0.13.2`: `b7a005e5a5c0c0d869f2aebf4b8f051c5fb37245`. Official lightweight `v0.13.3`: `b0e6098e940942281d9c83f3529ea117287a3a22`, checked against `https://github.com/open-webui/open-webui.git` with `git ls-remote`; no tag signature/authenticity claim.
- Candidate `integrate-v0.13.3` uses `git merge --no-commit --no-ff` of that exact upstream commit (51 upstream changed files). One conflict in admin `Settings/Models.svelte` resolved by retaining upstream terminal-agent exclusions and fork unavailable-model hiding/tag filtering; tags still come from available merged models. Added one source-contract regression assertion. Zero unmerged paths; staged and unstaged `git diff --check` passed. Extension directories are unchanged from the original fork; fork-delta numstat against the respective upstream tags is unchanged (not a full behavioral preservation claim).
- Current checks: Node 22.19.0 Vitest **147 passed / 9 files**; Python AST syntax **355 files parsed**. Sub Agent 1.3.1 mocks **68 passed**, using the existing runtime Windows interpreter with `PYTHONDONTWRITEBYTECODE=1`. Runtime focused skills/compare, streaming-upload, upload-limit and file-browser-root tests **31 passed, 10 skipped**; Windows cannot validate descriptor-relative no-follow behavior.
- Backend suite in the existing Ubuntu Conda Python 3.11.14 environment could not collect: missing `pytest-asyncio` (**1 collection error**, no backend pass). Gateway schema was explicitly excluded because `re2` is missing. The local OWUI Windows venv is Python 3.13.14 and lacks backend/test dependencies. Frontend dependency tree lacks `@novnc/novnc` and `@xterm/addon-webgl`; Vitest logged the missing noVNC license-copy assets. No dependencies installed in this upgrade; production build and typecheck remain unrun.
- Sibling preflight: orchestrator `dev` clean, fast-forwarded to `08d6c1e17bd6867a8ca55254e3b149a2d641654b`; tools `jp_dev` clean, fast-forwarded to `09e6f1b99348c9c6f9c1c579dacf61c0eb9c24bb`. Approved runtime path is `../open-terminal` (origin is `I-C-Thomasson-Associates/open-terminal-internal`), checked-out `dev` at `bb6c7f1fe77bf01a408b641d76416f79f137d5fa`, **124 commits behind** fetched `origin/dev` with a user modification to `.serena/project.yml`; left unchanged/unsynced. Its installed package metadata is 0.11.34, not evidence of source/release parity. No sibling edits or publication.
- Gates still pending: full 31-item reconciliation matrix, unvalidated terminal contracts noted in the follow-up matrix below, and independent review. Delegated source audits/review stopped on permission-denied baseline/guidance reads; they are not counted as completed. Sub Agent audit found no upstream `utils/subagents.py` or token-validator delta in this release, but flagged the tool's preexisting `typ=custom-subagent` token without `session_stamp`; downstream Session-auth validation remains untraced, so passing mocked tests do not settle that contract.
- Not run: complete backend suite, synthetic boot/migrations, gateway-schema test, production build, typecheck/baseline comparison, dependency audit, Linux runtime no-follow/MCP checks, orchestrator mocks, browser/provider/live checks, deployed image/source verification, Docker build or deployment. Source/runtime skew and image rebuild requirements must be reconciled before promotion; no live compatibility claim.

#### Follow-up: authorized sibling sync and focused source checks

This supersedes the **initial sibling preflight/check results** above, not the historical release snapshots.

- Runtime `../open-terminal` `dev` fast-forwarded from `bb6c7f1fe77bf01a408b641d76416f79f137d5fa` to `11e03239033fb0a7f7197ae64042921806bbedc6` = fetched `origin/dev` (source package version 0.17.5). User-owned `.serena/project.yml` preserved byte-for-byte: Git blob hash `53fb377409891acb2e6ed8937dcfaf192ea14124` before/after. Orchestrator `dev` remains clean/current at `08d6c1e17bd6867a8ca55254e3b149a2d641654b`. Neither sibling was edited, committed or pushed by this upgrade.
- Orchestrator existing focused tests (WebSocket relay, HTTP streaming, passive execution, runtime identity, policy API, image-source contract): **326 passed** in the existing Ubuntu Conda interpreter, with a temporary cwd/home/config and synthetic key; no containers, Redis, cloud, ports or real runtime commands.
- Refreshed runtime existing focused tests (skills/compare, streaming upload, upload limits, browser root, bounded reads, mocked execution cwd, upstream merge seams and MCP verifier wiring): **89 passed, 39 skipped, 1 deselected** in the existing Windows runtime venv. First run: **89 passed, 39 skipped, 1 failed** because safety-disabled desktop made `/desktop` return 404 rather than the fixture's expected 401; confirmation explicitly deselected only that assertion, with desktop still disabled. No desktop-auth pass claimed. Installed package metadata remains 0.11.34; source was loaded from the refreshed repo, but this environment has not been reinstalled or dependency-synchronized. Linux environment lacks installed `open-terminal`; Linux descriptor tests and real optional FastMCP remain unvalidated (not replaced with fake production metadata).
- The v0.13.3 upstream terminal helper/router/tool contracts are unchanged from v0.13.2; agent discovery changes its OWUI internal argument to a metadata dict and model ownership to `terminal`, not the runtime wire schema. All three OWUI discovery callers use the new argument. The refreshed source closes the stale checkout's missing agents/system-info/resume implementations; no new v0.13.3 wire mismatch was found in the inspected paths. Mock passes are not a whole-feature/live compatibility claim.

| Caller / path / schema / headers | OWUI delta | Sibling implementation evidence | Status / test evidence | Residual failure mode |
| --- | --- | --- | --- | --- |
| `utils/terminals.py`, `routers/terminals.py`: bearer, `X-User-Id`, `X-Session-Id`, `X-Terminal-Context-Id`, `/p/{policy}` | None | Orchestrator `main.py` `_proxy_http`/`_upstream_headers`; runtime filesystem dependencies | Compatible inspected contract; identity/policy/HTTP mocks passed | Live policy, ACL and image configuration unverified |
| Terminal WS first-message auth and saved-chat identity | None | Orchestrator `_proxy_websocket` preserves auth options, replaces only runtime token, validates chat ID, strips context routing header before runtime | Compatible relay; WS mocks passed | Actual PTY, browser/desktop transports not exercised |
| Bearer-only `/openapi.json` discovery, no user header | None | Orchestrator `_proxy_http` selects `__system__`; OWUI discovery floor 60 s for policy connections | Source-compatible; orchestration/discovery timing not tested end-to-end | Provisioning/admission can exceed discovery timeout |
| `GET /execute`, process/status schema, passive polling | None | Orchestrator passive path uses `find_running_runtime` without ensure; runtime execution/log response retains process/output/cwd fields | Compatible inspected contract; passive mocks and mocked cwd execution passed | Real commands/log streams not run |
| Raw `/files/upload-stream` and multipart `/files/upload` | None | OWUI upload proxy, orchestrator counted stream, runtime `write_stream_atomic`; all default limits 4 GiB | Compatible; bounds/cancellation/atomic-write mocks passed | Operator overrides can mismatch limits; no large/live transfer |
| `/files/cwd` home/root and per-session cwd | Selector now permits switching; wire unchanged | Runtime `get_cwd`/`set_cwd`, orchestrator session header forwarding | Compatible inspected contract; root/cwd/identity tests passed | Live terminal switching untested |
| Home `AGENTS.md` through `/files/read?max_bytes=32768` | None | OWUI `load_terminal_agents`; runtime bounded read and `safe_read` | Source-compatible; platform-independent bounds tests passed | Linux no-follow/descriptor safety skipped; no full agent turn |
| `/skills` bounded manifest, stable home roots, resource ownership | None | Runtime `_skill_roots`, `_discover_skills_sync`, `safe_read` budgets | Source-compatible; Linux-dependent filesystem checks skipped | Real Linux skill/resource reads not validated |
| `/skills/read` versus `/skills/{skill_name}` | None | Hidden optional-query alias falls back only to legacy slug `read`; explicit other/missing/empty/invalid names retain bounded lookup | Compatible routing; mocked no-query, other skill, auth, missing/empty/invalid and hidden-operation-ID tests passed | Real descriptor lookup skipped on Windows |
| `/files/matches`, `/files/search`, fallback | None | Runtime implements both; frontend calls `/files/matches`, generic orchestrator HTTP forwarding | Source-compatible; auth seams passed, search behavior not run | Tool/platform fallback behavior not validated |
| `/agents`, session create/ownership and JSONL WS carrier | OWUI internal metadata signature and ownership label only | Runtime `agents/router.py` and `sessions.Start` protocol v1; orchestrator root/policy carrier routes and WS session headers | Source-compatible schema; relay mocks passed, agent spawning/discovery not run | CLI install/login, native protocols and resume not validated |
| Optional Open WebUI tool-gateway seed headers | None | Runtime `setup_openwebui_tool_gateway`, authenticated seed capture; orchestrator forwards allowed headers | Optional feature source-compatible; actual gateway calls not run | Seed/configuration/real tool-server behavior unverified |
| Deployment image/source pin | No deployment performed | Kubernetes example uses mutable fork `:dev` tags; Compose defaults to official `open-terminal:latest`; workflows publish branch/SHA images | Unknown live state; image-source mocks passed | Rebuild from approved heads and verify revision/digest pins before relying on new contracts; policy overrides/old runtimes can retain other images |

No new sibling source patch was needed for the inspected v0.13.3 contracts. Remaining gates require dependency/runtime validation and source-matched image builds; no deployment or whole-upstream/live parity claim.

### Upstream 0.13.2 integration (includes 0.13.1) — local validation (pre-publication)

**Pre-publication snapshot; not committed, published or deployed.** Historical sections below are unchanged.

- Original fork base `jp_dev` = `origin/jp_dev`: `86e361c4af38f41b00bbf6f261118e6cbd4f234b`. Prior upstream `v0.13.0`: `c38885a1a737da4968f157092f304f3b5481d0bf`. Official `v0.13.1` = `bbd199ae506e58a3e951452099fa04329b9589ea`, `v0.13.2` = `b7a005e5a5c0c0d869f2aebf4b8f051c5fb37245` (lightweight tags, checked with `git ls-remote https://github.com/open-webui/open-webui`; v0.13.2 = upstream `main` = `origin/main`; local `main` fast-forwarded). No signature check was done.
- Candidate `integrate-v0.13.2`: `git merge --no-commit --no-ff v0.13.2` (296 upstream commits). 9 files conflicted; all resolved, zero unmerged paths/markers, `git diff --check` clean. Fork delta outside the conflicted files is byte-for-byte unchanged (numstat vs. v0.13.0→`jp_dev`).
- Key reconciliations: upstream added Tether personal terminals (`utils/tether.get_terminal_connections`, `get_terminal_client` relay). Fork terminal security now runs on that list: `resolve_terminal_connection` keeps saved-chat context authorization (item 25) and ambiguous-ID refusal, and returns `False` for a refused backend connection so `get_terminal_json` never falls back to the browser. `proxy_terminal`/WebSocket access still require exactly one matching ID. Upstream now forwards the client's WebSocket auth message (resume options); the fork forwards it with the authorized chat ID only. `_fresh_terminal_connection` takes the user so per-turn revalidation covers Tether terminals; Tether specs are fetched through the relay, not the shared discovery cache (items 29/31). Discovery sends the orchestrator key for Session auth (upstream fix). The fork raw upload proxy (item 23) is skipped for Tether terminals, which use upstream's relay. `execute_tool_call` keeps `content_blocks` beside upstream's new `history` (loop policy, `auto` approval mode). The Sub-agents tab (item 26) moved into upstream's split-panel snippet and is excluded from per-chat tab persistence. Capture Audio kept in the new InputMenu (item 8). Docker workflow keeps fork `if:` gates with upstream's pinned action versions (item 21).
- Checks: Windows `.venv` 3.11.9, isolated synthetic env: `test backend/open_webui/ext` **365 passed** (gateway schema excluded, no `re2`); fork harnesses adapted for upstream internals (Tether stubs, `tool_calling`, new closures), plus new Tether-discovery and sanitized-WS-auth assertions. Ruff F821 clean. Node 22.23.3 Vitest **146 passed / 9 files**. Sub Agent tool **68 passed**. Synthetic boot (fresh SQLite, all migrations) in WSL Conda `open-webui` 3.11.14: `/health`, `/ready`, `/health/db`, `/api/version` (0.13.2), `/api/config` all 200, no tracebacks.
- Approved `npm ci --ignore-scripts` (Node 22.23.3) left the manifests unchanged (adds `@xterm/addon-webgl`). Production Vite build **passed** with `APP_BUILD_CHANNEL=main` (`build/index.html` SHA-256 `53b74d6710ade584410f0286bbf25ece4fc6522500e459cc57ee6981298d82da`, placeholder `APP_BUILD_HASH`; Pyodide fetch not run).
- Cross-repo audit against orchestrator `dev` `fe67924` and runtime `dev` `f66ef57` (official open-terminal 0.16.0): existing file/search/clone/voice-note/`/files/view` contracts compatible; new coding agents (`/agents*` + WS carrier), `/system/info` and PTY resume/flow control were missing. Prepared sibling candidates (uncommitted, not published): runtime `integrate-upstream-v0.17.5` merges official open-terminal `main` `962ea27` (v0.17.5: agents, system info, PTY resume/flow control) into `dev`, keeping fork uploads, bounded reads, skills and MCP auth (README kept fork version; upstream's `NormalizeNullQueryMiddleware` stays omitted as on `dev`); Windows tests **111 passed, 39 skipped**, `test_owui_tool.py` not collected (`requests` missing); ASGI smoke: `/agents` 401 without key, 200 with key; `/system/info` 200. Orchestrator `feat/owui-0.13.2-relay` forwards the first WS auth message with only the token replaced (chat ID must equal `X-Session-Id`; 10 s / 64 KiB auth bounds), relays `/agents/sessions/{sid}/connect` at root and policy prefixes, and consumes the agent carrier's auth frame on header-authenticated connections; full suite **500 passed**; independently reviewed. Sub Agent tool 1.3.1 drops the fake `127.0.0.1` internal client (upstream #33891), **68 passed**. Runtime and orchestrator images need rebuilding to get these.
- Not run: gateway-schema test, svelte-check, dependency audit, Linux runtime tests, browser/live checks, PostgreSQL/Redis, Docker build, deployment.

### Upstream 0.13.0 integration — local validation (pre-publication)

**Pre-publication snapshot; not committed, published or deployed.** Historical sections below are unchanged.

- Original fork base `jp_dev` = `origin/jp_dev`: `a9b0bb2fba1a9db76e0b462afa361f9e4275da23`. Prior upstream / merge base `v0.12.5`: `f7ac7ee10962ddec0017f5c29b6740d9b9c5faca`. Official `v0.13.0` (lightweight tag) = `c38885a1a737da4968f157092f304f3b5481d0bf`, checked with `git ls-remote https://github.com/open-webui/open-webui`; it matches `origin/main`. No signature check was done.
- Candidate `integrate-v0.13.0`: `git merge --no-commit --no-ff v0.13.0` (193 upstream non-merge commits). 10 files conflicted; all resolved, zero unmerged paths/markers, `git diff --check` clean.
- Key reconciliations: upstream replaced `ChatControls.svelte` with a tab model (`ChatTabs.svelte` + `ChatTabs/tabs.ts`, one panel moved between desktop and mobile). The Sub-agents viewer (item 26) is now a `subagents` tab kind: listed in the + menu while the scope matches, opened automatically by a companion row click (`openRevision`), and excluded from upstream's single-view auto-open so upstream behavior is unchanged. `ChatControls.svelte` and the now-unused `ext/SubAgentTabButton.svelte` were removed; the old terminal-activation tab fix is upstream-covered (ChatTabs no longer auto-switches). Upstream refactored terminal WebSockets into `_proxy_terminal_websocket` (new `/events`, `/desktop/*`, `/execute*` routes); the fork's pinned-identity `_watch_terminal_access` now guards all of them. Upstream's new browser-view WebSocket keeps its own upstream access watcher (it does not re-run the fork's saved-chat recheck; its ticket is issued through the fork-authorized HTTP proxy). Upstream renamed `openai_chat_chunk_message_template` to `chat_completion_chunk_template`; the fork's Responses stream converter was updated. `MCPAppResult` unwrapping was added beside the fork's tool-result attachments. Realtime settings keep the fork component (item 28) with upstream's new `forId`/`id` a11y on the prompt template. The README kept the fork terminal-upload section under upstream's new short layout.
- Fork test harnesses adapted for upstream internals (renamed template/Anthropic helpers, `MCPAppResult`, sub-agent `model_id`, `isTemporary`, `_proxy_terminal_websocket`, ChatTabs). No production behavior was relaxed.
- Checks: Windows `.venv` 3.11.9, isolated synthetic env: `backend/open_webui/ext` + `test/` **364 passed** (gateway schema excluded, no `re2`). Ruff F821 clean on `backend/open_webui`. Node 22.23.3 Vitest **142 passed / 8 files**.
- Cross-repo: orchestrator `dev` `861ef03` and runtime `dev` `99636ec`, both clean, read-only. New upstream browser, desktop, events, execute-WS and Git features have no runtime implementation (dev or `main`) and the orchestrator WS route only allows `/api/terminals/{id}`; OWUI gates them on `/api/config` feature flags the runtime does not advertise, so they stay hidden. Legacy terminal/files/skills/discovery contracts unchanged. Orchestrator focused mocks **31 passed**; runtime focused **43 passed, 38 skipped, 3 failed** (fixture key mismatch under the synthetic key, 401 before assertions). No sibling rebuild is required by this upgrade. Sub Agent tool: no broken imports; **61 passed**; it does not enforce upstream's new parent-model `meta.subagents.model_ids` allow-list.
- Approved `npm ci --ignore-scripts` (Node 22.23.3) left the manifests unchanged. Production Vite build **passed** with `APP_BUILD_CHANNEL=main` (`build/index.html` SHA-256 `66ed0edac17bf122492c600ede8bb796bd1fe0f2b2abd2ec095aa9243fc2be67`, placeholder `APP_BUILD_HASH`; Pyodide fetch not run).
- Prepared sibling candidates (uncommitted): runtime `integrate-upstream-v0.16.0` merges official open-terminal `main` `758db1a` (v0.16.0; adds browser, desktop, events/execute WS, Git, `/api/config` feature flags) into `dev`, keeping fork uploads, bounded/no-follow reads, skills and MCP auth; Windows tests **111 passed, 39 skipped** (Linux no-follow, `fastmcp`), `test_owui_tool.py` not collected (`requests` missing). Sub Agent tool 1.3.0 enforces the parent-model `meta.subagents.model_ids` allow-list (**68 passed**). Orchestrator `feat/owui-0.13-websocket-relay` (from `dev` `861ef03`) relays exactly `events`, `desktop/stream`, `desktop/audio`, `execute`, `execute/{id}/status` and `browser/view/{sid}/{capability}/{ws|stream|vnc}` at policy and default roots, reusing the legacy relay's auth, admission, quarantine and child-key injection (browser views use the capability token); full suite **354 passed**.
- Synthetic boot in WSL Conda `open-webui` 3.11.14 after the user-chosen `pip install -r backend/requirements.txt` into that env (updated mcp 2.3.0, httpx2 2.16.0, aiohttp 3.14.5, pillow 13.0.0, uvicorn 0.54.0, pypdf 6.21.2, cryptography 48.0.1, Brotli/brotlicffi 1.2.1; `pip check` shows only the preexisting protobuf conflicts): `/health`, `/ready`, `/health/db`, `/api/version` (0.13.0), `/api/config` and `/` (built frontend) all 200.
- Not run: gateway-schema test (Windows lacks `re2`; Conda lacks `pytest-asyncio`), svelte-check, dependency audit, browser/provider/live checks, PostgreSQL/Redis, Docker build, deployment.

### Upstream 0.12.5 integration — local validation (pre-publication)

**Pre-publication snapshot; not committed, published or deployed.** Historical sections below are unchanged.

- Original fork base `jp_dev` = `origin/jp_dev`: `16e973ef8c6ea896a32cc54a0bdc3d06b024edfd`. Prior upstream / merge base `v0.12.3`: `91ea4e3421d1d8069f13d4a463fcb5986d94ea60`. Official `v0.12.5` (lightweight tag) = `f7ac7ee10962ddec0017f5c29b6740d9b9c5faca`, checked with `git ls-remote https://github.com/open-webui/open-webui`; it matches local `main`/`origin/main`. No signature check was done.
- Candidate `integrate-v0.12.5`: `git merge --no-commit --no-ff v0.12.5` (483 upstream non-merge commits). 11 files conflicted (25 hunks); all were resolved with zero unmerged paths/markers, and `git diff --check` is clean.
- Key reconciliations: upstream now resolves `call_tool` dispatch before approval and executes the saved `function_call` item, so the fork's `content_blocks` hook was moved to the new `execute_tool_call` signature (all three call sites). Upstream moved the embedding content prefix to persisted config, so memory import/upsert and the admin rebuild (`ext/memory_admin_router.py`) now read `rag.embedding_content_prefix` from `Config`. Upstream removed `add_terminal_display_file_inline_param`, so fork terminal discovery uses plain specs (upstream overrides `display_file` in `get_terminal_tools`). `get_terminal_json` copies metadata, because fork chat authorization mutates it. The fork's LiteLLM attribution stays on top of upstream's continuation usage merge. Realtime user-info headers apply to the Azure/OpenAI path only, not OpenRouter. Fork Select keyboard handling supersedes upstream's smaller Select changes. Capture Audio was re-added to the new InputMenu layout. The sub-agent tab was added to the new mobile ChatControls drawer. Skills update: the fork's duplicate grant filter was dropped (upstream-covered); upstream excludes `access_grants` from updates.
- Fork test harnesses were adapted for upstream internals (new globals, function_call item shape, `session.request`, the `export const` slice, and Windows-safe parametrize ids). No production behavior was relaxed.
- Update toast: since upstream v0.12.0, the toast and the About/Admin update checks require `APP_BUILD_CHANNEL === 'main'`. `jp_dev` images built as `unknown` (0.12.3 choice), so the toast never showed. The user chose to map `jp_dev` to `main` in `docker.yaml` (item 21), trading the footer build hash for the update toast.
- Checks: Windows `.venv` 3.11.9, isolated synthetic env: `test backend/open_webui/ext` **364 passed** (gateway schema excluded, no `re2`). Approved disposable WSL overlay over Conda `open-webui` 3.11.14 (installed only the changed upstream pins `mcp 2.3.0`, `httpx2 2.16.0`, `aiohttp 3.14.5`, `pillow 13.0.0`, `uvicorn 0.54.0`, `pypdf 6.21.2`, `cryptography 48.0.1`, `Brotli`/`brotlicffi 1.2.1`, `preshed 3.0.13`, plus pytest/pytest-asyncio/google-re2; Conda env unchanged): full `test backend/open_webui/ext` **366 passed** with no exclusions. Synthetic boot: `/health`, `/ready`, `/health/db`, `/api/version` all 200, version 0.12.5. `pip check` shows only the preexisting protobuf conflicts. compileall and ruff F821 are clean. Approved `npm ci --ignore-scripts` on Node 22.23.3 left the manifests unchanged (dompurify 3.4.17, prosemirror-view 1.42.6). Vitest **142 passed / 8 files**. Production Vite build **passed** with `APP_BUILD_CHANNEL=main` (`build/index.html` SHA-256 `6a2fde8b81ec5a3ce87243ec285f8541575ad775b84f1e4e6c20d73e1cd29e7e`, placeholder `APP_BUILD_HASH`; Pyodide fetch not run).
- Cross-repo: the only new upstream terminal caller is backend multipart `POST /files/upload?directory=` (chat-upload copy to terminal, returns `path`). Runtime `dev` `99636ec` implements it; orchestrator `origin/dev` `861ef03` proxies all methods via `/p/{policy}/{path}`, and its new quarantine 423 fails closed in OWUI. Runtime focused Linux tests **97 passed**. Orchestrator full suite on clean `dev` = `origin/dev` `861ef03`: **222 passed** (temp cwd, no Redis/containers). No sibling rebuild is required by this upgrade.
- Not run: dependency audit, svelte-check, browser/provider/live checks (including the live update toast), PostgreSQL/Redis, Docker build, deployment.

### Upstream 0.12.3 integration — local validation (pre-publication)

**Pre-publication snapshot; not committed, published or deployed.** Historical sections below are unchanged.

- Original fork base / `jp_dev` = `origin/jp_dev`: `c7ebc8a4bcfc979cbe0922f9bb9db088bf05d67d`. Prior upstream / merge base `v0.12.2`: `6a18585ff4c2e5f6805f682222cfbc46dc669ef8`.
- Official `v0.12.3` (lightweight tag) = `91ea4e3421d1d8069f13d4a463fcb5986d94ea60`, verified via `git ls-remote https://github.com/open-webui/open-webui`; equals local `main`/`origin/main`. No signature verification; no cryptographic authenticity claim.
- Candidate `integrate-v0.12.3`: `git merge --no-commit --no-ff v0.12.3` merged cleanly with zero conflicts (90 upstream non-merge commits). In all 12 files changed on both sides, the fork's own diff lines are identical before and after the merge.
- Reconciliation: `BUILD_CHANNEL` was put back to upstream's mapping, so `jp_dev` images show `(build · <hash>)` instead of `(dev · <hash>)`; the user chose this. Three fork-owned test harnesses were adapted to the upstream changes: Responses helpers moved to `utils/response.py`; `save_response_stream` dropped `content` and moved to a per-task Redis key; MessageInput gained `terminalContext`. No production fork code changed.
- All 29 numbered items: kept, with no further adaptation needed. Items 4/14/22/26 (streaming, attachments, Responses, sub-agent tasks) are covered by the passing backend tests. Item 21 is adapted (channel mapping). The rest were source-audited only.
- Checks: WSL Conda 3.11.14 disposable overlay (existing, no installs), isolated synthetic env: `test backend/open_webui/ext` **366 passed**. compileall passed. Synthetic boot `/health`, `/ready`, `/health/db`, `/api/version` all 200, version 0.12.3; harness teardown hung after the checks (automation scheduler/aiosqlite close noise). Node 22.23.3 Vitest **142 passed / 8 files**. Production Vite build **passed** (`APP_BUILD_CHANNEL=unknown`, `build/index.html` SHA-256 `2728a633cf9392f07f4fc182d917983e1472e14d32a26ca41385eed1f54ea229`; Pyodide fetch and `crypto:verify` prebuild not run). The encryption artifact check passed against Git blob content in a temp archive. Upstream `artifact.mjs` fails on Windows checkouts (it uses URL pathname and CRLF autocrlf content); this is an upstream issue that does not affect Linux/Docker builds. svelte-check: **5718 errors, 188 warnings, 317 files** (not clean; previous recorded candidate count was 5940; no exact base delta).
- Cross-repo: orchestrator `38d755527fd02e8a7b00e09a38e0978968589ea5` and runtime `99636ec64cfe27070f1eaf27b76ea94355471582`, both clean on `dev` = `origin/dev`, read-only. Upstream added no new terminal API, header or route contract (only a download `AbortSignal`, filesystem attachment `terminal_id`/`session_id`, per-chat preview base URL through the existing OWUI `/chats/{chat_id}` proxy route, and async OWUI-side skill limits). Orchestrator focused mocks **47 passed** (passive_execute, http_proxy_streaming, runtime_identity, policy_api, image_source_contract, websocket_proxy). Runtime Windows venv (`open-terminal` 0.11.34; FastMCP absent, so MCP auth was not run): bounded_file_read, skills_and_compare, streaming_upload, upload_request_limit **46 passed, 38 skipped** (Linux no-follow coverage not validated on Windows). No sibling rebuild is required by this upgrade.
- Not run: browser/provider/live checks, PostgreSQL/Redis, dependency audit, Docker image build, deployment.

### Upstream 0.12.2 integration — completed focused local validation

**Pre-publication validation snapshot; not deployed.** The user authorized OWUI candidate publication and fast-forward/push to `origin/jp_dev` after frontend/backend build gates pass. This document records the tested local state before that publication, not a claim that it happened. `integrate-v0.12.2` contains a full upstream merge plus reconciliation and regression tests. Historical snapshots below are unchanged.

- Original fork base / unchanged `jp_dev`: `09f9573a4fc3f2a041b3f2eb0bf65f3bd3f6ebf9`.
- Prior merged upstream / local `v0.12.0`: `f8ae8a6c328946dc62cd0712961a0632574581bf`. Official upstream currently advertises `v0.12.0` at `15818d88fd7bde1b73de33590f50d15d21e8d7c1`; this preexisting tag difference was recorded, not corrected.
- Official `v0.12.2` tag object and commit: `6a18585ff4c2e5f6805f682222cfbc46dc669ef8`, verified from `https://github.com/open-webui/open-webui.git`. Lightweight tag; commit signature verification could not complete because the signing public key is unavailable. No cryptographic authenticity claim.
- Local `main` was explicitly fast-forwarded to the target; no fork edits were made there.
- Candidate merge HEAD: `d4c8f5987ea1e6cb9eadeedfb88fb38b8b75dd70`; committed tree `cd6eca4b67cb19f67911a829a40f24ff65f9d435`. This merge was committed outside the agent's recorded actions between phases. Both the original fork base and target are its parents. **The committed tree is not the tested working tree:** reconciliation/tests listed below remain uncommitted.
- Zero unmerged paths; scoped conflict-marker checks and `git diff --check` passed.
- Azure Realtime now uses upstream `PROVIDER` / `AUTH_TYPE`, API-key or Microsoft Entra ID auth, input parameters, and native lifecycle. Fork Azure transport was removed. OpenRouter turn-based voice remains extension-owned. Legacy `ENGINE` persisted/environment/admin values translate without overriding explicit `PROVIDER`; partial provider switches cannot silently retain the previous key. Key Vault, Azure Speech capture, Foundry pricing, and remaining non-Realtime attribution hooks are retained.
- Admin Models availability/tag behavior is unchanged from the original fork base; upstream save/toggle fixes are retained. No fresh behavior choice was inferred from a historical preference.
- Reviewer finding repaired: final usage drops stale `litellm_model_id` after an unattributed continuation, without mutating cumulative usage. Follow-up independent review found no further actionable findings within scope.

#### Work ledger

| Packet | Owner / production and test scope | Dependencies / acceptance | Status |
|---|---|---|---|
| Voice | Voice builder: config, audio routers, realtime extensions, provider settings and paired tests; parent: audio API type | Native Azure parity, OpenRouter preserved, legacy migration/key boundaries; independent review | Implemented; focused tests passed; no live provider/WS pass |
| Core | Core builder: main/OpenAI/middleware, task/deferred-tool regressions; parent: streaming fixture and final attribution repair | Upstream approval/dispatch and automation behavior, structured/native/public SSE contracts; independent review and follow-up | Implemented; focused tests passed |
| Preservation | Read-only explorer: all numbered items and automerged callers | Dynamic item count, source comparison against both bases | 29 items reconciled; only mapped tests executed |
| Terminals audit | Read-only explorer and parent validator: orchestrator/runtime `dev` | Source contracts plus existing mock tests | Source audited; scoped repairs below validated; live image provenance remains unverified |
| Runtime bound | Runtime builder: `open_terminal/main.py`, `tests/test_bounded_file_read.py`, README; parent: OWUI AGENTS caller/tests and extra duplicate/swap regressions | User-approved local edits after fresh fast-forward pulls; independent source review; Linux no-follow tests | Implemented and focused Linux tests passed; rebuild required |
| Image references | Parent: orchestrator workflow lowercase image name, manifest, README, `test_image_source_contract.py` | Align actual workflow owner/package/dev tags without inventing digests; independent source review | Local examples repaired and tests passed; verified digest selection/publication/deployment not performed |
| Harness | Parent: user-owned `code-reviewer.md` / `repo-explorer.md` outside this repo | User explicitly authorized read-only Git permission additions only | Added rev-parse/show-ref/ls-files; deny/edit/execution safeguards retained |

#### Preservation matrix (29 dynamically counted items)

Paths are abbreviated to their documented locations in the numbered sections below. “Passed” means mapped focused tests, **not** full-feature or live verification.

| ID | Feature / affected paths | Risk | Disposition | Test evidence |
|---:|---|---|---|---|
| 1 | Tool-server errors: AddToolServerModal, Integrations, APIs | Medium | Kept | Not run |
| 2 | Key Vault/OAuth hydration: secrets, config_env_hydrator, config | High | Kept | Not run |
| 3 | Secret bootstrap: init, secrets, env | High | Kept | Not run |
| 4 | Structured tool content: middleware, Messages renderers | High | Adapted | Passed: streaming/native boundary regressions |
| 5 | Upload error detail: files router/API, MessageInput | Low | Adapted | Not run |
| 6 | Memory import/export: Personalization, memory ext, memories router | High | Kept | Passed: backend import tests; UI/vector-provider checks not run |
| 7 | Terminal persistence/transfer: terminal_persist_tool, terminal callers | High | Kept | Not run for file persistence end to end |
| 8 | Capture: audio_capture_router, transcription, MeetingAudioCapture | High | Kept | Passed: 45 frontend lifecycle tests; provider not run |
| 9 | Complete DB URL hydration: env, secrets, hydrator | High | Kept | Not run |
| 10 | Callback proxy: middleware/security/config hooks | Critical | Kept | Passed: focused header/security tests; live OAuth not run |
| 11 | Terminal gateway: terminal_tool_gateway and seed hooks | Critical | Kept | Passed: Linux focused schema suite after approved isolated dependency setup; live gateway not run |
| 12 | Analytics/cost: salasobrien router/cost/API | High | Kept | Attribution regressions passed; full analytics not run |
| 13 | Usage limits/tab: usage router/limits/UI | High | Kept | Not run: Redis/UI |
| 14 | Attachments: tool_result_files, middleware, renderers | High | Kept | Passed: mocked streaming attachment tests |
| 15 | Image normalization: image ext/router/config | Medium–high | Kept | Not run |
| 16 | Azure/Foundry requests: OpenAI router | High | Adapted | SSE/attribution passed; live Azure requests not run |
| 17 | Workspace/user permissions: upstream schema/grants/UI | Critical | Dropped upstream-covered | Source audited; full permission checks not run |
| 18 | Skills/dialect compatibility: skills router/models, tools | High | Adapted | Source audited; live PostgreSQL not run |
| 19 | Dialect/access grants: upstream chat/grant models | High | Dropped upstream-covered | Source audited; live PostgreSQL not run |
| 20 | Dependencies: Python/Node manifests | Medium | Adapted | Approved Node lockfile sync passed without manifest changes; isolated Linux tests and production build passed |
| 21 | Docker workflow: docker.yaml | High | Kept | Source audited; publication/deployment not run |
| 22 | Responses normalization: OpenAI/session_pool | High | Kept | Passed: conversion/consumer regressions |
| 23 | Stream uploads: terminal_upload_proxy/router/API | Critical | Kept | Passed: OWUI/orchestrator/runtime focused mocks |
| 24 | Admin memory rebuild: memory_admin_router/main | High | Kept | Passed: isolated mocked tests |
| 25 | Terminal context auth: authorization ext/router | Critical | Kept | Passed: owner/admin HTTP/WS mock regressions |
| 26 | Sub-agent viewer: viewer/bridge/iframe/router/task hooks | Critical | Kept | Passed: 48 frontend tests plus backend catalog/task tests |
| 27 | Select keyboard: Select and select-keyboard ext | Medium | Kept | Passed: 29 helper/compiler tests; native browser not run |
| 28 | Voice: audio routers/realtime ext/provider settings | High | Adapted; Azure transport dropped upstream-covered | Passed: backend contracts and 9 frontend tests; live providers not run |
| 29 | Schema cold start: discovery_cache/tools | Medium | Kept | Passed: focused cache/discovery tests; cold node/Redis not run |

#### Cross-repository gate — source and focused mocks only

- Per fresh user instruction, **before further sibling investigation or edits**, both `dev` branches were fetched and pulled from `origin` with `--ff-only --no-tags`. Both were clean and already up to date: orchestrator `9e656f2cc0b171ab2668ab89cb2fd9c3e41b37da`; runtime `039e2d71968a60a720f6a59b2d0f286ff93d7add`. User-approved local repairs now make both trees dirty; HEADs are unchanged. No sibling commit, push or deployment.
- Orchestrator local repairs: lowercase workflow package name, manifest/README references aligned to `ghcr.io/i-c-thomasson-associates/open-webui-terminals:dev` and runtime `ghcr.io/i-c-thomasson-associates/open-terminal-internal:dev`; contract tests added. These are mutable **dev examples**, not verified deployment pins. Existing policy overrides/runtimes still need deliberate source/digest review.
- Runtime local repair: `/files/read` optional `max_bytes` (1..1 MiB) uses bounded descriptor-relative no-follow UTF-8 reads before allocation and never falls back to document/image/unbounded reads. Existing no-bound file-read behavior remains unchanged. Literal `max_bytes=null` remains invalid rather than being stripped by query cleanup. OWUI now requests 32768 bytes for home/AGENTS.md and retains its own postresponse guard.
- Runtime provenance comparison: `main`/`origin/main` and freshly fetched official `https://github.com/open-webui/open-terminal` main are `613c0431d06f62ded09e32afc7bc3173f1a0ca94`; original shared merge base with `dev` is `2982fe94aea1300109ad1bfa4644df86ec49af4e`. `dev` is the current fork integration source, **not a full merge of official main**. This scoped compatibility repair does not claim upstream runtime parity or change runtime `main`.
- Approved disposable WSL runtime environment has real installed metadata `open-terminal 0.11.34`, `FastMCP 4.1.0`, pytest 9.1.1. Package metadata was checked before app import; source tests prepend the checked-out runtime. Existing Conda/Windows environments were not mutated. Synthetic HOME/config/state/logs/API key and disabled multiuser/notebooks/system prompt/terminal isolate imports. FastMCP verifier unit doubles do not establish real HTTP/stdio transport compatibility.

| Caller / path / schema / headers | OWUI delta | Target / implementation evidence | Status / test evidence | Residual failure mode |
|---|---|---|---|---|
| Policy HTTP `/p/{policy}`; bearer + X-User-Id/Session-Id/Terminal-Context-Id | Fork auth/context hooks retained | Orchestrator `_proxy_http`, policy routes, RuntimeIdentity | Compatible for bearer configs; policy/identity mocks passed | Non-bearer discovery cannot authenticate to configured orchestrator |
| WebSocket first-message JWT; upstream query/user/context headers | Fork saved-context auth retained | Orchestrator `_proxy_websocket`, auth helpers | Compatible source; OWUI context mocks passed; sibling WS suite not run | No authenticated live WS pass |
| Bearer-only OpenAPI; no user header; policy >=60 s | Fork discovery floor/cache retained | Orchestrator anonymous `__system__` runtime | Compatible; OWUI discovery mocks passed | Cold provisioning may exceed budget; optional prompt uses distinct `system` identity, preexisting |
| GET/HEAD `/execute`, exact status; process list/status schema | Upstream terminal UI fixes retained | Orchestrator passive lookup; runtime process APIs | Compatible source; passive mocks passed | No live reaper/job-protection proof |
| Raw `/files/upload-stream`; 4 GiB bounds, atomic write; legacy multipart | Fork streaming hooks retained | Orchestrator streaming counter; runtime UserFS atomic writer/request limit | Compatible defaults; three-repo focused mocks passed | Overrides may drift; source only |
| `/files/cwd` home/cwd + X-Session-Id; home/AGENTS.md | Caller now requests max_bytes=32768 | Runtime existing safe_read helper enforces hard pre-allocation bound and no-follow; optional normal-read path preserved | Required-for-feature repair implemented; Linux bound/auth/growth/swap/duplicate tests passed | Old images can ignore the bound; coordinated OWUI/runtime rebuild and verified pins required; bounded reads fail closed on unsupported hosts |
| `/skills`, hidden `/skills/read?name`; bounded manifest/resource ownership | Current upstream paths retained | Runtime safe_read, `.agents/skills` + legacy `skills`, optional alias query | Compatible source; Linux no-follow + no-query/different-query/invalid/missing/empty regressions passed in selected 97-test run with no skips | Stale deployed images remain unverified; no live transport pass |
| OpenAPI grep_search/glob_search / compare | Current upstream callers retained | Runtime named operations and compare | Compatible source; focused Linux skills/compare tests passed | No generic fallback for stale image missing operations |
| Optional X-OpenWebUI-Tool-Gateway-* | Fork seed retained | Orchestrator forwards; runtime gateway consumes | Optional/source-compatible; OWUI gateway schema tests now passed on Linux | No optional gateway live pass |
| Image source pins | No new caller mismatch | Local dev examples now match actual sibling lowercase package/dev workflows; existing policies explicitly noted | Preexisting reference mismatch locally repaired; contract tests passed; **live image source remains unknown** | Rebuild both approved sources, verify revision labels, choose actual digest pins and review policy overrides before deployment; no invented digest |

#### Checks actually run and remaining gates

- Windows `.venv` Python 3.11.9: `pytest -q -p pytest_asyncio.plugin -p no:cacheprovider -o asyncio_default_fixture_loop_scope=function --ignore=backend/open_webui/ext/test_terminal_tool_gateway_schema.py test backend/open_webui/ext` in unique synthetic DATA/STATIC/SQLite directories, dotenv/Vault/providers/Redis/OTEL disabled: **362 passed, 8 warnings**. Fresh synthetic migrations completed. The initial path-isolation harness failed, was corrected to native Windows temp paths; no tracked static files changed. Gateway schema collection failed separately on missing `re2` and was explicitly excluded, not bypassed or stubbed.
- Node 22.23.3, temporary SSR-configured Vitest harness with production build constants: **142 passed across 8 files**. Initial harness omitted APP_VERSION and failed two suites; corrected harness passed. No mounted-DOM/browser claim.
- Orchestrator existing venv: passive_execute, http_proxy_streaming, runtime_identity, policy_api: **32 passed**, in temp cwd with no ambient dotenv/live Redis or containers.
- Runtime existing venv: skills_and_compare, streaming_upload, upload_request_limit: **19 passed, 11 skipped, 2 warnings**, synthetic API key/HOME/config/state/logs, no key-file, multiuser/notebooks/system prompt/terminal disabled. Windows skipped descriptor-relative no-follow coverage.
- Production Vite build on Node 22 with 8 GiB heap, network-fetch step omitted: **FAILED**, unresolved new upstream dependency `@codemirror/merge`. Existing ignored build outputs were preserved; the explicit temp outDir reached no completed artifact. No build SHA/output success claim.
- Fresh full `svelte-check`: **FAILED: 5947 errors and 189 warnings in 322 files**. Prior documented 6096-error result belongs to the earlier 0.12.0 integration, not the current fork base; no exact current-base delta or clean typecheck claim.
- Independent VOICE/CORE review completed; attribution repair follow-up found no actionable findings within reviewed scope.
- **Latest approved validation supersedes earlier blocked runs above:** Node 22 `npm ci --ignore-scripts --no-audit --no-fund` passed; `package.json` and lockfile were unchanged. No audit/network security pass claimed.
- Disposable WSL OWUI test overlay (inherits existing Conda dependencies but installs pytest-asyncio/google-re2 only in the disposable overlay), isolated synthetic config/data/static/SQLite with providers/Vault/Redis/OTEL disabled: `pytest -q -p pytest_asyncio.plugin -p no:cacheprovider -o asyncio_default_fixture_loop_scope=function test backend/open_webui/ext` — **366 passed, 12 warnings**, no exclusions. Fresh synthetic migrations completed. Log: `/home/john/.cache/pi-validation/owui-test-nj67eczm/pytest.log`.
- After lockfile sync: all 8 frontend files **142 passed** again on Node 22.23.3. Orchestrator passive/streaming/identity/policy plus image contract tests **34 passed**. Runtime Linux bounded_file_read, skills_and_compare, streaming_upload, upload_request_limit, mcp_auth: **97 passed, 0 skipped, 2 warnings**. MCP auth tests include doubles and a real base-class check, not a live SDK transport pass.
- Final production Vite build **PASSED**, Node 22/8 GiB heap, explicit `APP_BUILD_HASH=cbc88aef5f9293efa8a40aabec55471a4ede038a` and `APP_BUILD_CHANNEL=dev`, package version 0.12.2. This hash is a temporary-index **source tree** containing the tested production/tests but excluding the later report update, not a published commit. Adapter-static wrote to ignored `build/` (an earlier temp outDir flag was ignored). `build/index.html` SHA-256: `00b3738627c5931e4df21d62ea74612825c4df5ba43b697cff5e141d79a42367`. Log: Windows Temp `tmp.njTKHzjBci/build.log`. No Pyodide network-fetch step or Docker image build was run.
- Post-sync full typecheck remains **FAILED: 5940 errors, 189 warnings in 319 files** (latest log: Windows Temp `tmp.XBh3Ttdi9V/typecheck.log`). This replaces the pre-sync 5947 count above; no clean typecheck or exact original-fork-base delta claim.
- Independent runtime-bound/image source review found no actionable findings. Duplicate-bound and ancestor-swap-after-open regressions were added and passed; review does not establish time/concurrency limits or live deployment behavior.
- **Current publication approval/gates:** the user accepted frontend/backend build success as the gate for OWUI `jp_dev` publication, with the previously reported typecheck/live-validation/sibling-image limits. No production or sibling publication was requested. Fresh-fetched `origin/jp_dev` still equals the original fork base. Final Node 22 production build and 142 frontend tests passed again after restoring the lockfile install; manifests are unchanged. Latest logs: Windows Temp `tmp.ByTbIzNQYt/build.log` and `frontend.log`.
- **Actual Ubuntu backend gate:** Conda `open-webui`, executable `/home/john/miniconda3/envs/open-webui/bin/python`, Python **3.11.14**. All backend source files compiled; native app import/startup and fresh synthetic SQLite migrations succeeded. In-process requests to `/health`, `/ready`, `/health/db`, `/api/version` all returned **200**, version **0.12.2**, no Redis/providers/live credentials. Log: Windows Temp `tmp.3elCftsHua/backend-boot.log`. CORS wildcard and missing ffmpeg warnings are present; audio-provider/media behavior is not validated.
- **Wheel packaging gate:** disposable test overlay installed hatchling/build, leaving the existing Conda env unchanged. `HATCH_BUILD_NO_HOOKS=true python -m build --wheel --no-isolation` passed using already-validated `build/`; wheel includes `open_webui/main.py`, frontend index, and version 0.12.2 metadata. Artifact `/home/john/.cache/pi-validation/owui-wheel-vv9dzgho/open_webui-0.12.2-py3-none-any.whl`, SHA-256 `5f931417722700d396b6abd6071fa24f9626750d9682930e4544d1b900f0d892`.
- **Packaging limitation, not hidden:** an earlier wrong hook-disable flag allowed the upstream custom hook to execute `npm install --force` and then hit Ubuntu Node **12.22.9**, failing on optional-chaining syntax during Pyodide preparation. No tracked manifests changed. This incidental install reported 54 dependency findings (3 low, 24 moderate, 25 high, 2 critical); no audit fix applied. The validated Node 22 lockfile install, frontend tests, and production build were rerun successfully afterwards. The default wheel hook itself is not a passing build claim; it requires supported Node and still performs dependency mutation/network fetches.
- **Remaining deployment gates:** full typecheck is not clean; mounted browser/provider checks and live image/source verification are unrun. Sibling fixes are local, uncommitted, and must be separately published and rebuilt before their runtime safety contract is relied on. Optional prompt `system` versus schema `__system__` identity is preexisting and unchanged.
- **Not run:** dependency/security audit, mounted browser/signup/audio/provider checks, real FastMCP HTTP/stdio transport, live PostgreSQL/Redis/Key Vault/providers/containers/cloud, image rebuild/publication, deployment, or promotion. Schema changes require backups and coordinated updates, not rolling deployment. No publication/deployment authorization is inferred from dependency/local-edit approval.

---

### Upstream 0.12.0 integration — local validation

**Local validation only; the historical Verified Branch Status below is unchanged.** This section describes the merge recorded in the commit that contains this document. Parent-verified current fact: `93f6e5e89` was fast-forward pushed to `jp_dev` and the remote was verified; `prod` is unchanged and deployment is not verified.

- Branch `integrate-v0.12.0`. Merge base/start HEAD `af306dbdd703c94a77197ba6118b584676dd7bde`; upstream `v0.12.0` `f8ae8a6c328946dc62cd0712961a0632574581bf`; package version `0.12.0`. Before this commit, fresh-fetched `origin/jp_dev` equaled local `jp_dev` at `af306dbdd` with no divergence. The merge commit's own SHA is deliberately not recorded here.
- Candidate details below are preserved as provenance of the pre-commit state: the index had zero unmerged entries and resolved files had zero conflict markers.
- **Settled user decision (admin Models):** KEEP the fork's hide-unavailable-models behavior together with the fork's tag filtering (`src/lib/components/admin/Settings/Models.svelte`).
- **Preservation audit:** all 27 items (as of that merge; item 28 below was added afterwards and is not automatically covered) were audited statically; targeted tests covered selected items only. Not all 27 were tested live or end to end.
- **Repairs in the merge:**
  - Terminal saved auth is applied across model, header, path, WebSocket and skill reads; duplicate IDs, freshness and inherited permissions are handled; a 10 s WebSocket watcher is present.
  - Responses: trusted isolated consumer with per-model attribution; native structured output versus public normalized output; content blocks, attachments and final persisted links.
  - CallPanel with sub-agents and the shared Select integration are retained.
  - Capture: cancellation, late resources, and recoverable transcript retry/download.
  - Workflow: `jp_dev` builds with `BUILD_CHANNEL` `dev`.
  - Test fixtures: async and upstream closure behavior reconciled.
  - OnBoarding: narrow video listener lifecycle fix (video/show cleanup on hide/destroy) with regression coverage (4 tests), made after an actual browser bug; the Get started step now passes.
- **Latest local checks:**
  - Backend: 281 tests passed earlier on Windows `.venv` Python 3.11.9; also run in WSL Conda env `open-webui` (Python 3.11.14): boot reached health ready (HTTP 200) and the API reported version `0.12.0`. The 7 authorized dependency pins were updated with no other package changes; preexisting protobuf conflicts are unchanged.
  - Frontend: 133 tests across 7 files passed (including OnBoarding, 4 tests); full build passed on Node 22 with an 8 GB heap.
  - Real-browser (Chrome 155, Cypress 13.17) run is **partial**: signup Get started, login and chat landing PASS, with no app 5xx, uncaught exceptions or console errors. The 4 remaining tests FAILED because the welcome-overlay harness used the wrong conditional. Settings, mobile, keyboard and provider features are therefore NOT VERIFIED; there is no full browser pass.
  - Browser run used a temporary raw loopback relay (Windows to WSL) for port forwarding; it was removed, no processes were left running, and no firewall/system configuration changed.
  - Full typecheck: `svelte-check` FAILED with 6096 errors and 189 warnings across 321 files; no clean typecheck claim.
  - Dependency audit: 54 findings (2 low, 24 moderate, 26 high, 2 critical); no fix applied.
  - Static validation did not cover all 27 items live. Scoped `git diff --check` is clean.
- **Validation artifact caveat:** importing `backend/open_webui/config.py` clears the default `STATIC_DIR` before copying frontend assets. An earlier validator accidentally deleted tracked `backend/open_webui/static/BRANDING.md`, `README.md`, and `favicon-dark.png`; they were restored byte-for-byte from index blobs. Future validators must isolate `STATIC_DIR` before backend configuration imports.
- **Not run:** PostgreSQL, Redis, provider calls, live services or deployment. Local isolated SQLite tests are not live-database validation.
- **Preexisting static limitations, deliberately not fixed as unrelated to this upgrade:** baseline review R4 showed these existed at `af306dbdd`: modal save failure recovery; Select inside Modal focus trap (browser behavior not verified); dotenv-only `VAULT_HOST` initialized too early (KeyVault dotenv ordering).

---

### Verified Branch Status

**Historical snapshot, not current status.** Verified against the repository on August 26, 2026:

- `jp_dev` upstream-integration commit: `1f5656d6babe13227d41a6f188775927c966a93e` (`merge upstream v0.11.1 into jp_dev`)
- `jp_dev` Open WebUI version: `0.11.1`
- Upstream comparison point: `origin/main` at `d3e8bf3405e848cfba377814d0aa7ba7290e414d`, tagged `v0.11.1`
- `prod`: `9057cd039`
- `prod` Open WebUI version: `0.9.6`

> **Important:** `prod` is currently behind `jp_dev` and was not evaluated, changed, or promoted during this upstream sync. Features documented below are verified against `jp_dev` unless otherwise noted. Do not assume that a feature is deployed to `prod` until the corresponding `jp_dev` changes have been promoted.

Open WebUI frequently changes internal APIs, database models, memory handling, tool execution, permissions, and frontend settings components. Fork features should be revalidated after every merge-based upstream sync.

---

## Custom Modifications

### 1. Tool Server Connection Error Handling

**Status:** Active fork behavior.

**What Changed:**

- Tool server verification surfaces connection failures instead of silently discarding them.
- Likely browser content-blocker or shield failures are distinguished from generic connection failures.
- Tool server setup and Integrations display more specific error notifications.
- API helpers preserve timeout, backend detail, and raw connection errors where available.

**Files Modified:**

- `src/lib/components/AddToolServerModal.svelte`
- `src/lib/components/chat/Settings/Integrations.svelte`
- `src/lib/i18n/locales/en-US/translation.json`
- `src/lib/apis/index.ts`

> `src/routes/(app)/+layout.svelte` is not part of the current content-blocker-specific implementation and has been removed from this file list.

> **0.13.4:** upstream removed user direct tool servers/terminals (moved to Tether) and deleted `Settings/Integrations.svelte`. Its content-blocker toast and the direct-server branch of the admin modal's verify handler are dropped; admin tool-server verification uses upstream's backend `verifyToolServerConnection`.

---

### 2. Azure Key Vault Secret Infrastructure and Microsoft OAuth

**Status:** Partially active; previous documentation overstated direct Microsoft OAuth integration.

**What Changed:**

- Added Azure Key Vault secret retrieval with environment-variable fallback.
- Secret names using underscores are translated to Key Vault names using hyphens.
- Added cached and uncached secret retrieval helpers.
- Added optional startup environment hydration from Key Vault.

**Microsoft OAuth Caveat:**

Microsoft OAuth configuration in `backend/open_webui/config.py` currently reads:

- `MICROSOFT_CLIENT_ID`
- `MICROSOFT_CLIENT_SECRET`
- `MICROSOFT_CLIENT_TENANT_ID`

using `os.getenv()`.

These values can still be supplied through environment variables or populated indirectly by the Key Vault environment hydrator, but `config.py` does **not** currently call `get_secret()` directly for Microsoft OAuth credentials.

**Files Modified:**

- `backend/open_webui/secrets.py`
- `backend/open_webui/ext/config_env_hydrator.py`
- `backend/open_webui/config.py`

---

### 3. `WEBUI_SECRET_KEY` Management

**Status:** Active fork behavior.

**What Changed:**

- Application bootstrap retrieves `WEBUI_SECRET_KEY` through `get_secret()`.
- Azure Key Vault is checked first when `VAULT_HOST` is configured.
- Environment-variable fallback remains available.
- Runtime configuration continues to consume the resulting environment value.
- Legacy secret/file handling remains compatible with the application bootstrap process.

**Files Modified:**

- `backend/open_webui/__init__.py`
- `backend/open_webui/secrets.py`
- `backend/open_webui/env.py`

---

### 4. Structured Content Blocks in Chat Responses

**Status:** Active fork behavior.

**What Changed:**

- Tool execution context uses `__content_blocks__`.
- The previous `__active_tool_results__` name is no longer present in the current source.
- Tool calls and tool results can be preserved as structured `function_call` and `function_call_output` content.
- Structured tool output is rendered instead of being discarded during middleware processing.

**Files Modified:**

- `backend/open_webui/utils/middleware.py`
- `src/lib/components/chat/Messages/structuredOutput.ts`
- `src/lib/components/chat/Messages/StructuredOutputRenderer.svelte`
- `src/lib/components/chat/Messages/ContentRenderer.svelte`
- `src/lib/components/chat/Messages/ResponseMessage.svelte`
- `src/lib/components/common/ToolCallDisplay.svelte`

---

### 5. File Upload Error Message Improvements

**Status:** Verified present on `jp_dev`.

**What Changed:**

- File extension validation reports the rejected extension.
- The response lists the currently allowed extensions.
- Backend `HTTPException` details are preserved instead of being replaced by a generic upload error.
- The frontend API propagates backend `detail` or error messages to the UI.
- `MessageInput.svelte` displays the resulting error in a toast.

**Before:**

> Error uploading file

**After:**

> File type '.pdf' is not allowed. Allowed types: txt, docx, md

**Files Modified:**

- `backend/open_webui/routers/files.py`
- `src/lib/apis/files/index.ts`
- `src/lib/components/chat/MessageInput.svelte`

---

### 6. Memory Import/Export with Batch Operations

**Status:** Active fork behavior; updated for Open WebUI 0.11.0.

**What Changed:**

- Added memory export and import controls to Personalization settings.
- Export now preserves current memory fields.
- Import accepts both the current object format and legacy JSON arrays.
- Imports are split into operation batches to avoid oversized vector database operations.
- Imported memories preserve metadata and timestamps where supplied.
- Loading and importing states provide user feedback.

**Current Export Format:**

```json
{
  "version": 2,
  "exported_at": "2026-08-07T19:00:00.000Z",
  "memories": [
    {
      "content": "User prefers dark mode",
      "type": "user",
      "path": null,
      "meta": {},
      "created_at": 1786138800,
      "updated_at": 1786138800
    }
  ]
}
```

**Backward Compatibility:**

Import continues to accept legacy arrays:

```json
[
  "User prefers dark mode",
  "User's favorite language is Python"
]
```

It can also accept arrays of memory objects.

**Current API Behavior:**

- The UI imports through operation batches sent to `POST /memories/update`.
- Import operations use `source: "import"`.
- `POST /memories/batch/add` remains available for simpler arrays of memory strings.

**Files Modified:**

- `src/lib/components/chat/Settings/Personalization.svelte`
- `src/lib/ext/memory-import-export.ts`
- `src/lib/ext/memory-ops-api.ts`
- `src/lib/apis/memories/index.ts`
- `backend/open_webui/routers/memories.py`
- `backend/open_webui/models/memories.py`

---

### 7. Open Terminal File Persistence and Transfer Tools

**Status:** Active fork behavior.

**What Changed:**

- Added terminal-to-OpenWebUI file persistence.
- Added OpenWebUI-to-terminal reverse file transfer.
- Terminal-generated files can be saved in Open WebUI and attached to chat.
- Existing Open WebUI files can be copied into a terminal session.

`persist_terminal_file_to_platform()` returns:

- `file_id`
- `download_url`, such as `/api/v1/files/{file_id}/content`
- `download_markdown`, such as `[Download simple.txt](/api/v1/files/{file_id}/content)`

Reverse transfer accepts:

- `file_id`
- `path`

A destination ending in `/` is treated as a directory target.

**Files Modified:**

- `backend/open_webui/ext/terminal_persist_tool.py`
- `backend/open_webui/ext/__init__.py`
- `backend/open_webui/utils/tools.py`
- `backend/open_webui/utils/terminals.py`
- `backend/open_webui/routers/terminals.py`
- `src/lib/apis/terminal/index.ts`
- `src/lib/components/chat/XTerminal.svelte`

> The implementation is in `terminal_persist_tool.py`; `ext/__init__.py` only identifies the extension package.

---

### 8. Capture Audio Feature

**Status:** Active fork behavior.

**What Changed:**

- Added a Capture Audio option to chat and recording menus.
- Records shared/display audio and microphone audio as separate streams.
- Transcribes audio in chunks in the background.
- Allows capture to continue with a single source if permission for the other source is unavailable.
- Merges and deduplicates transcript segments.
- Supports Azure AI Speech diarization where configured.

**Backend Endpoint:**

```text
POST /api/v1/audio/capture/transcriptions
```

**Files Modified:**

- `backend/open_webui/ext/audio_capture_router.py`
- `backend/open_webui/ext/audio_transcription.py`
- `src/lib/apis/audio/index.ts`
- `src/lib/components/chat/MessageInput.svelte`
- `src/lib/components/chat/MessageInput/InputMenu.svelte`
- `src/lib/components/chat/MessageInput/RecordMenu.svelte`
- `src/lib/components/chat/MessageInput/MeetingAudioCapture.svelte`
- `src/lib/ext/meeting-audio-transcript.ts`

**Commits:**

- [`55ed65b`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/55ed65bb76cd96462c06dfc2cc12377e7a095517) — feat: add Capture Audio to chat options
- `780fd942d` — feat: separate audio streams and combine transcriptions
- `a10810c18` — refactor capture audio and transcription formatting
- `04e784052` — fix: deduplicate generated transcripts

---

### 9. `DATABASE_URL` and Key Vault Hydration

**Status:** Active with an important correction.

**What Changed:**

- `DATABASE_URL` is read from the environment.
- The environment can optionally be hydrated from Azure Key Vault before runtime configuration is loaded.

**Important Current Behavior:**

The current source does **not** automatically append:

```text
/openwebui?sslmode=require
```

The complete database name, SSL mode, and query parameters must be included in the secret or environment value.

**Files Modified:**

- `backend/open_webui/env.py`
- `backend/open_webui/secrets.py`
- `backend/open_webui/ext/config_env_hydrator.py`

**Historical Commit:**

- [`e40ae2a`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/e40ae2af7bd51b8a6718ad120b811fc5bcfe9cb6) — historical database URL adjustment

> The URL-appending behavior introduced by this historical commit is not present in the current `jp_dev` source.

---

### 10. OAuth Callback Proxy for Tool Servers

**Status:** Active fork behavior on Open WebUI 0.11.1, with a corrected URL policy.

**What Changed:**

- Added `auth_callback_proxy` configuration to tool servers.
- Added extension-owned backend middleware at `backend/open_webui/ext/auth_callback_proxy_middleware.py` that matches configured callback hosts and paths.
- Added centralized callback configuration validation.
- Filters sensitive request headers, including authorization, cookies, and API-key headers.
- Filters sensitive response headers such as `Set-Cookie`.
- Applies request body limits and forwards appropriate host/protocol metadata.
- Filters the complete standard and `Connection`-nominated hop-by-hop header sets in both directions.
- Registers the callback middleware before upstream `AppHTTPMiddleware`, leaving `AppHTTPMiddleware` as the outermost middleware envelope.

**Operational Caveat:**

- Configuration validation rejects callback paths `/health`, `/ready`, `/health/db`, and any path ending in `/watch`.
- A non-empty `shared` query parameter on a callback `GET` remains an operational caveat because upstream redirect handling can intercept it.

**Current URL Policy:**

The current validator accepts both:

- `http://`
- `https://`

An older commit enforced HTTPS-only targets, but current source no longer enforces that restriction. Deployments requiring HTTPS-only callback targets must enforce that policy operationally or restore code-level enforcement.

**Files Modified:**

- `src/lib/components/AddToolServerModal.svelte`
- `backend/open_webui/ext/auth_callback_proxy_middleware.py`
- `backend/open_webui/main.py`
- `backend/open_webui/routers/configs.py`
- `backend/open_webui/utils/auth_callback_proxy_security.py`
- `backend/open_webui/ext/test_auth_callback_proxy_middleware.py`

**Upstream Integration Point:**

- `backend/open_webui/utils/asgi_middleware.py` owns the consolidated `AppHTTPMiddleware` envelope; it is not the callback-proxy implementation.

**Commits:**

- [`1c21e8209`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/1c21e820965af920a81a44e2a197314527574f7f) — add callback proxy middleware and UI
- [`a39bd0819`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/a39bd08190ecc4fee12e541c5f12247d8c3ba008) — validation and security hardening
- [`aac1c4257`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/aac1c4257d9834a9b87f78999ad529b832285117) — historical HTTPS enforcement

---

### 11. Terminal Tool Gateway

**Status:** Active fork behavior.

**What Changed:**

- Terminal sessions can call configured tool servers through Open WebUI.
- Terminal sessions receive seeded gateway URL/token headers.
- Gateway URL/token are seeded only when the machine's Open WebUI Access setting is on (since the 0.14.2 integration).
- OpenAPI specifications are used for endpoint discovery.
- Requests are restricted by configured path and HTTP method allowlists.
- Paths are sanitized before forwarding.
- User grants are checked before tool server access is allowed.
- Browser/session authorization, cookies, API keys, forwarded-user headers, and similar credentials are not copied from terminal-originated requests.
- Only trusted server-side authentication/custom headers are used.

**Route Prefix:**

```text
/api/v1/ext/terminal-tool-gateway
```

**Files Modified:**

- `backend/open_webui/ext/terminal_tool_gateway.py`
- `backend/open_webui/routers/terminals.py`
- `backend/open_webui/utils/tools.py`
- `backend/open_webui/main.py`
- `src/lib/components/AddToolServerModal.svelte`

**Commits:**

- `e521d7ae3` — add terminal tool gateway integration
- `c50bead57` — add terminal gateway configuration UI
- `f767071bb` — add request validation and endpoint listing

---

### 12. Salas O'Brien Analytics Endpoint

**Status:** Active fork behavior.

**What Changed:**

- Added an admin-only analytics endpoint for Power BI chargeback reporting.
- Reads assistant-message usage rows from `chat_message`.
- Attributes usage to users and business units.
- Resolves per-message cost from provider usage, LiteLLM metadata, or Foundry rates.
- Supports opaque keyset pagination.

**Endpoint:**

```text
GET /api/v1/salasobrien/analytics
```

Requires `get_admin_user`.

**Query Parameters:**

- `start` — required epoch seconds, inclusive
- `end` — required epoch seconds, exclusive
- `group` — optional business unit/group filter
- `cursor` — optional opaque cursor from the previous response
- `limit` — default 10,000; minimum 1; maximum 100,000

The requested window must not exceed 366 days.

**Response Fields:**

- `timestamp`
- `chat_id`
- `chat_title`
- `user_id`
- `user_email`
- `user_name`
- `business_unit`
- `model`
- `model_name`
- `backend`
- `prompt_tokens`
- `completion_tokens`
- `total_tokens`
- `cost_usd`
- `next_cursor`

`next_cursor` is `null` on the final page.

**Business Unit Attribution:**

- Business units are derived from group membership.
- If a user belongs to multiple groups, the first group alphabetically is selected and a warning is logged.

**Cost Resolution Order:**

1. Inline `usage.cost`
2. LiteLLM rate lookup by deployment ID
3. LiteLLM rate lookup by model name
4. Azure Foundry rate table

Inline `usage.cost` is not restricted specifically to OpenRouter; any provider usage block containing this value can use that path.

**Foundry Rate Secret:**

The application requests:

```text
FOUNDRY_MODEL_RATES
```

`secrets.py` converts this to the Key Vault secret name:

```text
FOUNDRY-MODEL-RATES
```

Rates are loaded uncached for each analytics request.

**Foundry Rate Table Example:**

```json
{
  "gpt-5.5": {
    "input": 5.0,
    "cached_input": 0.5,
    "output": 30.0
  },
  "gpt-5.4": {
    "input": 2.5,
    "cached_input": 0.25,
    "output": 15.0,
    "input_long": 5.0,
    "cached_input_long": 0.5,
    "output_long": 22.5,
    "tier_threshold": 272000
  }
}
```

Additional behavior:

- Supports cached-token discounts.
- Supports long-context/tiered pricing.
- Custom agents can be priced through their base model.
- Messages with zero prompt and completion tokens receive `null` cost.

**Files Modified:**

- `backend/open_webui/routers/salasobrien.py`
- `backend/open_webui/utils/salasobrien_cost.py`
- `backend/open_webui/main.py`
- `src/lib/apis/analytics/index.ts`

**Verified Commits:**

- `837dd4a42` — update Salas O'Brien route for LiteLLM configuration
- `6b738f885` — fix analytics route

The router is currently registered once in `main.py`.

---

### 13. Usage Tab and Usage Limits

**Status:** Active fork behavior.

**What Changed:**

- Added a user-facing Usage tab.
- Added current-user usage and usage-limit APIs.
- Added monthly Redis-backed usage counters.
- Added tier configuration through secrets.
- Provides tier, percentage, reset time, and exemption information.

**Endpoints:**

```text
GET /api/v1/users/usage
GET /api/v1/usage/limit
```

**Files Modified:**

- `backend/open_webui/routers/usage.py`
- `backend/open_webui/utils/usage_limits.py`
- `backend/open_webui/main.py`
- `src/lib/apis/usage/index.ts`
- `src/lib/components/chat/Settings/Usage.svelte`
- `src/lib/components/chat/SettingsModal.svelte`

**Verified Commit:**

- `ab75b8fc0` — fix Usage tab UI

---

### 14. Tool Result Attachment Handling

**Status:** Active fork behavior.

**What Changed:**

- Tool responses can return attachment-style files.
- Detects `Content-Disposition: attachment`.
- Accepts validated base64 data URI payloads.
- Enforces attachment size handling.
- Stores attachments as Open WebUI files.
- Adds uploaded files to chat metadata.
- Text-like attachments can produce a text source event.
- Frontend chat rendering displays returned image/file attachments.

**Files Modified:**

- `backend/open_webui/ext/tool_result_files.py`
- `backend/open_webui/utils/middleware.py`
- `backend/open_webui/utils/tools.py`
- `src/lib/components/chat/Chat.svelte`
- `src/lib/components/chat/Messages/ResponseMessage.svelte`
- `src/lib/components/common/ToolCallDisplay.svelte`

**Commits:**

- `7b3933ef9` — base64 attachment handling
- `c2b71b204` — text content decoding
- `68135c336` — file metadata improvements

---

### 15. Image Edit Normalization

**Status:** Active fork behavior.

**What Changed:**

- Normalizes image edit input before forwarding it to OpenAI-compatible APIs.
- Decodes data URL image input.
- Applies EXIF orientation.
- Converts images to RGB or RGBA as appropriate.
- Encodes normalized input as PNG multipart data.
- Supports single and multiple image-edit inputs.

**Configuration:**

```text
ENABLE_OPENAI_IMAGE_EDIT_NORMALIZATION
```

**Files Modified:**

- `backend/open_webui/ext/image_edit_normalization.py`
- `backend/open_webui/routers/images.py`
- `backend/open_webui/config.py`

**Verified Commit:**

- `65319ee48` — add image edit PNG normalization

---

### 16. Azure OpenAI / Foundry Request Compatibility

**Status:** Partly historical; much of the current Azure behavior now matches upstream.

**Current Behavior:**

- Supports Azure `/openai/v1` endpoint formatting.
- Supports deployment-style Azure URLs.
- Sanitizes model/deployment names before constructing deployment paths.
- Handles Azure API-version query behavior.
- Supports chat, Responses, and embeddings request branches.
- Captures `x-litellm-model-id` where available for attribution/cost resolution.

The broad Azure URL and API-version behavior is no longer entirely a fork-only difference from upstream Open WebUI 0.11.0.

**Files Modified:**

- `backend/open_webui/routers/openai.py`

**Relevant Verified Commits:**

- `99f3c554c` — support Azure `/openai/v1` endpoint format
- `a2a9a3a42` — prevent path traversal through Azure deployment model names

---

### 17. Workspace and User Permission Extensions

**Status:** Present, but largely upstream parity in Open WebUI 0.11.0.

Current permission models include controls for:

- Workspace models
- Knowledge
- Prompts
- Tools
- Skills
- Import/export operations
- Sharing/public sharing
- User/group access grants
- Channels

The principal permission schema and frontend defaults now match `origin/main` at 0.11.0, so this should be treated as a historical fork customization and a rebase-verification area rather than an entirely current branch difference.

**Current Files:**

- `backend/open_webui/config.py`
- `backend/open_webui/routers/users.py`
- `backend/open_webui/routers/skills.py`
- `src/lib/constants/permissions.ts`
- `src/lib/components/admin/Users/Groups/Permissions.svelte`
- `src/routes/(app)/workspace/+layout.svelte`

---

### 18. Skills and PostgreSQL Compatibility Fixes

**Status:** Partially active; some behavior has since changed upstream.

**Current Behavior:**

- `Skill.name` has a database uniqueness constraint.
- The router explicitly checks duplicate skill IDs.
- Permission checks distinguish ordinary skill creation from skill import.
- Skill export requires the corresponding export permission.
- `function_name_filter_list` accepts both:
  - a list
  - a comma-delimited string
- Filtering behavior is compatible with PostgreSQL and SQLite paths.

The previous explicit router-level duplicate-name check is no longer clearly present; duplicate names are currently protected primarily by the database uniqueness constraint.

**Files Modified:**

- `backend/open_webui/routers/skills.py`
- `backend/open_webui/models/skills.py`
- `backend/open_webui/utils/tools.py`
- `backend/open_webui/utils/middleware.py`

**Verified Commits:**

- `47e127ac0` — duplicate skill name and PostgreSQL retrieval work
- `7b180daa3` — PostgreSQL/SQLite filter handling
- `3857c105f` — list/string filter handling

---

### 19. Database Dialect and Access-Grant Compatibility

**Status:** Historical customization; current model files match upstream 0.11.0.

Current source contains dialect-specific behavior where required, including:

- SQLite JSON extraction
- PostgreSQL JSON path extraction
- Dialect-specific chat search and token usage queries

However, access control has increasingly moved from serialized permission JSON to relational access grants. `access_grants.py` explicitly replaces older JSON-column filtering with relational joins.

The following files currently have no fork diff from `origin/main`:

- `backend/open_webui/models/chats.py`
- `backend/open_webui/models/chat_messages.py`
- `backend/open_webui/models/skills.py`
- `backend/open_webui/models/access_grants.py`

This section should therefore be treated as an upstream-parity/rebase verification item, not an active `jp_dev` difference.

---

### 20. Package and Dependency Changes

**Status:** Corrected for the current 0.11.0 source.

**Current Python Dependencies:**

`backend/requirements.txt` includes:

- `azure-identity==1.25.3`
- `azure-storage-blob==12.29.0`
- `azure-keyvault-secrets==4.9.0`
- `pymongo==4.17.0`

`pyproject.toml` includes:

- `azure-identity==1.25.3`
- `azure-storage-blob==12.29.0`
- `pymongo==4.17.0`

**Current Fork Difference:**

`azure-keyvault-secrets` is the meaningful current fork-only dependency in `backend/requirements.txt`.

The other listed Azure and PyMongo dependencies are also present upstream in Open WebUI 0.11.0.

**No Longer Declared:**

The current source does not declare either of the following as installed dependencies:

- `litellm`
- `mem0ai`

The application still handles LiteLLM-compatible metadata and rate information, but does not currently declare the LiteLLM Python package.

`package.json` and `package-lock.json` are JavaScript dependency manifests and do not contain these Python packages.

**Historical Commits:**

- `6f5024f33` — historically added `mem0ai`
- `eaed3ffc2` — historically added `litellm`
- `2683f3f0a` — PyMongo pin
- `36bad7328` — regenerated `package-lock.json`

> The first two packages were historically added but are no longer present in the current dependency declarations.

---

### 21. Docker Build Workflow Changes

**Status:** Active fork behavior.

**Current Workflow:**

```text
.github/workflows/docker.yaml
```

There is no current `.github/workflows/docker-build.yaml`.

**What Changed:**

- Supports manual `workflow_dispatch`.
- Supports selectable image variants:
  - main
  - CUDA
  - CUDA 12.6
  - Ollama
  - slim
- Pushes are configured for `jp_dev` and version tags.
- Non-manual runs build main and slim variants by default.
- Uses centralized variant eligibility logic.
- Applies eligibility to build, merge, and publishing behavior.
- Uses workflow concurrency cancellation by Git ref.
- Publishes to GitHub Container Registry.
- `BUILD_CHANNEL` (as of the 0.12.5 integration): `jp_dev`, `main` and `v*` tags build as `main`; only `dev` is `dev`; everything else is `unknown`. Upstream shows the update toast and the About/Admin update checks only on `main`. So `jp_dev` maps to `main` to restore the update notification; the footer then shows plain `v<version>` without a build hash. History: 0.12.0 mapped `jp_dev` to `dev`, and 0.12.3 mapped it to `unknown`; both hid the update check. The update check also needs `ENABLE_VERSION_UPDATE_CHECK` enabled and `OFFLINE_MODE` off at runtime.
**Verified Commits:**

- `5c559a5bb` — workflow update
- `e50a8e9be` — rename/merge workflow adjustment
- `38d43dc0f` — streamline eligibility checks
- `5cd246936` — fix conditional job execution

---

### 22. Responses API Streaming Normalization

**Status:** Active on `jp_dev`; not yet present on the current `prod` branch.

**What Changed:**

Open WebUI can configure an OpenAI-compatible connection with:

```text
api_type = responses
```

Before this fix, streaming requests through:

```text
POST /api/v1/chat/completions
```

could return raw OpenAI Responses API events such as:

```text
response.created
response.output_text.delta
response.completed
```

instead of the Chat Completions streaming contract expected by clients:

```text
chat.completion.chunk
```

This also affected:

```text
POST /api/v1/messages
```

because the Anthropic stream converter expects Chat Completions `choices[].delta` events. Raw Responses events were ignored, resulting in an Anthropic stream with lifecycle events but no content blocks.

**Fix:**

- Added Responses-SSE to Chat-Completions-SSE normalization.
- Upstream v0.11.1 removed the shared `stream_wrapper` `content_handler` parameter while the fork's Responses streaming call still required it. Restored the optional keyword hook while retaining the v0.11.1 positional calling contract, so Responses normalization remains active.
- Applied only to connections configured with `api_type == "responses"`.
- Standard Chat Completions providers continue using the existing stream handler.
- Preserves stable completion ID, model, and timestamp.
- Emits the assistant role exactly once.
- Converts text deltas to `delta.content`.
- Converts reasoning deltas to `delta.reasoning_content`.
- Converts function-call metadata and argument deltas to indexed `delta.tool_calls`.
- Normalizes usage:
  - `input_tokens` → `prompt_tokens`
  - `output_tokens` → `completion_tokens`
- Maps incomplete responses:
  - `max_output_tokens` → `finish_reason: "length"`
  - `content_filter` → `finish_reason: "content_filter"`
- Handles completed, incomplete, failed, upstream `[DONE]`, and EOF termination without duplicate terminal output.
- Emits exactly one final `[DONE]`.
- Allows the existing Anthropic converter to produce normal `content_block_start`, `content_block_delta`, and `content_block_stop` events.

**Files Modified:**

- `backend/open_webui/routers/openai.py`
- `backend/open_webui/utils/session_pool.py`
- `test/test_responses_stream_conversion.py`

**Commit:**

- [`87f270a73`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/87f270a733bd49389cf74c018786a8b55cffcc39) — fix: normalize Responses API streaming output

**Validation Note:**

Focused regression tests were added for:

- fragmented and CRLF SSE
- text and reasoning
- empty completions
- normalized usage
- incomplete responses
- multiple interleaved tool calls
- duplicate terminal suppression
- Anthropic content-block conversion
- the `session_pool.stream_wrapper` compatibility boundary: keyword `content_handler`, handler precedence over `passthrough`, positional passthrough compatibility, and early-close response cleanup

Focused validation ran all 12 Responses streaming tests successfully, with 27 focused aggregate tests passing. The covered behavior includes fragmented and CRLF SSE, text and reasoning deltas, empty completions, usage normalization, incomplete responses, interleaved tool calls, duplicate-terminal suppression, Anthropic content-block conversion, and `session_pool.stream_wrapper` compatibility.

---

### 23. Streaming Terminal File Uploads

The terminal client can upload files through a bounded streaming endpoint, avoiding the need to buffer an entire file in memory before it is sent to Open WebUI.

- **Endpoint:** `POST /api/v1/terminals/{server_id}/files/upload-stream`. The router also accepts the chat-scoped form `POST /api/v1/terminals/{server_id}/chats/{chat_id}/files/upload-stream`. (An earlier version of this section wrongly documented `/api/v1/files/upload-stream`; no such native route exists.)
- **Transport:** the body is a raw byte stream, not multipart form data. The terminal extension proxy (`ext/terminal_upload_proxy.py`) forwards the raw bytes to the terminal server; `curl -F` is not valid for it.
- **Controls:**
  - `OPEN_WEBUI_TERMINAL_UPLOAD_MAX_BYTES` limits the accepted upload size (default 4 GiB).
  - `OPEN_WEBUI_TERMINAL_UPLOAD_TIMEOUT_SECONDS` limits the total upload time (default 3600 s).
- **Behavior:** Requests that exceed either limit are rejected. This writes into the terminal workspace; it is distinct from the normal platform file upload (`POST /api/v1/files/`), which stores files in Open WebUI and runs file processing. The normal platform `/files/` route is confirmed in `src/lib/apis/files/index.ts` (`POST`).

```bash
curl -X POST "http://localhost:8080/api/v1/terminals/<server_id>/files/upload-stream?directory=<dir>&filename=<name>" \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/octet-stream" \
  --data-binary @/path/to/file
```

- **Commit:** [`8879a39a9`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/8879a39a9)

---

### 24. Administrator Memory-Index Rebuild

**Status:** Retired in the 0.14.0 integration (user decision). Upstream's background **Reindex Vectors** (Admin Settings > Documents) rebuilds memories, knowledge and uploads. The endpoint, router and tests below were removed; the text is historical.

Administrators can rebuild the vector-memory collections for all users without deleting the SQL-backed memory records.

- **Endpoint:** `POST /api/v1/memories/reset/all`
- **Authorization:** Administrator access is required.
- **Behavior:** The operation rebuilds each user's memory vector collection from the persisted SQL memory rows. It does not delete persisted memories.

```bash
curl -X POST "http://localhost:8080/api/v1/memories/reset/all" \
  -H "Authorization: Bearer <admin-token>"
```

- **Commit:** [`57b86fb77`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/57b86fb77)
- **Focused validation:** 9 tests passed.

**Files Modified:**

- `backend/open_webui/ext/memory_admin_router.py`
- `backend/open_webui/main.py` (narrow registration)
- `backend/open_webui/ext/test_memory_admin_router.py`

---

### 25. Terminal Context Authorization

**Status:** Active fork behavior; required to safely integrate upstream 0.11.1 chat-scoped terminal contexts.

**What Changed:**

- Saved-chat terminal context selection is limited to the chat owner or an administrator for HTTP `X-Session-Id` and WebSocket authentication-message `chat_id` inputs.
- Shared-chat access and folder read access are insufficient to select a saved chat as a terminal context.
- Administrators are permitted only when `ENABLE_ADMIN_CHAT_ACCESS` applies or the chat is an internal-chat exception.
- Unauthorized saved-chat context IDs fail closed: HTTP returns `403`; WebSocket authentication closes with `4003`.
- Default and automation contexts remain unchanged.

This authorization boundary complements the terminal gateway controls in item 11 without changing its request-forwarding behavior.

**Deliberate deviation from upstream (since 0.13.4):** upstream 0.13.4 lets anyone who can reply to a chat shared with "Allow replies" use that chat's terminal (#34103). The fork does not. In `find_terminal_connection` (`backend/open_webui/utils/terminals.py`), a saved chat the caller can access but does not own is used only when `authorized_terminal_chat_context` allows it (owner, or admin with `ENABLE_ADMIN_CHAT_ACCESS`/internal chat). Otherwise the request takes upstream's "chat not accessible" branch: `403 Chat access denied`, unless the caller has write access to the terminal connection. Write access is upstream's separate terminal-manager right, and it reaches the owner's instance. Upstream's policy/context headers no longer exist; this check now covers HTTP proxying, WebSockets (handshake and the 10-second recheck), model tool calls and terminal file reads, because all of them go through `find_terminal_connection`. The fork also refuses ambiguous non-template terminal IDs (`409`).

**Files Modified:**

- `backend/open_webui/ext/terminal_context_authorization.py`
- `backend/open_webui/utils/terminals.py`
- `backend/open_webui/routers/terminals.py`
- `backend/open_webui/ext/test_terminal_context_authorization.py`
- `backend/open_webui/ext/test_terminal_json_resolution.py`

---

### 26. Native Sub-Agent Conversation Viewer

**v0.13.0 candidate adaptation:** upstream replaced `ChatControls.svelte` with `ChatTabs.svelte`. The viewer is now a `subagents` tab kind in ChatTabs (+ menu, auto-opened by a companion row click); `SubAgentTabButton.svelte` was removed. References to `ChatControls` below are historical.

**Status:** Committed in the local checkout against Open WebUI 0.11.4; deployment and live-browser behavior are not verified.

**Commits:**

- [`1e381f7d6`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/1e381f7d6ff4fc7720d37e3daba5c9001b592d19) — feat: enhance sub-agent viewer with live catalog updates and keyboard navigation
- [`e580903ff`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/e580903ff18ccdb1a76a7a15c19b2613495d47d6) — feat: Implement Sub-Agent Catalog with new API and UI enhancements
- [`5c8fd0e83`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/5c8fd0e83dc926363a4a369262b61fb232e698c0) — feat: sub-agent viewer functionality and testing

**What Changed:**

- The **Sub-agents** tab is a permanent tab in the existing `ChatControls` panel (the resized desktop sidebar, or the mobile `Drawer`) whenever the mounted active chat matches the signed-in user and parent, including a new chat with no sub-agents yet (it then shows an empty state). Hydration never opens the sidebar. Clicking a persisted child-chat row from the companion Sub Agent tool opens the tab and selects that child. The tab replaces the earlier modal/multi-pane grid (up to eight panes), which is obsolete.
- The tab shows ONE compact, read-only conversation at a time. The child selector is the house `common/Select` dropdown (with a screen-reader label) rather than a native `<select>`; it switches between catalogued children, and each selection has **Open full chat** and Refresh controls. The viewer is read-only (`readOnly`).
- A row click both opens the tab and selects that child. Merging a `subagent:chats` catalog alone never opens the sidebar or changes the selection of an already-selected child. Opening clears the special artifacts, embeds, and call-overlay panels and shows controls.
- Uses the existing `Messages` renderer with read-only/compact-preview settings rather than nested full application iframes. The viewer does not mutate the global active-chat store (it only reads it) or expose generation/editing controls.
- Catalog state is a module-level store scoped to the active parent chat and signed-in user. It is reset on parent navigation, user change, and logout, and stale response callbacks from an earlier scope are rejected even when returning to the same parent. It survives activity-embed cleanup.
- **Historical availability (catalog hydration).** For a saved parent with a canonical UUID, the catalog is hydrated once per scope from the new native authenticated extension API (`GET /api/v1/ext/subagent-chats/{parent_id}`, below), so children remain available after a page reload or later session. The viewer shows loading, empty, and error states; the error state offers a **Retry catalog** action. The request is aborted, and its result discarded as stale, on parent change, user change, or teardown. A hydrated result never bumps `openRevision`, so it cannot open the sidebar. The server response is authoritative: children deleted since the last refresh drop out of the catalog, and the current selection is preserved only while it remains in the refreshed catalog (otherwise it falls back to the first returned child). Only live registrations received while that request was in flight are merged over the response, so a spawn racing the request is not lost. Hydrated historical results are unlimited (all returned children are merged); live `subagent:chats` snapshots keep their existing 64-chat batch bound unchanged.
- While the tab is visible, the selected running child refreshes through the authenticated chat API at most once per second, with no overlapping requests; a selection change queues behind an in-flight request. The existing API overlays active response-stream content. Socket events and reconnects request refreshes; terminal children stop routine polling after one final reconciliation. Hiding the tab or closing the panel stops tracking without stopping delegation.
- Preserves scrollback and follows new output only when the reader is already near the bottom. Late responses for an unmounted, hidden, or superseded selection are ignored.
- The terminal-activation auto-switch to Files now fires once per newly activated terminal rather than on every update, so it no longer steals a user-chosen tab (including Sub-agents).

**Live Catalog Socket Event and Reconciling Refresh (frontend):**

- The companion tool emits a parent-chat socket event, independent of the dashboard iframe, `{type: "subagent:catalog", data: {chats: [{chatId, title}]}}` (canonical child ID and display title), once per child after the child chat is persisted and before the foreground/background handler starts. The tool supplies no routing or authentication data. This is a separate path from the dashboard iframe `subagent:chats` snapshot bridge, which is unchanged; the dashboard worker/iframe is not involved, so the catalog survives activity-embed cleanup.
- The consumer lives in `trackSubAgentScope` in `subAgentViewer.ts` (extension-owned, mounted by the existing `ChatControls` tracker; no new upstream hook). It subscribes to the existing `socket` store `events` channel and accepts an event only while the mounted scope owner is current and the event `chat_id` equals the active parent chat, signed in. The payload is validated as a bounded (at most 64) catalog or a single chat with canonical UUIDs and bounded titles; invalid payloads are ignored.
- A matching event merges the child into the catalog for the active parent, preserving any current selection (the first selection defaults to the first child). It does not bump `openRevision`, so it never opens the sidebar and needs no page reload; a new background child appears in the tab as it is spawned.
- Reconnect or socket replacement: the consumer re-registers `events`/`connect` listeners on the new socket and, after a `connect` or a replaced socket, requests one reconciling refresh through the catalog API (`refreshSubAgentCatalog(true)`) to recover spawns missed while disconnected. At most one such refresh is queued behind an in-flight request (no overlapping requests). A refresh over an already-ready catalog is quiet: no loading spinner and no error flash.
- Live registrations (socket events and bridge snapshots) seen during an in-flight refresh override that response, so the authoritative-server rule above cannot drop a child that was just spawned. Scope change, user change, or teardown aborts the request and clears the queued refresh and live-registration set; socket listeners are removed on cleanup.
**Live-Child Stream Tracking (backend):**

- `chat_completion` (`backend/open_webui/main.py`) now has a single `create_task(redis, process, id=chat_id, task_id=metadata['task_id'])` registration site for every fan-out model. Internal (`request.state.internal`) calls then `await` the returned task internally and collect its result; external calls append the task ID and detach as before. The metadata task UUID is therefore registered under the child chat, so response-stream snapshots are exposed through the authenticated chat API while the child runs. The internal `results` and external `task_ids: []` response shapes are unchanged.
- `backend/open_webui/tasks.py` `create_task` gates the coroutine body behind a registration event (unchanged by this update): it starts only after the Redis registration (`redis_save_task`) succeeds, so the body cannot run before the task is saved. If registration fails or is cancelled, the task is cancelled, the never-started coroutine is closed (no "never awaited" warning), local state is cleaned, and the original exception propagates. There is no "started" flag: the done callback unconditionally closes the coroutine, which is a no-op once it has finished and also covers a task cancelled before its first step.
- `cleanup_task` now removes the local `tasks`, `response_streams`, and `item_tasks` entries first, then performs Redis cleanup inside a `try/except`; Redis errors are logged with `log.exception` rather than raised, so local state is always released. This prevents a failed registration from leaving a coordinator waiting on a caller decision (deadlock) or the built-in foreground reservation from being released twice.

**Sub-Agent Catalog Endpoint (backend, new):**

- `GET /api/v1/ext/subagent-chats/{parent_id}` (`backend/open_webui/ext/subagent_chats_router.py`, `get_verified_user`) returns summaries only: `[{chatId, title}]` ordered oldest first. No transcript, message, or model data is read; titles are trimmed and capped at 200 UTF-16 code units (matching the frontend's JS `title.length` check) without splitting a character, so non-BMP emoji titles cannot make the frontend reject the whole catalog (default `New Chat`).
- The parent ID must be a canonical UUID and the parent chat must be owned by the requesting user; otherwise (missing, foreign, malformed, or shared) the response is a uniform 404. Child rows must also belong to the user and have strict `meta.internal === true`, `meta.type === 'subagent'`, `meta.source === 'ai_team_delegate'`, and `meta.parent_chat_id` equal to the parent; returned IDs are canonical UUIDs.
- Native built-in sub-agent chats lack `meta.source` and are intentionally NOT shown, and legacy chats lacking the marker are excluded.
- The `internal` filter is a strict JSON-boolean-true test, not a text-to-boolean cast (which would also accept values such as the strings `"true"`/`"yes"`/`1`): SQLite uses `json_type(meta, '$.internal') = 'true'`; PostgreSQL requires `json_typeof(meta -> 'internal') = 'boolean'` and the text value `true` (the column is `json`, not `jsonb`). Numeric and string values (for example `"true"`, `1`) are not matched. The `source`, `type`, and owner predicates and the response shape are unchanged. An unsupported dialect raises `NotImplementedError` rather than silently using a lenient cast.
- Performance/dialect note: the JSON `meta` filter runs over the requesting user's own chats using the existing per-user indexed base query; no migrations or new indices were added. A large per-user history scan is a known potential cost; it was not measured or optimized here. SQL generation was compile-checked for PostgreSQL but not run against a live PostgreSQL database.

**Tool-to-Frontend Contract and Access Checks:**

- Requires the companion `sobe-ai-tools/Tools/Sub Agent` tool v1.2.1 (its dev/prod manifests align), which emits the parent `subagent:catalog` socket event described above in addition to the unchanged iframe bridge. An older tool still works through the iframe bridge and historical hydration but gives no live catalog without reload. Deploy by rebuilding the Open WebUI frontend and backend together; the sidebar tab and socket consumer need the frontend, live-child snapshots and the strict catalog filter need the backend change.
- Dashboard snapshots send `{type: 'subagent:chats', chats: [{chatId, title}]}`. The host acknowledges accepted catalogs with `{type: 'subagent:viewer-ready'}`; a plain row click then sends `{type: 'subagent:open-chat', chatId, title}`.
- `FullHeightIframe.svelte` exposes a generic `onEmbedMessage(data, source)` callback, invoked only after the message's `source` exactly equals its iframe `contentWindow`. It contains no feature acknowledgement or sub-agent strings. `createSubAgentBridge` (in `subAgentViewer.ts`) validates the payload and parent-chat/user/read-only scope, then sends the `subagent:viewer-ready` readiness message to the supplied `source` via `source.postMessage`. The bridge message schema is unchanged. The viewer validates canonical UUIDs, bounded titles/catalogs, and fetched chat identity before rendering.
- Fetched chats must belong to the signed-in user and have `meta.internal === true`, `meta.type === 'subagent'`, `meta.source === 'ai_team_delegate'`, and `meta.parent_chat_id` matching the invoking parent chat.
- Credentials remain at the native authenticated chat API boundary; tokens and transcripts are not transferred through iframe messages.
- No iframe **Allow Same Origin** setting is required. Without the companion frontend, rows retain normal `/c/<uuid>` new-tab links; modified clicks retain native link behavior.

**Files Modified / Added:**

- `src/lib/components/common/FullHeightIframe.svelte` — narrow upstream edit: generic `onEmbedMessage(data, source)` hook called after exact source equality; the feature-specific readiness acknowledgement was removed from this file.
- `src/lib/components/chat/Messages/ResponseMessage.svelte` — narrow upstream edit: builds the scoped bridge handler with `createSubAgentBridge` and passes it as `onEmbedMessage`; no longer mounts the viewer.
- `src/lib/components/chat/ChatControls.svelte` — narrow upstream edit: the tab is now permanent for the mounted active chat/user/parent (no longer requires a non-empty catalog); the tab button is now the extension-owned `SubAgentTabButton` at both the desktop sidebar and mobile `Drawer` sites, plus the necessary local lifecycle/scope tracking, tab/open handling (precedence over artifacts/embeds/call overlay), and terminal-tab activation fix. These must stay in this file because they depend on its local tab state and `showControls` lifecycle.
- `src/lib/ext/SubAgentTabButton.svelte` (new, extension-owned) — the Sub-agents tab button, replacing the duplicated tab markup in both `ChatControls` layouts.
- `src/lib/components/chat/SubAgentChatViewer.svelte` — single compact read-only conversation, house `common/Select` child selector, loading/empty/error-retry states, and refresh lifecycle (existing feature viewer; kept in place, not moved).
- `src/lib/components/chat/subAgentViewer.ts` — scoped catalog store, one-time historical hydration (abort/stale handling), authoritative-server refresh with in-flight live-registration precedence, the `subagent:catalog` socket consumer with reconnect/socket-replacement reconciling refresh, `createSubAgentBridge`, payload validation, catalog merging (historical results unlimited; live snapshots keep their 64-chat batch bound), and child-chat provenance checks (existing feature helper; kept in place, not moved).
- `src/lib/ext/subagent-chats-api.ts` (new, extension-owned) - authenticated `GET` client for the catalog endpoint, with `AbortSignal` support.
- `backend/open_webui/ext/subagent_chats_router.py` (new, extension-owned) - the owner-only catalog router, including the strict per-dialect JSON-boolean `internal` filter.
- `backend/open_webui/ext/test_subagent_chats_router.py` (new) - SQLite-backed router tests (including non-boolean `internal` values) plus a dialect SQL-compile check.
- `src/lib/components/chat/SubAgentChatViewer.test.ts` and `src/lib/components/chat/subAgentViewer.test.ts` — controller, sidebar, scope/stale-callback, bridge, provenance, catalog, and compile checks (the compile check now includes `SubAgentTabButton.svelte`).
- `backend/open_webui/main.py` — router registration (the import plus one `include_router` line at `/api/v1/ext/subagent-chats`) and the single task registration site; internal fan-out awaits the registered child task, external fan-out detaches and returns `task_ids`.
- `backend/open_webui/tasks.py` — registration-gated `create_task` (unconditional coroutine close in the done callback) and `cleanup_task` that releases local state before Redis cleanup and logs Redis errors.

Upstream-file edits are limited to what cannot live in a new file: the iframe hook, the `ResponseMessage` bridge hookup, the `ChatControls` invocations and local tab/lifecycle state, and the backend registration/cleanup fixes. Feature logic stays in the new or existing feature-owned files, and no speculative wrappers were added.
- `backend/open_webui/utils/subagents.py` — the built-in delegate's narrow registration handler restores foreground/background capacity exactly once on registration failure or cancellation; cancellation is re-raised, while ordinary exceptions still return `Error: ...`. Successful body cleanup is unchanged.
- `test/test_internal_response_stream_tracking.py` (new) — task registration, cancellation, cleanup, and reservation regression tests.

**Validation:**

- Frontend: 77 focused Vitest tests passed: 33 catalog-helper (`subAgentViewer.test.ts`), 15 `SubAgentChatViewer.test.ts`, and 29 `select-keyboard.test.ts` (27 handler-double tests plus 2 client/SSR compilation tests of `Select.svelte`).
- Backend: 39 tests passed before the final keyboard-only repair, which touched no backend code: 9 SQLite-backed `backend/open_webui/ext/test_subagent_chats_router.py`, 21 `test/test_internal_response_stream_tracking.py`, and 9 memory-admin. The PostgreSQL filter was checked by SQL compilation only, not against a live database. Combined command: `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/Scripts/python.exe -m pytest -q -p pytest_asyncio.plugin -p no:cacheprovider -o asyncio_default_fixture_loop_scope=function backend/open_webui/ext/test_subagent_chats_router.py test/test_internal_response_stream_tracking.py backend/open_webui/ext/test_memory_admin_router.py`. Plugin autoload is disabled because installed OpenTelemetry emits a deprecation during import; known dependency deprecation warnings are not suppressed and this is not a warning-clean claim. The fake-Redis fixture omits Redis's type-only import rather than suppressing warnings.
- Companion tool: 55 tests passed, Wizard validation reported 0 issues, and the source, README, and dev/prod manifests align at version 1.2.1.
- `git diff --check` and `git diff --cached --check` were clean.
- Reviewed: the strict JSON-boolean `internal` filter and the catalog refresh/live-registration repairs. The final trigger/focus-out ordering fix for the shared Select is covered by a handler-double regression test, not verified in a live browser.
- Not performed: no live browser, server, Redis, PostgreSQL, deployment, or multi-worker run; no full frontend build (skipped because it needs network access for Pyodide); checkout-wide `svelte-check` skipped because of roughly 7,000 existing type errors. This is not a clean full-check or browser-validation claim.

**Upstream Sync Checks:**

Revalidate the `subagent_chats_router` registration in `main.py` (exactly once), its `meta` JSON filters on the supported database dialects, the permanent tab condition in `ChatControls`, iframe source-scoping and the generic `onEmbedMessage(data, source)` hook, the `ResponseMessage` bridge hookup, and the `ChatControls` `SubAgentTabButton` invocations; `Messages` read-only/compact-preview behavior; the `ChatControls` Sub-agents tab (desktop sidebar and mobile `Drawer`), including open precedence over artifacts/embeds/call overlay and the terminal-tab activation behavior; scope reset on parent/user/logout; the child metadata contract; chat API stream overlays and socket event shapes; and, in `main.py`/`tasks.py`, internal-task registration under the child chat, registration-gated start, cancel/failure coroutine closing, and local cleanup despite Redis errors, after upstream merges.

---

### 27. Shared Select Keyboard Accessibility

**Status:** Committed in the local checkout against Open WebUI 0.11.4; deployment and live-browser behavior are not verified. Actual browser behavior is untested.

**Commits:**

- [`1e381f7d6`](https://github.com/I-C-Thomasson-Associates/open-webui/commit/1e381f7d6ff4fc7720d37e3daba5c9001b592d19) — feat: enhance sub-agent viewer with live catalog updates and keyboard navigation

**What Changed:**

- The shared `common/Select.svelte` dropdown is now keyboard-operable everywhere it is used (for example the Sub-agents child selector in item 26). Behavior is implemented in the new extension-owned `src/lib/ext/select-keyboard.ts`; `Select.svelte` has only narrow integration hooks. No `Drawer.svelte` edit and no per-caller edits were needed.
- **Opening and initial focus.** Opening focuses the selected option, else the first option, for the default menu. For slotted (custom) content, which is exposed as a `dialog`, initial focus goes to the first enabled search/text control, falling back to the selected or first option, then the content container.
- **Navigation.** ArrowDown/ArrowUp (wrapping), Home, and End move among enabled options; Enter and Space activate through the native button behavior. ArrowUp/ArrowDown on the trigger opens the menu; typing, caret movement, and activation inside a custom search input are left to that input.
- **Tab.** In the default menu, Tab returns focus to the trigger and closes so that the browser then tabs onward from the trigger rather than from the portal at the end of `body`. In custom dialog content, Tab moves internally between its controls.
- **Focus-out.** The trigger and custom dialog content form one local focus boundary. Moving focus onto the trigger keeps the dropdown open until its click toggles closed, even if mouseup occurs after the focus-out timer. Keyboard focus leaving both trigger and content closes without restoring focus; internal search/button traversal remains native.
- **Escape.** Escape is consumed (`preventDefault` and `stopPropagation`) by the open trigger or content before it can reach an ancestor `Drawer`, closes only the select, and restores focus to the trigger. The window-level Escape handler was removed.
- **ARIA.** The trigger gains `aria-haspopup`, `aria-controls`, and an id; the content gets `role` (`menu` or `dialog`), id, and `aria-labelledby`; default items are `menuitemradio` with `aria-checked`. Item buttons use `tabindex=-1`.
- Outside clicks close without refocusing the trigger; focus is restored to the trigger on keyboard or selection close. Selection behavior and the public props/callbacks are otherwise unchanged.

**Files Modified / Added:**

- `src/lib/ext/select-keyboard.ts` (new, extension-owned) — the focus, navigation, Tab, focus-out, and Escape helpers.
- `src/lib/components/common/Select.svelte` — narrow upstream edit: imports the helpers, generates an id, replaces `toggleOpen`/window Escape handling with `open`-driven focus and close handling, and adds the ARIA attributes and keydown/focusout bindings. This must stay in this file because it depends on its local `open` state and portal.
- `src/lib/ext/select-keyboard.test.ts` (new) — 27 handler-double tests of the helper behavior, plus 2 client/SSR compilation tests of `Select.svelte` (29 tests total). Includes delayed trigger-click ordering and keyboard traversal from content through the trigger to an outside control.

**Validation:**

- 29 `select-keyboard.test.ts` tests passed (27 handler-double tests plus 2 client/SSR compilation tests of `Select.svelte`, zero compiler warnings), as part of the 77 frontend tests in item 26. Targeted TypeScript `--noEmit`, scoped Prettier, and `git diff --check` / `git diff --cached --check` were clean. The final trigger/focus-out ordering fix is covered by a regression test using handler doubles. There is no installed mounted-DOM harness in this checkout, so the component was never mounted and no real browser exercised focus, Tab order, or `Drawer` interaction. **Actual native browser behavior is untested; do not treat this as a browser test.**
- No live deployment, full frontend check, or build was performed. Checkout-wide `svelte-check` remains unusable because of existing type errors.

**Upstream Sync Checks:**

After upstream merges, revalidate that `Select.svelte` still delegates to `select-keyboard.ts` with the same `open`/portal lifecycle, that the upstream `Drawer` still has no competing Escape handling that runs before the select's capture handler, and that upstream has not added its own keyboard handling to `Select.svelte`.

---

### 28. Azure OpenAI Realtime and OpenRouter Turn-Based Voice Providers

**v0.12.2 candidate adaptation:** Azure Realtime transport/auth is now upstream-owned (`PROVIDER`, `AUTH_TYPE`, Microsoft Entra ID, input parameters); only OpenRouter transport remains fork-owned. Legacy `ENGINE` values migrate into the native provider schema without overriding explicit new settings. Provider UI/auth fields and partial-update key isolation are reconciled with upstream. Current checks and limits are in the v0.12.2 section above. The original implementation and validation notes below are historical, not the current transport contract.

**Original implementation status:** Uncommitted local changes; local validation only. **Not deployed, and no live provider pass was run** against OpenAI, Azure OpenAI or OpenRouter. The item 28 audit does not imply that all 28 items were validated; the 27-item preservation audit predates this item.

**What Changed:**

- New extension-owned `src/lib/ext/RealtimeProviderSettings.svelte` replaces the whole inline realtime credentials/model/voice/transcription block in `src/lib/components/admin/Settings/Audio.svelte`, bound to the existing `realtime` object. It adds a provider select (`openai`, `azure`, `openrouter`) stored as `ENGINE`, reusing the existing credential fields (`OPENAI_API_BASE_URL`, `OPENAI_API_KEY`, `MODEL`, `VOICE`, `TRANSCRIPTION_MODEL`) and the existing admin audio config (admin `get_audio_config`); no new public config. A backend factory registers the `ENGINE` config (env `AUDIO_REALTIME_ENGINE`) through extension-owned modules with narrow hooks in core files.
- A missing or unknown `ENGINE` displays and saves as `openai`, preserving old responses. Rendering and loading never reset saved values; only an explicit user change of the provider clears `OPENAI_API_KEY` (always, to prevent cross-provider key leakage) and sets base URL, model, voice and transcription model to that provider's defaults.
- Call mode is `Standard` or `Realtime / turn-based`; the stored boolean is unchanged.
- **Azure:** GA Azure OpenAI Realtime with an API key (not Microsoft Entra, not the preview API). Base URL placeholder `https://resource.openai.azure.com/openai/v1`; the model field is the deployment name and must be a supported GA realtime model. Example defaults: `gpt-realtime`, voice `alloy`, transcription `whisper-1` (where available).
- **OpenRouter (turn-based):** base `https://openrouter.ai/api/v1`; examples `openai/gpt-4o-audio-preview` (audio output model), voice `alloy`, `google/gemini-2.5-flash` (input audio chat model). Examples are not enforced and do not claim availability. Flow is speech-to-text, then the selected chat model, then spoken audio; latency is higher, the full response is buffered and must be WAV (24 kHz mono PCM16), playback is not a native stream, there are no avatar gestures and no exact native barge-in. Voice calls still use authenticated chat delegation and tool approval is unchanged. The Realtime prompt template is ignored because every request uses the selected chat model.

**Files Modified / Added:**

- `src/lib/ext/RealtimeProviderSettings.svelte` (new), `src/lib/components/admin/Settings/Audio.svelte` (narrow integration), `src/lib/ext/RealtimeProviderSettings.test.ts` (new).
- `backend/open_webui/ext/realtime_provider_config.py`, `backend/open_webui/ext/realtime_providers.py`, `backend/open_webui/ext/realtime_openrouter.py` (new); `backend/open_webui/ext/test_realtime_providers.py`, `backend/open_webui/ext/test_realtime_openrouter.py` (new tests).
- Narrow hooks: `backend/open_webui/config.py`, `backend/open_webui/routers/audio/__init__.py`, `backend/open_webui/routers/audio/realtime.py`.

**Validation:**

- **Backend:** combined final run of 51 backend tests passed (Windows `.venv`, Python 3.11.9, isolated `STATIC_DIR`/`DATA_DIR`; no SQL database or live service).
- **Frontend:** 140 Vitest tests passed across 8 files, including the 7 provider-setting tests, using Node 22.23.3. This supersedes the earlier 7-test run on Node 24 only.
- **Build:** production Vite build passed on Node 22 with an 8 GB heap; no `fetch-pyodide` step was run. Two Svelte components compiled successfully.
- **Static checks:** Ruff passed on the 3 production extension files; `git diff --check` passed.
- **Independent review:** 2 edge cases (mute/clear terminal gate, and Unicode JSON long-result repair) were repaired and tested; the follow-up review had no findings.
- **Limits enforced by the backend:** max 128 turns and max 128 responses (separate counts); up to 100000 decoded answer characters accepted (serialization bound 1200256 bytes), and any answer over 8000 characters is replaced by a notice in the read chat, with no spoken-truncation claim; WAV must be 24 kHz mono PCM16, max 8 MiB, in the provider format with no resampling.
- **Not run:** mounted-DOM or browser tests, authenticated WebSocket tests, and live Azure/OpenAI/OpenRouter provider calls. Full `svelte-check` was not repeated; the known preexisting 6096-error count is a historical caveat, not a new count.
- Status is unchanged: uncommitted local changes, not deployed, and not provider-verified, using the existing architecture paths.

---

### 29. Terminal Schema Cold-Start Budget

**Status:** Local fix; not deployed or live-validated.

- Policy-backed (and, since 0.13.4, Terminals template, `template_id`) terminal OpenAPI discovery gets a finite minimum 60-second budget; template schemas are fetched per turn with `safe_fetch_openapi` instead of the shared cache; larger valid configured budgets are preserved. Direct terminals and generic tool servers retain their configured discovery timeout.
- The policy lives in `backend/open_webui/ext/terminal_discovery_cache.py`. The existing discovery hook in `backend/open_webui/utils/tools.py` uses the same budget for schema fetching, optional-prompt deadline, and coordinated cache discovery.
- Existing fingerprinted per-terminal caching, single-flight coordination, backoff, saved authentication, and configuration/access checks are unchanged. No aggregate-cache retry or runtime/orchestrator change was added.
- Validation: 90 focused discovery-cache/tools tests passed in an isolated import-safe layout with system Python 3.13.14; `git diff --check` passed. This is not a full-backend, live Redis, or cold-node acceptance test.
- Risk: an unavailable policy schema can now delay a chat for roughly 60 seconds before existing failure handling applies. Cold-node provisioning longer than that remains outside this budget.

---

### 30. Chat Exception Diagnostics and Empty-Error Fallback

**Status:** Verified in DEV on October 19, 2026; no PROD deployment claim.

- The chat exception handler logs the original traceback with chat/model IDs instead of losing the exception type behind an empty `str(e)`.
- Empty exception details become `Chat processing failed (<exception type>).` through the existing saved-message/socket error path; nonempty details remain unchanged.
- No retries or changes to cancellation handling were added.
- **File modified:** `backend/open_webui/main.py` (two added lines).
- **Validation:** syntax and four focused handler checks passed. After the user's DEV redeployment, a manual chat failure produced a traceback identifying a timeout in the terminal `/skills` listing. The earlier 3 AM automation's original exception remains unproven because its traceback was not recorded.

---

### 31. Best-Effort Terminal Skill Listing

**Status:** Local fix; deployment and live fail-open behavior not verified.

- During chat preparation, exceptions from the terminal `/skills` listing are logged as a warning with the exception type, and the chat continues without terminal skills from that listing.
- The existing discovery timeout (10 seconds in the investigated DEV deployment) is unchanged; a failed lookup can still briefly delay the chat.
- This applies only to listing terminal skills. Explicit skill-content reads, terminal schema discovery, and actual terminal tool failures retain their existing handling; this is not a guarantee that all terminal outages allow chat completion.
- Cancellation propagates; no retry, authentication, or permission changes were added.
- **File modified:** `backend/open_webui/utils/middleware.py` (localized `try/except` around the listing).
- **Validation:** syntax and six focused async checks passed, covering successful listing, timeout/connection failures, explicitly selected terminal skills, no-terminal bypass, and cancellation propagation. These were extracted-block checks, not full-backend or live-provider tests; `git diff --check` passed.

---

### 32. ACC Model Viewer Tab

**Status:** Local changes, not committed or deployed. Not tested in a live browser.

**What it does:**

- Shows one ACC Docs model, or up to 5 overlaid (for example architecture plus plumbing), in a **Model viewer** tab beside the chat, using Autodesk's APS Viewer v7 (loaded from `developer.api.autodesk.com`, pinned to `7.*`).
- The tab opens when the companion `sobe-forma-service` tool `viewer_model_open` returns. The AI drives the view with `viewer_model_control` (isolate, hide, show all, select, fit, color, clear colors, reset; objects by `db_ids` or property search). This changes only what the user sees, not the model in ACC.
- **No token in chat history.** Tool results and saved tab state carry identifiers only (tool server ID, project ID, version IDs, region, name). The tab asks `POST /api/v1/ext/model-viewer/token` for a token, which keeps it only in memory (the viewer's token callback).

**Token path:**

- `ext/model_viewer.py` (`get_verified_user`) finds the OpenAPI tool server by ID, checks `has_connection_access`, and calls its hidden `POST /viewer/token` with the same headers as a tool call (`build_tool_server_headers`: connection key, custom headers, user-info forwarding). No redirects; 256 KiB response cap; `Cache-Control: no-store`. Unknown or forbidden servers get 404.
- `sobe-forma-service` re-checks the user's access to that version and that it has a finished viewable, then returns a one-hour `viewables:read` token made by refreshing with a narrowed scope. Live-checked in DEV (November 21, 2026): the narrowed refresh returns a `viewables:read`-only access token, and the rotated refresh token still grants the full scope.

**Events:** `model_viewer_event` (in `ext/model_viewer.py`) runs next to `terminal_event_handler` at its three tool-result sites in `middleware.py`. It only reacts to OpenAPI tool-server results (`server:<id>` / `server:openapi:<id>`) whose `data` has `model_viewer` or `model_viewer_command`, and emits `model_viewer:open` or `model_viewer:command`. `Chat.svelte` validates them (`parseModelViewerRef` / `parseModelViewerCommand`) and opens the tab (`Tabs.openModelViewer`, split beside the chat, one tab per set of versions) or forwards the command to open viewer tabs. Tabs keep the last 20 commands and apply, in order, every one sent after the tab opened, including those that arrive while the model is still loading. The viewer's own token callback reuses the token the tab just fetched until a minute before it expires, so opening a model costs one Autodesk refresh.

**Folder chats and recent models:** folder chats are embedded `Chat`s without `Tabs`, so `Chat.svelte` calls `requestModelViewer(ref, $chatId)` (the `modelViewerRequest` store in `modelViewer.ts`) and the page's `Tabs` consumes it, opening the viewer in a split beside the requesting chat tab (`chatTabIdFor`). The + menu **Model viewer** submenu (`ModelViewerMenu.svelte`) lists the last 10 models that loaded successfully, kept in localStorage (`model-viewer-recent`, identifiers only).

**Files:**

- New: `backend/open_webui/ext/model_viewer.py`, `backend/open_webui/ext/test_model_viewer.py`, `src/lib/ext/modelViewer.ts`, `src/lib/ext/ModelViewer.svelte`, `src/lib/ext/ModelViewerMenu.svelte`, `src/lib/ext/modelViewer.test.ts`.
- Narrow edits: `backend/open_webui/models/chat_views.py` (`model-viewer` kind, strict `ModelViewerRef`), `src/lib/stores/chatViewStates.ts` (serialize `modelViewer`), `backend/open_webui/main.py` (router at `/api/v1/ext/model-viewer`), `backend/open_webui/utils/middleware.py` (import plus three one-line calls), `src/lib/components/chat/Tabs/tabs.ts` (`model-viewer` kind, `modelViewer` ref), `src/lib/components/chat/Tabs.svelte` (imports, icon, `openModelViewer` with `besideId`, request consumer, + menu item, render branch), `src/lib/components/chat/Chat.svelte` (`model_viewer:*` event branch, `requestModelViewer`).

**Requirements:** the Forma tool server connection (Admin > Settings > Integrations) must forward the user identity the service trusts, as it already does for tool calls; the service's `APS_SCOPES` must include `viewables:read`. No Content-Security-Policy is set by OWUI or the DEV infrastructure today; if one is added it must allow `developer.api.autodesk.com`, `cdn.derivative.autodesk.com` and their WebSocket/worker use.

**Overlays:** each extra model loads with `keepCurrentModels`, `applyRefPoint` (Revit shared coordinates), `applyScaling: 'm'` and the first model's `globalOffset`, using each document's 3D view. Commands take an optional `version_id`: it scopes search and says which model `db_ids` belong to; without it search covers all models and `db_ids` go to the first. Isolate uses `setAggregateIsolation` (models without matches are hidden), select `setAggregateSelection`; fitting several models uses the viewer's internal `impl.fitToView` (no public multi-model fit in v7). Model viewer tabs are saved with the chat layout (identifiers only), so they reopen with the chat; this needs the `model-viewer` tab kind and `modelViewer` ref in `models/chat_views.py` and `modelViewer` in `serializeChatView` (`stores/chatViewStates.ts`). Without them every layout save failed with "Layout changes not saved" while a viewer tab was open.

**Validation:** 23 backend tests (`ext/test_model_viewer.py`) and 8 Vitest tests passed; full Vitest **152 passed / 10 files**; `test` + `ext` backend run in the WSL overlay venv: 303 passed, 12 failed, the same 12 as the unmodified checkout (old overlay dependencies). Tabs/Chat/ModelViewer compile with the same warning counts as before.

**Not done:** live browser check (overlay alignment of real models in particular), models without shared coordinates (they land wherever their own origin puts them), viewer state sent back to the AI (for example the user's selection), section planes, choosing a non-default view (the tab loads the default 3D/2D geometry), Forma Site Design proposals (those use the Forma bridge).

**Upstream Sync Checks:** the three `model_viewer_event` calls still sit beside `terminal_event_handler`; tool-server `tool_id` format and `build_tool_server_headers` signature unchanged; `Tabs.svelte` `openPanel`/`selectTab` and the render chain still accept extra tab kinds; Chat event branch still reached for the active chat.

---

### 33. Outlet Filters Can Remove Data From Saved Chats

**Status:** Local changes, not committed or deployed. Not tested in a live browser.

**Why:** the `sobe-ai-tools` filters Secret Redaction and Tool Screenshot Cleanup rewrite the finished turn in `outlet`. Upstream kept the pre-filter text in `originalContent` (backend and frontend), which would store each secret beside its `[REDACTED]` version. The frontend also ignored outlet changes that touched only `output`, so deleted screenshots stayed in the open chat and a later full-chat save could write their links back.

**Changes:** logic lives in fork-owned files; upstream files only import and call it.

- `backend/open_webui/ext/outlet_message_sync.py` `outlet_message_update` (+ `test_outlet_message_sync.py`): message update without `originalContent`. Called from `utils/middleware.py` `outlet_filter_handler` (1 import, 1 changed line).
- `src/lib/ext/outlet-sync.ts` `applyOutletMessage` (+ `outlet-sync.test.ts`): applies the message when `content` or `output` changed, without `originalContent`. Called from `src/lib/components/chat/Chat.svelte` `chat:outlet` branch (1 import, 2 changed lines).

Nothing in the codebase reads `originalContent` (only the edit/action paths write it), so no feature changes. Messages changed by outlet filters before this patch keep their old `originalContent`.

**Upstream Sync Checks:** `outlet_filter_handler` message update and the `chat:outlet` handler still have the same shape; nothing upstream started reading `originalContent`.

### 34. GPT-Live Voice Provider (Azure AI Foundry)

**Status:** Committed on `jp_dev`, not deployed. Tested offline, with an adapter-level run against Foundry `gpt-live-1` using recorded speech, and in a local browser call with a real microphone against Foundry `gpt-live-1`.

**Why:** GPT-Live uses a different API (`/openai/v1/live/sessions`, client delegation, continuous full-duplex audio) and does not work with the Realtime provider.

**Changes:** a new provider `azure_live` ("GPT-Live (Azure AI Foundry)"). Its adapter presents GPT-Live as the Realtime connection the core expects, like the OpenRouter adapter (item 28), so voice calls still go to the selected chat model with the usual approvals and history.

- `backend/open_webui/ext/realtime_azure_live.py` (+ `test_realtime_azure_live.py`): the adapter. It ends user turns at model actions, marks spoken replies by output audio level, turns each delegation into one `generate_chat_completion` call, returns chat results as context (answers over 8,000 characters are replaced by a "ready in chat" notice, as with OpenRouter), puts chat history in the session instructions at startup and appends later chat changes, and keeps GPT-Live's input timeline running with silence while muted. The module docstring lists the timing rules and limits.
- `backend/open_webui/ext/realtime_providers.py`: `connect_azure_live`, plus `EXT_PROVIDERS` and `NO_TRANSCRIPTION_PROVIDERS`. `realtime_provider_config.py`: provider name added.
- `backend/open_webui/routers/audio/realtime.py`: extension providers are dispatched from `EXT_PROVIDERS` instead of a hard-coded OpenRouter branch; GPT-Live needs no transcription model (2 changed blocks).
- `backend/open_webui/routers/audio/__init__.py`: `RealtimeConfigForm.TRANSCRIPTION_MODEL` drops `min_length=1` so GPT-Live settings (empty transcription model) can be saved; the call-time check still requires it for other providers.
- `src/lib/ext/RealtimeProviderSettings.svelte` (+ test): provider option, help text, defaults (`gpt-live-1`, `marin`; Foundry has no 1.1 yet), no transcription or Entra fields. `src/lib/apis/audio/index.ts`: provider type.
- `src/lib/utils/realtime.ts`: a finished transcript marked `interrupt: false` does not stop playback (1 changed line). GPT-Live handles barge-in itself; other providers never send the flag.

**Configuration:** provider GPT-Live, base URL `https://<resource>.cognitiveservices.azure.com/openai/v1`, the Foundry API key, the GPT-Live deployment name as the model, and a GPT-Live voice. API key only.

**Known limits:** no avatar gestures. Session instructions and voice are fixed once the call starts; a voice-setting change needs a new call. Turn boundaries come from transcripts that lag the words, so a reply the model starts over the user's sentence can split that sentence into two chat messages. Brief non-speech audio can create empty replies. Output is paced in real time with a 300 ms lead, so heavy network jitter can cause short gaps.

**Upstream Sync Checks:** the `CallProtocol` events and client commands the adapter emulates are unchanged; the router's extension-provider dispatch and transcription check are still in place; the `completed` handler in `realtime.ts` still checks `interrupt`.

---

### 35. Coding-Agent Session Cost

**Status:** Local changes, not committed or deployed. Not tested in a live browser.

**Why:** agent models (Pi, opencode and other harnesses run through a machine) skip filters, and their connectors saved token counts only, so a chat showed no cost.

**What it does:** each agent response's usage (the response's info tooltip, shown when the `chat.usage` control is visible) gains `session_cost` (the whole chat so far) and `currency`. Pi responses also get `turn_cost` and `context_percent`. The key is deliberately not `cost`: `utils/salasobrien_cost.py` `resolve_cost` treats `usage['cost']` as the analytics cost of record, and Salas O'Brien analytics for agent messages stay as before.

- **Pi:** `get_session_stats` RPC before and after the turn. Pi's total includes sub-agent tool usage and compaction.
- **ACP agents** (opencode, cursor, gemini, copilot and the rest of the `acp.run` providers): the latest `usage_update` `cost` (cumulative, includes child sessions). Agents that do not send it get no cost. opencode sends it only when it knows the model's context size.
- **Not wired:** Codex (reports tokens only) and Claude Code (`total_cost_usd` exists, but its scope across resumed processes is unverified).

**Changes:** logic lives in `backend/open_webui/ext/agent_cost.py` (+ `test_agent_cost.py`). Upstream files only import and call it:

- `backend/open_webui/utils/agents/pi.py`: 1 import, 2 lines (stats before the prompt, usage after settling).
- `backend/open_webui/utils/agents/acp.py`: 1 import, 4 lines (track `usage_update` cost, add it to usage after `session/prompt`).

Cost lookups never fail a turn: a missing command, timeout or exit leaves usage as before.

**Validation:** `ext/test_agent_cost.py` 7 passed (isolated `uvx` env); Ruff check and format clean on the new files, no new findings in the touched connectors. Local Pi `--mode rpc` answered `get_session_stats` with `cost` and `contextUsage.percent`.

**Upstream Sync Checks:** `pi.py` still uses the `request()` helper and the `while not settled` loop; `acp.py` still handles `session/update` in `handle()` and sets `output.usage` after `session/prompt`; the response tooltip still renders the whole `usage` object.

---

### 36. Pipelines Inlet Filter Skips Live MCP Clients and Tools

**Why:** system tasks (query generation, follow-ups, titles and the rest of `routers/system_model.py`) copy `request.state.metadata` into their payload, including the live connections in `metadata['mcp_clients']` and the tool callables in `metadata['tools']`. Sending that to the Pipelines inlet filter failed with `Object of type MCPClient is not JSON serializable`, so the filter was skipped for those tasks. Upstream bug, present in 0.14.0 and 0.14.1.

**Changes:** `backend/open_webui/routers/pipelines.py` `process_pipeline_inlet_filter` leaves `mcp_clients` and `tools` out of the request body (3 lines; same approach as `utils/tools.py`). Test: `backend/open_webui/ext/test_pipeline_inlet_mcp_clients.py`.

**Upstream Sync Checks:** drop this change once upstream stops sending `mcp_clients` and `tools` to Pipelines filters.

---

## Deployment Notes

### Required Configuration

- Set `VAULT_HOST` to enable Azure Key Vault integration.
- The workload identity, managed identity, or other `DefaultAzureCredential` source must have permission to read Key Vault secrets.
- Environment variables remain the fallback when Key Vault is unavailable.
- Key Vault secret names use hyphens where environment variable names use underscores.
- Supply a complete `DATABASE_URL`, including database name and SSL parameters.
- Configure Redis when usage-limit tracking is enabled.
- Configure the terminal server for terminal file transfer and gateway support.
- Configure Azure AI Speech when capture-audio transcription or diarization depends on Azure.
- Configure `FOUNDRY-MODEL-RATES` in Key Vault when Foundry models require analytics pricing.
- Configure the usage-limit tier secret expected by `usage_limits.py`.

### Security Notes

- Microsoft OAuth currently reads environment variables in `config.py`; Key Vault support is indirect through environment hydration.
- OAuth callback proxy targets currently allow HTTP and HTTPS. Enforce HTTPS operationally if required.
- Terminal gateway requests intentionally do not forward browser/session credentials.
- Treat callback proxy and terminal gateway allowlists as security-sensitive configuration.

### Historical Upstream-Sync Focused Validation

This validation belongs to the earlier upstream sync and is not the latest validation. The latest Sub-Agent/Select validation is recorded in items 26 and 27. The backend-focused validation completed with **27 passed** in 10.91 seconds, with **5 pytest-reported dependency/deprecation warnings** plus one final interpreter-shutdown SWIG deprecation warning:

- `test/test_responses_stream_conversion.py`
- `backend/open_webui/ext/test_memory_admin_router.py`
- `backend/open_webui/ext/test_terminal_context_authorization.py`
- `backend/open_webui/ext/test_auth_callback_proxy_middleware.py`

For that earlier sync, frontend tests were not run because its final changes were backend-focused and the frontend conflict resolution was additive only.

### Rebase Checklist

After merging a newer upstream version, verify:

- The package version and upstream base are updated in this page.
- The `prod` branch has actually received the intended `jp_dev` changes.
- Memory export preserves the current memory schema.
- Legacy memory import remains backward compatible.
- Capture Audio routes and frontend API signatures still match.
- The audio capture router is registered exactly once.
- Terminal gateway and terminal transfer routes remain registered.
- Terminal context authorization remains enforced at both HTTP and WebSocket ingress for saved-chat contexts.
- OAuth callback proxy middleware is registered exactly once, before `AppHTTPMiddleware`, and filters standard and `Connection`-nominated hop-by-hop headers in both directions.
- The callback-proxy implementation remains extension-owned at `backend/open_webui/ext/auth_callback_proxy_middleware.py`.
- Salas O'Brien analytics and Usage routers are registered exactly once.
- Tool result attachment handling remains wired into tool-result processing.
- Structured `__content_blocks__` handling remains compatible with current middleware.
- Native sub-agent viewer iframe source validation, read-only rendering, parent/owner checks, stream overlays, companion tool bridge, the `subagent:catalog` socket consumer, and the strict `internal` JSON-boolean filter remain compatible (item 26).
- The shared `common/Select.svelte` keyboard integration and `ext/select-keyboard.ts` still behave as described in item 27, and no other upstream component needs its own keyboard handling.
- Responses-backed streaming is normalized before reaching Chat Completions and Anthropic clients.
- Key Vault integration still retrieves secrets requiring direct secret-manager access.
- Microsoft OAuth environment hydration occurs before OAuth configuration is evaluated.
- The complete `DATABASE_URL` is supplied without relying on automatic URL suffixing.
- Current dependency manifests still include `azure-keyvault-secrets`.
- Docker workflow triggers and image variants remain appropriate for the deployment branch.
- The Model viewer tab (item 32) still gets its token only through `/api/v1/ext/model-viewer/token`, and tool results/tab state carry no token.
- The GPT-Live provider (item 34) is still dispatched through `EXT_PROVIDERS`, skips the transcription-model check, and `realtime.ts` still honours `interrupt: false` on finished transcripts.
- Agent session cost (item 35) is still added in `utils/agents/pi.py` and `utils/agents/acp.py` through `ext/agent_cost.py`.
- Chat exceptions retain traceback/chat/model diagnostics and a nonempty fallback (item 30); terminal `/skills` listing failures remain best-effort without swallowing cancellation or changing actual terminal tool failure handling (item 31).
- `/api/version/updates` still goes through `ext/version_updates.py` (GitHub releases, not `update.openwebui.com`), and "Check for updates" reports the newest release.
- Fork frontend code gets its token from `getAccessToken()` and sends `Authorization` only when it is nonempty (`git grep localStorage.token -- src` is empty).
