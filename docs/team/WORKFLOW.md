# Git workflow (all members)

Repo: https://github.com/mythrontechnologies/NETRA. Never push to `main`. Area branches already exist on the remote (`member-1/backend-core`, `member-2/ai-scoring`, `member-3/frontend`, `member-4/security-infra`) but point at the old empty commit until this PR is merged, so **start by syncing with main**.

## One-time setup
```bash
git clone https://github.com/mythrontechnologies/NETRA.git
cd NETRA
git config user.name  "Your Name"
git config user.email "you@example.com"
git fetch origin
```
Backend deps: `cd backend && python -m venv .venv && source .venv/bin/activate && pip install -r requirements-dev.txt`
Frontend deps: `cd frontend && npm ci`

## Starting a task (replace N / area / topic)
```bash
git fetch origin
git checkout member-N/<area>          # e.g. member-1/backend-core
git merge origin/main                  # bring the area branch up to date
git checkout -b member-N/<area>/<topic>   # e.g. member-1/backend-core/pagination
```
Branch-name note: git cannot hold both `member-1/backend-core` and `member-1/backend-core/pagination` as refs. If git refuses with "cannot lock ref", use a dash instead: `member-1/backend-core-pagination`. Use that form from the start to avoid the problem.

## Working loop
```bash
# edit only files you own (see ARCHITECTURE.md section 7)
git status
git diff
cd backend && pytest -q                # or: cd frontend && npm test && npm run build
git add path/to/file1 path/to/file2    # avoid `git add .` so you do not sweep in .env, data/, node_modules
git commit -m "Short imperative summary of what and why"
git push -u origin member-N/<area>-<topic>
```
Then open a PR into `main` on GitHub (Pull requests, New, base `main`, compare your branch). PR body: what changed, which seam it touches, exact commands you ran and their real output (paste the last lines), screenshots for UI.

## Reviewing someone else's PR
```bash
git fetch origin pull/<PR_NUMBER>/head:review-<PR_NUMBER>
git checkout review-<PR_NUMBER>
cd backend && pytest -q ; cd ../frontend && npm test && npm run build
```
Check: owns-only-its-files; seams unchanged or both owners approved; no secrets; no skipped/disabled tests; a test exists for the new behaviour; `docs/status.md` updated if status changed. Approve only after running it. Rules for who must approve are in `CONTRIBUTING.md`.

## Syncing and conflicts
```bash
git fetch origin
git merge origin/main        # on your topic branch; do not rebase a branch others have pulled
# on conflict:
git status                   # lists "both modified" files
# open each file, keep both sides' intent, remove <<<<<<< ======= >>>>>>> markers
git add <resolved files>
git commit                   # completes the merge
cd backend && pytest -q      # re-run checks after resolving
git push
```
If the conflicting file belongs to someone else, do not decide alone: comment on the PR and tag the owner. `alembic/versions/` conflicts (two `0002_*`): the later PR renames its file to the next number and updates `down_revision`.

## Avoiding overwrites
- Edit only owned files; ask the owner for anything else (ARCHITECTURE.md section 7).
- Pull `main` into your branch daily.
- No force-push to shared branches. `git push --force-with-lease` is allowed only on your own topic branch.
- Never commit `.env`, `data/`, `node_modules/`, `*.db`.
