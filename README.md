# GuardLayer Scan — free security scanner for Next.js + Supabase (GitHub Action)

**GuardLayer Scan is a free GitHub Action that statically scans your Next.js + Supabase repo for exposed secrets, missing Row Level Security, unguarded Server Actions, unverified webhooks and known-vulnerable dependencies.** It marks findings as annotations on the exact file and line, lists them in a summary on the workflow run, and can fail the build on critical issues. No signup, no account, no API key, and your code never leaves the runner.

It runs the same static engine as [guardlayer.io](https://www.guardlayer.io), so the same files give the same findings. Every finding says how to fix it. The site can also write some fixes ready to paste, with your own table and column names. Want to try the rules before wiring up CI? Paste a migration into the [free Supabase security checker](https://www.guardlayer.io/supabase-security-checker) — your SQL is never stored.

## Quick start

Add `.github/workflows/guardlayer.yml`:

```yaml
name: GuardLayer
on: [pull_request, push]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: solvionholdings/guardlayer-scan@v1
        with:
          fail-on: critical   # critical | warning | never
```

That's it. Findings appear as annotations on the exact file and line, plus a summary on the run. By default the build fails only on **critical** issues. A failed run blocks a merge only if you make this job a required status check in your branch protection rules.

## What's new (December 2026)

The Action now runs all 45 checks from guardlayer.io, up from 36. Nine Supabase checks are new, and the older ones raise fewer false alarms.

**A build that passed before can now fail.** With the default `fail-on: critical`, that happens if your repo has one of these:

- A `SECURITY DEFINER` function that anyone with the public anon key can call, that touches auth tables, Vault secrets or outbound HTTP, and that never checks who is calling.
- A migration that gives `anon`, `authenticated` or `PUBLIC` access to Supabase Vault, for example to `vault.decrypted_secrets`.
- A view that reads `auth.users` and is granted to `anon`, `authenticated` or `PUBLIC`.
- An `UPDATE` or `ALL` policy with `USING (true)` on a table that holds code or tracking ids for your pages, such as `gtm_id` or `custom_head_html`.
- A critical issue in a file that was never reached before. The scan used to stop after 4 seconds without saying so, which left files unchecked in large repos.

With `fail-on: warning`, warnings from the new checks count too. To see what comes up without failing any build, set `fail-on: never`. If a finding is a fake key in a test or an example, add the path to [`.guardlayerignore`](#ignoring-paths).

**Large repos are scanned in full.** The time limit is now 10 minutes. If a scan still runs out of time, the run shows a warning and the summary says how many files were checked.

**Fewer false alarms.** Feature flags such as `NEXT_PUBLIC_AUTH_PASSWORD=true` no longer count as secrets, and an issue that a later migration fixes (RLS turned on, a bucket made private, a policy dropped) is no longer reported.

## What it checks

45 checks across seven areas. The main ones are listed with their severity on [guardlayer.io/checks](https://www.guardlayer.io/checks).

- **Supabase RLS and grants** — tables with RLS disabled or missing, `USING (true)` policies, policies not scoped to the user, policies keyed off user-editable `user_metadata`, tables `GRANT`ed to `anon` without RLS, public storage buckets, views that expose `auth.users`, and Vault opened to `anon` or signed-in users.
- **Supabase functions and roles** — `SECURITY DEFINER` functions that anyone can call with no check on the caller, or with an unpinned `search_path`; Edge Functions with no auth check; users who can change their own role, plan or credits, or add themselves to any team; signup triggers that take the role from user metadata; staff checks that every new user passes; open inserts that fire a webhook.
- **Exposed secrets** — service-role keys and `sb_secret_` keys leaked through `NEXT_PUBLIC_`, `VITE_` and other public prefixes, hardcoded service_role JWTs, hardcoded provider keys, and values committed in `vault.create_secret()` calls. (A publishable `sb_publishable_` / anon key is *not* flagged — it's public by design.)
- **Next.js app layer** — Server Actions that write data with no auth check, API routes that pass request input to dangerous sinks, wildcard CORS, open redirects built from request input, missing middleware matchers, `getSession()` trusted in server code, image optimizer settings that allow any host or private IPs, SQL built from strings, `eval()` and `dangerouslySetInnerHTML`.
- **Dependencies** — known-vulnerable versions of `next`, `react-server-dom-*`, `@supabase/auth-js`, `next-auth`, `@auth/core`, `axios`, `lodash`, `ws`, `semver`, `jsonwebtoken`, `minimist`, `sharp` and `satori`, plus deprecated packages like `@supabase/auth-helpers-*`. Most are warnings. Three are critical, because the advisory behind the fix is rated Critical: `next` 10.0.0 to 15.5.27 and 16.0.0 to 16.4.0, `react-server-dom-*` 19.x before 19.0.9, 19.1.10, 19.2.9 and 19.3.1, and `minimist` before 1.2.6 (0.2.4 on 0.x). To upgrade Next.js, run `npm install next@latest`, or `npm install next@15.5.31` to stay on 15.x.
- **Webhooks** — Stripe/webhook handlers that never verify the signature.
- **MCP / AI-agent config** — secrets committed in `.mcp.json` / `.cursor/mcp.json`, including credentials passed as command-line `args`; a Supabase MCP server without `--read-only`; an MCP server from a published malware campaign; and GitHub Actions workflows that let any user trigger an AI coding agent, or run untrusted pull-request code with your secrets.

These last checks flag *configuration* — an agent's blast radius and committed credentials. They do not detect prompt injection, tool poisoning, or anything about how an agent behaves at runtime.

Precision-first: rules are tuned to stay quiet on safe code (a publishable Supabase anon key is *not* flagged as a secret, a zod-validated route is *not* flagged as unvalidated).

## Inputs

| Input | Default | Description |
|---|---|---|
| `fail-on` | `critical` | Fail the build on `critical`, on `warning` (and above), or `never` (report only). |

## Outputs

| Output | Description |
|---|---|
| `score` | Security score out of 100. |
| `grade` | Letter grade A–F. |
| `critical` / `warning` / `findings` | Finding counts. |

## Ignoring paths

Add a `.guardlayerignore` (gitignore syntax) to your repo root to exclude test fixtures or intentional examples. Vendor and build directories (`node_modules`, `.next`, `dist`, …) are always skipped.

## How it works

The Action walks your checked-out repo, runs GuardLayer's static analysis in-process, emits GitHub annotations and writes the job summary. It doesn't post pull request comments. It's pure static analysis — nothing is uploaded, no API key is required, and it works on private repos.

Three limits to know about:

- Files over 200 KB are skipped. The log says how many.
- A scan stops after 10 minutes. The run then shows a warning, and only the files that were checked decide whether the build fails.
- GitHub shows at most 10 errors and 10 warnings from one step as annotations. The log has every finding, and the summary has the first 100, most severe first.

Want pull request comments, a GuardLayer check on every push and pull request, and a hosted dashboard? That's the hosted [GuardLayer](https://www.guardlayer.io) GitHub App, with the same checks: free for public repos, with paid plans for private ones.

## Badge

To show that a repo is scanned by GuardLayer, add this to its README:

```markdown
[![Scanned by GuardLayer](https://www.guardlayer.io/badge.svg)](https://www.guardlayer.io/?utm_source=badge&utm_medium=readme)
```

The badge is a static image, the same for every repo. It shows no score and no findings, so it says nothing about how secure a repo is.

## License

Free to use in any repository, including private and commercial ones. The code itself is not open source: see [LICENSE](LICENSE). Versions published before November 7, 2026 remain under the MIT License.

© 2026 Solvion Solutions (GuardLayer)
