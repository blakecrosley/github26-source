# What GitHub 2026 In Review asks GitHub

[GitHub 2026 In Review](https://blakecrosley.com/github26) turns a year of your commits into a short film. To do that it signs in to GitHub and reads some things about your commits. This is the code that does the reading, copied from the site so you can check it.

It is three files out of a larger site, so it does not run by itself.

| File | What it does |
|---|---|
| [`app/github26.py`](app/github26.py) | Every request the site makes to GitHub |
| [`app/routes/github26.py`](app/routes/github26.py) | Signing in, the routes your browser calls, giving the access back |
| [`app/github26_show.py`](app/github26_show.py) | Colours the queries printed on the page |

## Where to look

- **What is read.** Four GraphQL queries, at `_VIEWER`, `_CALENDAR`, `_REPOS` and `_HISTORY` in `app/github26.py`. None of them asks for a file, a diff, an issue or a pull request.
- **Commit messages.** `_HISTORY` asks for them, to look for a `Co-authored-by` line naming an AI. `signer()` does that and `fetch_commits()` passes on only its answer. The message goes no further.
- **Your token.** `seal()` encrypts it into a cookie in your own browser that page scripts cannot read. There is no database.
- **Giving the access back.** When your year has been read, `release()` in `app/routes/github26.py` calls `end_access()`, which deletes the site's authorization at GitHub.

## What this can and cannot show you

The permission GitHub grants is read access to commits and code together, because GitHub has none for commits alone. So the permission could reach code in the repositories you pick, and this code never asks for any.

Publishing it does not prove that the server runs it. These you can check yourself, on GitHub:

- Once your year is read, the app is gone from your [authorized apps](https://github.com/settings/apps/authorizations).
- Your [security log](https://github.com/settings/security-log) records when the access began and when it ended.
- The repositories you picked stay listed under [installed apps](https://github.com/settings/installations) until you uninstall the app.

Found something wrong? Please open an issue.

Not affiliated with GitHub.
