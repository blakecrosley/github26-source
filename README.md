# What GitHub 2026 In Review asks GitHub

[GitHub 2026 In Review](https://blakecrosley.com/github26) turns your commits of 2026 into a short film. Your browser asks GitHub for them directly. This is the code that does the asking, and the code that signs you in, copied from the site so you can check it.

It is six files out of a larger site, so it does not run by itself.

| File | Where it runs | What it does |
|---|---|---|
| [`static/github26/github.js`](static/github26/github.js) | Your browser | Every question about your year, sent to `api.github.com` |
| [`static/github26/reader.js`](static/github26/reader.js) | Your browser | The order the questions are asked in |
| [`app/github26.py`](app/github26.py) | The server | Trades GitHub's sign-in code for a token, asks whose it is, and ends the access |
| [`app/routes/github26.py`](app/routes/github26.py) | The server | Every address your browser calls on the site |
| [`app/github26_public.py`](app/github26_public.py) | The server | Looks up the public daily counts behind a name, with the site's own key and no sign-in |
| [`app/github26_show.py`](app/github26_show.py) | The server | Colours the queries printed on the page |

## Check it without trusting any of this

Open your browser's developer tools, choose **Network**, and connect.

- Your calendar, repositories and commits are asked for at `api.github.com` and nowhere else.
- The site itself (`blakecrosley.com`) is asked only for sign-in, the hand-over of the token, its release, and a share link made from your GitHub name and the numbers on your last card.
- The page's content security policy lets it talk to those two places and to no other.

## Where to look in the code

- **What is read.** Four GraphQL queries, at the end of `app/github26.py`. The page sends exactly the text it prints. None of them asks for a file, a diff, an issue or a pull request.
- **Commit messages.** One query asks for them, to look for a `Co-authored-by` line naming an AI. `signer()` in `github.js` does that in your browser, and the message goes no further than the line that calls it.
- **Your token.** GitHub gives it to the server, which is how GitHub's sign-in works. The server seals it into a cookie that scripts cannot read, and hands it only to the browser tab that signed in. That tab holds it in memory while it reads.
- **Ending the access.** When your year is read the page calls `release()`, and the server deletes the site's authorization at GitHub. If you close the tab first, the server does it within twenty minutes. Until then it holds the token in memory. There is no database.

## What this cannot show you

The permission GitHub grants is read access to commits and code together, because GitHub has none for commits alone. So it could reach code in the repositories you pick, and this code never asks for any.

Publishing the server's code does not prove that the server runs it. What you can check on GitHub:

- Once your year is read, the app is gone from your [authorized apps](https://github.com/settings/apps/authorizations).
- Your [security log](https://github.com/settings/security-log) records when the access began and when it ended.
- The repositories you picked stay listed under [installed apps](https://github.com/settings/installations) until you uninstall the app.

Found something wrong? Please open an issue, or write to blake@941apps.com.

Not affiliated with GitHub.
