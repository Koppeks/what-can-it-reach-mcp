# Contributing

Thanks for helping. Fixes, new checks and reports of false alarms are all welcome.

## Steps

### 1. Open an issue

[Open an issue](https://github.com/Koppeks/what-can-it-reach-mcp/issues) that says what is wrong or what you want to add. For a
wrong result, include the finding (its title and severity), what you expected, your operating system and the version
(`uvx what-can-it-reach-mcp --version`).

**Never paste a real token or a full report.** A report lists what you have on your machine.

If you found a way to make this tool leak a secret or run something, do not open an issue. Use
[Report a vulnerability](https://github.com/Koppeks/what-can-it-reach-mcp/security/advisories/new), which is private.

### 2. Ask to be assigned

If you want to work on it, say so in a comment and wait until the issue is assigned to you. That way two people do not do the
same work, and we can agree on the approach before you write code. If you only want to report it, you are done.

For a typo or a broken link, skip steps 1 and 2 and open the pull request.

### 3. Fork the project

Use the **Fork** button, and then:

```bash
git clone https://github.com/YOUR-USERNAME/what-can-it-reach-mcp.git
cd what-can-it-reach-mcp
uv sync
```

You need [uv](https://docs.astral.sh/uv/) and Linux or Windows.

### 4. Create a branch in your fork

Use your username and the number of the issue:

```bash
git switch -c YOUR-USERNAME-fix-issue-123
```

### 5. Work there

Keep to what the issue says. If you find something else to fix, open another issue. Before you push, run the same checks as
the CI:

```bash
uv run ruff check
uv run ruff format src tests evals docs
uv run mypy src
uv run pytest
```

The tests use a fake home and fake API responses, so they need neither network access nor real credentials. The evals in `evals/`
cost money and you do not have to run them.

### 6. Push it

```bash
git push -u origin YOUR-USERNAME-fix-issue-123
```

### 7. Open a pull request

Open it against `main`, and write this in the **description**, with the number of your issue:

```text
Closes #123
```

That links the pull request to the issue and closes the issue when it is merged. The number in the name of the branch does not do
it. Leave "Allow edits by maintainers" checked.

On your first pull request, the CI may wait for a maintainer to approve it.

## Rules for the code

This tool runs next to people's secrets, so a pull request that breaks one of these cannot be merged:

- **Never show a secret value**, or text from a file that could be an injection. Use the helpers in `core/redact.py`.
- **Only read.** A check does not write, delete or change anything on the machine. The one exception that exists is explained in
  the [security model](README.md#security-model).
- **No shell.** Run programs with `run()` from `core/exec.py`, which takes a list of arguments.
- **A token only goes to the service that issued it.** Use `safe_request()` from `core/http.py`. A new host in its list needs a
  reason in the pull request.
- **No new dependencies** without agreeing on it in the issue first.
- **No real credentials in the tests**, not even expired ones. Invent them, and build them in pieces (`"ghp_" + "Z" * 36`) so that
  GitHub does not block the push.
- **Everything in English**: code, comments, tests and documentation.

## Adding a check

1. Each category has a collector in `src/what_can_it_reach_mcp/collectors/`. Most new checks fit in one that exists.
2. A collector gets the `ScanOptions` and returns a `CollectorResult` with findings and notes. Read the home folder and the
   environment from those options, never directly, so that the tests can use fake ones.
3. Give each finding the capabilities it adds for an attacker. The toxic combinations come from them.
4. If something could not be checked, add a note. Silence reads as "all clear".
5. Add two tests: one where it must be found, and one that looks similar and must not be.
6. Think of the other system. Read text with `read_text()` from `core/disk.py`, and put what only Windows can answer in
   `core/windows.py`. The CI runs the tests on both.
7. If it changes what the tool checks, update the table in `README.md` and add a line to `CHANGELOG.md`.
