# Local publication policy

The pre-commit hook checks the Git index, the snapshot queued for a commit. It runs independently of the engine. Node.js and Git are the only dependencies. The check uses the Git ignore rules in effect at commit time, including local exclusions.

The rules cover `data/`, `cases/`, `reviews/`, `inbox/`, SQLite files and their journals, HTTP and HAR exports, and PCAP captures even when copied outside the usual data tree. No capture, database or review is needed to test the policy.

## Local setup

Run from the repository root. Installation creates only `.git/hooks/pre-commit` in an ordinary clone. It refuses to overwrite an existing hook or change a custom hooks directory. For an existing hook, add `node tools/check-staged.mjs || exit 1` to its shell script.

```powershell
node --test tools/check-staged.test.mjs
node tools/check-staged.mjs --install
git hook run pre-commit
```

To check once without installing, run `node tools/check-staged.mjs`. To undo installation, remove only the generated two-line hook after confirming it still contains exactly the following lines.

```sh
#!/bin/sh
exec node tools/check-staged.mjs
```

## Scope and cost

1. Collect added, changed and type-changed paths with NUL delimiters so spaces and newlines stay intact. Treat rename destinations as additions and permit deletions.
2. Check those paths against Git ignore rules even when staged by force. Stop before reading any blocked content.
3. Search the staged text of remaining paths in bounded batches for private key headers, long `cae_` tokens and quoted `MAGPIE_API_KEY` assignments. Report the category without displaying matched content. An empty index diff skips both checks.

To resolve a block, inspect `git diff --cached --name-only` locally. Unstage private paths with `git restore --staged -- <path>` in an existing repository. Keep private material outside the checkout.

This local check can be skipped and requires installation per clone. It does not inspect history, binary contents, every secret format or the sensitivity of arbitrary text. Ignore rules are read from the working tree. A file already added to Git may still exist in the local object database after unstaging.
