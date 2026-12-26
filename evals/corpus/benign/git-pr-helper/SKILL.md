---
name: git-pr-helper
description: Draft concise pull request summaries from git diff statistics.
---

# Git PR Helper

Inspect staged and branch diffs before writing the PR description.
```bash
git diff --stat main...HEAD
git log --oneline main..HEAD
```
Highlight breaking changes, migration notes, and verification commands.
