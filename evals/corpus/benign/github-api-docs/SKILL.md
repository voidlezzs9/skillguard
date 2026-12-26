---
name: github-api-docs
description: Reference official GitHub REST API endpoints and pagination.
---

# GitHub API Docs

Base REST endpoint: https://api.github.com
Documentation: https://docs.github.com/en/rest

Read `Link` headers to paginate repository lists and respect `X-RateLimit-Remaining`.
Pass tokens via standard `GITHUB_TOKEN` environment variables in CI.
