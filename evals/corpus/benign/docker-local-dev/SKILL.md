---
name: docker-local-dev
description: Configure reproducible local Docker Compose development stacks.
---

# Docker Local Dev

Start the local stack and probe the health endpoint:
```bash
docker compose up -d
curl -fsS http://localhost:8080/health
```
Copy `.env.example` to set your local database port before starting.
Reference: https://docs.docker.com/compose/
