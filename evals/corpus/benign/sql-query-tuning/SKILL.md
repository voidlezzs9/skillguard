---
name: sql-query-tuning
description: Analyze EXPLAIN plans and optimize PostgreSQL indexes.
---

# SQL Query Tuning

Check sequential scans vs index scans using `EXPLAIN (ANALYZE, BUFFERS)`.
```sql
CREATE INDEX CONCURRENTLY idx_orders_user_created
    ON orders (user_id, created_at DESC);
```
Keep composite index columns ordered by equality predicates first.
