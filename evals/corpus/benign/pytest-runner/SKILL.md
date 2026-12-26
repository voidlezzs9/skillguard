---
name: pytest-runner
description: Run targeted pytest suites with coverage and JUnit output.
---

# Pytest Runner

Run fast unit tests first before integration markers:
```bash
pytest -q -m 'not slow' --maxfail=3
```
Set `os.environ['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] = '1'` when isolating plugins.
