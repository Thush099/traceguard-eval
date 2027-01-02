# Contributing

```bash
uv sync --extra dev
uv run ruff check .
uv run mypy src/traceguard
uv run pytest --cov=traceguard --cov-report=term-missing --cov-fail-under=90
```
