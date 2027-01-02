# Changelog

## Unreleased

### Fixed
- `/metrics` now counts served benchmark, fuzz and export requests. The counters were never incremented and always read 0.
- `/health`, `/metrics` and `traceguard.__version__` report the real package version. They said 0.2.0 and 0.1.0 on the 0.3.0 release.
- The studio's policy names no longer spill out of their cards at 1280 px wide.

### Changed
- `make` targets use `python3` or `VENV_PY=...` instead of looking for a virtualenv outside the repository.
- Shorter README with a screenshot, a how-it-works diagram and a limitations section.

## [0.2.0] - 2026-12-27

### Added
- Committed `uv.lock`, Ruff/Mypy config, enforced `pytest-cov` (`>=80%`), and `pip-audit` CI job.
- `GET /metrics` operational summary endpoint and structured `logging.getLogger("traceguard")` instrumentation.
- `docker-compose.yml` with `/health` healthcheck, `.env.example`, `.github/dependabot.yml`, `CONTRIBUTING.md`, and `SECURITY.md`.
