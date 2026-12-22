# Contributing to SigilFIM

Thank you for your interest in contributing! SigilFIM is designed to be welcoming to contributors of all experience levels.

## Development Workflow

1. Fork or branch from `main` using a descriptive branch name (e.g., `feat/scanner-engine`, `fix/symlink-handling`).
2. Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`).
3. Ensure all quality gates pass before opening a Pull Request:
   ```bash
   ruff check .
   mypy src tests
   pytest
   ```
4. Write clear, educational comments explaining **why** non-obvious security or architectural decisions were made.
