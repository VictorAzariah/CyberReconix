# Contributing to CyberReconix

Contributions that strengthen defensive assessment accuracy, cross-platform stability, UI clarity, or test coverage are welcome.

## Development Workflow

1. Create a local virtual environment and install dependencies (`pip install -r requirements.txt`).
2. Install frontend dependencies (`cd frontend && npm install`).
3. Ensure all unit and local-lab integration tests pass:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
4. Never commit `.env` files, API keys, target lists, SQLite databases (`data/`), or customer findings.
5. Follow safe coding standards:
   - Never use `shell=True` in subprocess calls.
   - All external tool adapters must enforce argument allowlists and pass through `ScopeEngine`.
   - Integration tests must target controlled local fixtures on `127.0.0.1` only.
