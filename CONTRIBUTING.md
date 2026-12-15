# Contributing to LoRaMesh

Thank you for your interest in contributing to **LoRaMesh**!

## Development Setup

1. **Requirements**
   - Python **3.12+** (Render production runs Python 3.14)
   - `git`
   - Optional: PostgreSQL 15+ (local SQLite is used by default when `DATABASE_URL` is unset)

2. **Clone and Install**
   ```bash
   git clone https://github.com/Swarup625/LoRaMesh.git
   cd LoRaMesh
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # Linux / macOS:
   source .venv/bin/activate

   pip install -r requirements.txt
   ```

3. **Initialize Database & Admin**
   ```bash
   flask --app app db upgrade
   python create_admin.py
   ```

4. **Run Tests**
   ```bash
   python -m unittest discover -s tests -v
   ```

## Pull Request Guidelines

- Keep changes focused and well-scoped.
- Ensure all existing tests in `tests/` pass and add tests for new features or bug fixes.
- Do not commit `.env`, `.flask_secret`, `*.db`, `uploads/`, `logs/`, or `agent_data/`.
- Never hardcode credentials, tokens, or private IP addresses.
- Update `README.md` or `docs/` if you change configuration, CLI flags, or deployment behavior.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
