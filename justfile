default: check

install:
    uv sync --all-extras

check: lint typecheck vulture corpus test

lint:
    uv run ruff check .
    uv run ruff format --check .

fmt:
    uv run ruff check --fix .
    uv run ruff format .

typecheck:
    uv run mypy src/

vulture:
    uv run vulture

corpus:
    uv run guard corpus

test:
    uv run pytest

test-fast:
    uv run pytest -x --ff -q

test-e2e:
    uv run pytest tests/integration/test_plugin_e2e.py -v

# Run the runtime subprocess invocation test (mimics Claude Code's invocation).
test-runtime-hooks:
    uv run pytest tests/integration/test_hook_subprocess_invocation.py -v

test-cov:
    uv run pytest --cov=src/guard --cov-report=term-missing

# Run the CI semgrep scans and the rule tests locally.
semgrep:
    uv run --with semgrep==1.187.0 semgrep scan --error --config .semgrep/rules/no-prefix-predicate-in-readonly.yml --config .semgrep/rules/no-startswith-in-predicate-field.yml src/guard/hooks/
    uv run --with semgrep==1.187.0 semgrep scan --error --severity ERROR --config .semgrep/rules/test-hygiene.yml tests/
    uv run --with semgrep==1.187.0 semgrep scan --error --config .semgrep/rules/no-bare-noqa.yml src/ tests/
    uv run --locked --extra dev --with semgrep==1.187.0 pytest tests/static -n 0
