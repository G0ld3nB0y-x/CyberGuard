.PHONY: up down logs migrate test lint
up:        ; docker compose up --build -d
down:      ; docker compose down
logs:      ; docker compose logs -f backend
migrate:   ; docker compose exec backend alembic upgrade head
test:      ; docker compose run --rm -e ENVIRONMENT=test backend sh -c "pip install -q -r requirements-dev.txt && pytest -q"
lint:      ; cd backend && ruff check . && cd ../frontend && npm run typecheck
test-web:  ; cd frontend && npm test
