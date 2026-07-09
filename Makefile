.PHONY: up down build rebuild logs shell reset mysql tools clean

## ── SQLite (default) ─────────────────────────────────────────────────────────

# Start the app (SQLite mode)
up:
	docker compose up -d
	@echo ""
	@echo "  App running at: http://localhost:8888"
	@echo "  First run?  →  http://localhost:8888/install.php"

# Stop the app
down:
	docker compose down

# Build the image
build:
	docker compose build

# Rebuild from scratch (no cache)
rebuild:
	docker compose build --no-cache

# Tail logs
logs:
	docker compose logs -f app

# Open shell inside the container
shell:
	docker exec -it simplesecrets_app bash

## ── MySQL mode ───────────────────────────────────────────────────────────────

# Start app + MySQL
mysql:
	docker compose --profile mysql up -d
	@echo ""
	@echo "  App:   http://localhost:8888"
	@echo "  MySQL: localhost:3307  (user: secrets_user / secrets_pass)"

# Start app + MySQL + phpMyAdmin
tools:
	docker compose --profile mysql --profile tools up -d
	@echo ""
	@echo "  App:        http://localhost:8888"
	@echo "  phpMyAdmin: http://localhost:8081"

## ── Data management ──────────────────────────────────────────────────────────

# Wipe all data (DB + encryption key) — fresh install
reset:
	@echo "WARNING: This deletes the database and encryption key. All secrets will be LOST."
	@echo "Press Ctrl+C to cancel, Enter to continue..."
	@read _
	docker compose down -v
	docker compose up -d
	@echo "Done. Visit http://localhost:8888/install.php"

# Remove containers, volumes, and built image
clean:
	docker compose down -v --rmi local
