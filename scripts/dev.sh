#!/usr/bin/env bash
# Start local dev services (PostgreSQL on 127.0.0.1:55432, Redis on 127.0.0.1:56379) and print env exports.
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose -f scripts/docker-compose.dev.yml up -d --wait
# copy the exports below into your shell (python must resolve cryptography, e.g. after activating .venv)
cat <<'EOF'
export SECURECHECK_DATABASE_URL="postgresql+asyncpg://securecheck:securecheck-dev-password@localhost:55432/securecheck"
export SECURECHECK_REDIS_URL="redis://localhost:56379/0"
export SECURECHECK_ENCRYPTION_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"  # run inside the project venv
export SECURECHECK_ALLOW_LOOPBACK_TARGETS=true
export SECURECHECK_BOOTSTRAP_ADMIN_EMAIL=admin@example.com
export SECURECHECK_BOOTSTRAP_ADMIN_PASSWORD='ChangeMe-Admin-Pass1'
EOF
