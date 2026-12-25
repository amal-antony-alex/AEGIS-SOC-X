#!/usr/bin/env bash
set -e

PROJECT_DIR="/mnt/c/Users/amala/Documents/Amal Antony Alex/Aacademics SSU/7th SEMESTER/AUTONOMOUS SOC AGENT/Project"

cd "$PROJECT_DIR"

source .venv-linux/bin/activate

echo "Checking Docker..."
sudo docker info >/dev/null

echo "Starting Autonomous SOC Agent..."
sudo docker compose up -d --build

echo "Checking containers..."
sudo docker compose ps

echo "Dashboard: http://localhost:3000"
echo "Backend: http://localhost:8000"
echo "API Docs: http://localhost:8000/docs"
