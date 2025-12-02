#!/bin/bash
# py-scan quality checks
set -e
echo "--- linting ---"
ruff check .
echo "---------------"
echo "--- type checking ---"
mypy .
echo "---------------"
echo "--- testing ---"
pytest --cov=.
echo "---------------"
