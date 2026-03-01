#!/usr/bin/env bash
set -e

# Load environment variables from .env if it exists
if [ -f .env ]; then
    echo "Loading environment variables from .env..."
    # Export variables (ignoring comments and using xargs to clean whitespace)
    export $(grep -v '^#' .env | xargs)
fi

# Summary of run
if [ "${RUN_INTEGRATION_TESTS:-false}" = "true" ]; then
    echo "RUN_INTEGRATION_TESTS is ENABLED. Key Vault integration will be tested."
else
    echo "RUN_INTEGRATION_TESTS is DISABLED. Running unit tests only (fast mode)."
fi

echo "Running tests for all target frameworks..."
dotnet test AzureSecureAccess.sln
