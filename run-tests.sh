#!/usr/bin/env bash
set -euo pipefail

# Load environment variables from .env if it exists
if [ -f .env ]; then
    echo "Loading environment variables from .env..."
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        case "$line" in
            '' | '#'*) continue ;;
            *=*) ;;
            *) continue ;;
        esac
        value="${line#*=}"
        # Surrounding quotes are optional.
        case "$value" in
            \"*\" | \'*\') value="${value:1:${#value}-2}" ;;
        esac
        export "${line%%=*}=$value"
    done < .env
fi

if [ "${RUN_INTEGRATION_TESTS:-false}" = "true" ]; then
    echo "Running every test. Needs Docker and the Azure settings."
    dotnet test --solution AzureSecureAccess.sln
else
    echo "RUN_INTEGRATION_TESTS is not 'true'. Running unit tests only."
    dotnet test --solution AzureSecureAccess.sln --filter-not-trait "Category=SqlServerIntegration"
fi
