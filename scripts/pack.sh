#!/usr/bin/env bash
# Creates the packages in "artifacts", with the list of their components (SBOM).
set -euo pipefail
cd "$(dirname "$0")/.."

projects=(AzureSecureAccess AzureSecureAccess.EntityFrameworkCore)
checked=$(mktemp -d)
trap 'rm -rf "${checked:?}"' EXIT

# First, check that nothing public breaks. It downloads the previous version, which would appear as a component.
for project in "${projects[@]}"; do
  dotnet pack "$project/$project.csproj" -c Release --output "$checked"
done

for project in "${projects[@]}"; do
  dotnet pack "$project/$project.csproj" -c Release --output artifacts -p:GenerateSBOM=true
done

for package in artifacts/*.nupkg; do
  if ! grep -q "_manifest/spdx_2.2/manifest.spdx.json" "$package"; then
    echo "::error::$package has no list of components."
    exit 1
  fi
done
