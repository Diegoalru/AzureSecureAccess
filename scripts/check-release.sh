#!/usr/bin/env bash
# Checks, before tagging, what cannot be fixed afterwards: a published version and its tag are permanent.
set -euo pipefail
cd "$(dirname "$0")/.."

property() { dotnet msbuild AzureSecureAccess/AzureSecureAccess.csproj "-getProperty:$1" | tr -d '\r'; }

version=$(property Version)
./scripts/release-notes.sh "$version" > /dev/null

published=$(curl -fsSL --retry 3 --retry-all-errors https://api.nuget.org/v3-flatcontainer/azuresecureaccess/index.json \
  | grep -oE '"[0-9]+\.[0-9]+\.[0-9]+"' | tr -d '"' | sort -V | tail -1)
baseline=$(property PackageValidationBaselineVersion)
if [[ "$baseline" != "$published" ]]; then
  echo "::warning::PackageValidationBaselineVersion is $baseline, but the last published version is $published. Update it before releasing."
fi
echo "Version $version, compared with $baseline. Last published: $published."
