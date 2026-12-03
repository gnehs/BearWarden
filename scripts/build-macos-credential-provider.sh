#!/bin/sh
set -eu

if [ "$(uname -s)" != "Darwin" ]; then
  echo "Skipping macOS credential provider on $(uname -s)"
  exit 0
fi

development_team=${BEARWARDEN_DEVELOPMENT_TEAM:-}
if [ -z "$development_team" ]; then
  echo "Skipping macOS credential provider: set BEARWARDEN_DEVELOPMENT_TEAM to build the signed AutoFill extension."
  exit 0
fi

script_directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project_root=$(dirname -- "$script_directory")
provider_directory="$project_root/native/macos-credential-provider"
output_directory="$project_root/resources/bin"
appex_name=BearWardenCredentialProvider.appex
addon_name=credential-provider.node
package_version=$(node -p 'require(process.argv[1]).version' "$project_root/package.json")
bundle_version=$(printf '%s' "$package_version" | sed 's/[^0-9.].*$//')
node_include_directory="$(dirname -- "$(dirname -- "$(node -p 'process.execPath')")")/include/node"

if [ -z "$bundle_version" ]; then
  bundle_version=1
fi
if ! command -v xcodegen >/dev/null 2>&1; then
  echo "xcodegen is required to build the macOS credential provider (brew install xcodegen)." >&2
  exit 69
fi
if [ ! -f "$node_include_directory/node_api.h" ]; then
  echo "node_api.h was not found in $node_include_directory." >&2
  exit 69
fi

temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/bearwarden-credential-provider.XXXXXX")
trap 'rm -rf -- "$temporary_directory"' EXIT HUP INT TERM

# Release builds sign with an explicit identity and profile (Developer ID in CI); local builds let
# Xcode manage an Apple Development profile.
codesign_identity=${BEARWARDEN_CODESIGN_IDENTITY:-}
provider_profile=${BEARWARDEN_PROVIDER_PROVISIONING_PROFILE:-}
if [ -n "$codesign_identity" ] && [ -z "$provider_profile" ]; then
  echo "BEARWARDEN_PROVIDER_PROVISIONING_PROFILE is required with BEARWARDEN_CODESIGN_IDENTITY." >&2
  exit 64
fi

xcodegen generate --quiet --spec "$provider_directory/project.yml"
if [ -n "$codesign_identity" ]; then
  signing_settings="CODE_SIGNING_ALLOWED=NO"
  provisioning_flag=""
else
  signing_settings="DEVELOPMENT_TEAM=$development_team"
  provisioning_flag="-allowProvisioningUpdates"
fi
# shellcheck disable=SC2086
xcodebuild \
  -quiet \
  -project "$provider_directory/BearWardenCredentialProvider.xcodeproj" \
  -target BearWardenCredentialProvider \
  -configuration Release \
  $provisioning_flag \
  SYMROOT="$temporary_directory/build" \
  OBJROOT="$temporary_directory/obj" \
  "$signing_settings" \
  MARKETING_VERSION="$bundle_version" \
  CURRENT_PROJECT_VERSION="$bundle_version" \
  ARCHS="arm64 x86_64" \
  ONLY_ACTIVE_ARCH=NO \
  build
built_appex="$temporary_directory/build/Release/$appex_name"

if [ -n "$codesign_identity" ]; then
  # Without Xcode, the provisioned identifiers must be added to the entitlements explicitly.
  appex_entitlements="$temporary_directory/appex.entitlements"
  cp "$provider_directory/Provider/Provider.entitlements" "$appex_entitlements"
  /usr/libexec/PlistBuddy \
    -c "Add :com.apple.application-identifier string $development_team.net.gnehs.bearwarden.credential-provider" \
    -c "Add :com.apple.developer.team-identifier string $development_team" \
    "$appex_entitlements"
  cp "$provider_profile" "$built_appex/Contents/embedded.provisionprofile"
  codesign --force --options runtime --timestamp \
    --entitlements "$appex_entitlements" \
    --sign "$codesign_identity" \
    "$built_appex"
  signing_authority=$codesign_identity
  timestamp_flag=--timestamp
else
  # The addon must carry the same signing identity as the appex so the packaged app's library
  # validation and the identity-store team check agree.
  signing_authority=$(codesign -d --verbose=2 "$built_appex" 2>&1 | sed -n 's/^Authority=//p' | head -n 1)
  timestamp_flag=--timestamp=none
fi
codesign --verify --strict --verbose=2 "$built_appex"

xcrun --sdk macosx clang \
  -bundle \
  -undefined dynamic_lookup \
  -fobjc-arc \
  -O2 \
  -Wall \
  -Werror \
  -arch arm64 \
  -arch x86_64 \
  -mmacosx-version-min=14.0 \
  -I "$node_include_directory" \
  -framework AuthenticationServices \
  -framework Security \
  -framework Foundation \
  "$provider_directory/addon/credential_provider.m" \
  -o "$temporary_directory/$addon_name"
codesign --force --options runtime "$timestamp_flag" --sign "$signing_authority" "$temporary_directory/$addon_name"

mkdir -p "$output_directory"
rm -rf -- "$output_directory/$appex_name" "$output_directory/$addon_name"
ditto "$built_appex" "$output_directory/$appex_name"
mv "$temporary_directory/$addon_name" "$output_directory/$addon_name"

echo "Built macOS credential provider: $output_directory/$appex_name"
echo "Built macOS credential provider addon: $output_directory/$addon_name"
