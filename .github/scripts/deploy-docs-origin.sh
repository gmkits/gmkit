#!/usr/bin/env bash
set -euo pipefail

required=(
  DOCS_SOURCE_DIR
  DOCS_REMOTE_DIR
  DEPLOY_COMMIT
  SSH_PRIVATE_KEY
  SSH_REMOTE_USER
  SSH_REMOTE_HOST
  SSH_HOST_FINGERPRINT
)
for name in "${required[@]}"; do
  if [[ -z "${!name:-}" ]]; then
    echo "Missing required environment variable: $name" >&2
    exit 1
  fi
done

deploy_mode=${DOCS_DEPLOY_MODE:-site}
site_root=${DOCS_SITE_ROOT:-/home/gmkit-site/www}
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
git_root=${GMKIT_GIT_ROOT:-$(cd "$script_dir/../.." && pwd)}
manifest_verifier="$script_dir/verify-api-snapshot-manifest.mjs"
rsync_options=(-az --delay-updates)

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

resolve_release_tag_commit() {
  local lang="$1"
  local ver="$2"
  local prefix
  if [[ "$lang" == "typescript" ]]; then prefix="ts-v"; else prefix="java-v"; fi
  local tag="${prefix}${ver}"
  local commit
  if ! commit=$(git -C "$git_root" rev-parse --verify "refs/tags/${tag}^{commit}" 2>/dev/null); then
    echo "Immutable release tag refs/tags/$tag does not exist in $git_root" >&2
    return 1
  fi
  printf '%s\n' "$commit"
}

case "$deploy_mode" in
  site)
    if [[ ! -s "$DOCS_SOURCE_DIR/index.html" || ! -s "$DOCS_SOURCE_DIR/deployment.json" ]]; then
      echo "Documentation artifact is incomplete: $DOCS_SOURCE_DIR" >&2
      exit 1
    fi
    expected_remote="$site_root/"
    rsync_options+=(
      --delete-delay
      '--exclude=/api/typescript/versions/***'
      '--exclude=/api/java/versions/***'
      '--exclude=/api/versions.json'
    )
    ;;
  api-latest)
    if [[ "${API_LANGUAGE:-}" != "typescript" && "${API_LANGUAGE:-}" != "java" ]]; then
      echo "API_LANGUAGE must be typescript or java" >&2
      exit 1
    fi
    [[ -s "$DOCS_SOURCE_DIR/index.html" ]] || {
      echo "API artifact is missing index.html: $DOCS_SOURCE_DIR" >&2
      exit 1
    }
    node "$manifest_verifier" \
      --verify-dir "$DOCS_SOURCE_DIR" \
      --target "$API_LANGUAGE" \
      --channel latest \
      ${API_VERSION:+--version "$API_VERSION"}
    expected_remote="$site_root/api/$API_LANGUAGE/latest/"
    rsync_options+=(--delete-delay)
    ;;
  api-snapshot)
    if [[ "${API_LANGUAGE:-}" != "typescript" && "${API_LANGUAGE:-}" != "java" ]]; then
      echo "API_LANGUAGE must be typescript or java" >&2
      exit 1
    fi
    if [[ ! "${API_VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "API_VERSION must be a stable semantic version" >&2
      exit 1
    fi
    [[ -s "$DOCS_SOURCE_DIR/index.html" ]] || {
      echo "API artifact is missing index.html: $DOCS_SOURCE_DIR" >&2
      exit 1
    }
    expected_tag_commit=$(resolve_release_tag_commit "$API_LANGUAGE" "$API_VERSION")
    node "$manifest_verifier" \
      --verify-dir "$DOCS_SOURCE_DIR" \
      --target "$API_LANGUAGE" \
      --channel snapshot \
      --version "$API_VERSION" \
      --tag-commit "$expected_tag_commit"
    expected_remote="$site_root/api/$API_LANGUAGE/versions/$API_VERSION/"
    rsync_options+=(--delete-delay)
    ;;
  api-manifest)
    [[ -s "$DOCS_SOURCE_DIR/versions.json" ]] || {
      echo "API manifest artifact is missing versions.json: $DOCS_SOURCE_DIR" >&2
      exit 1
    }
    expected_remote="$site_root/api/"
    # 命令替换保留解析进程的退出码；进程替换会把 JSON 解析失败掩盖成空清单。
    manifest_entries=$(node -e '
      const fs = require("node:fs");
      const manifest = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      if (!Array.isArray(manifest.packages) || manifest.packages.length === 0) throw new Error("Invalid API manifest packages");
      for (const entry of manifest.packages) {
        if (!/^(typescript|java)$/.test(entry.id) || !Array.isArray(entry.versions)) throw new Error("Invalid API manifest package");
        for (const version of entry.versions) {
          if (!/^\d+\.\d+\.\d+$/.test(version.version)) throw new Error("Invalid API manifest version");
          console.log(`${entry.id}\t${version.version}`);
        }
      }
    ' "$DOCS_SOURCE_DIR/versions.json")
    while IFS=$'\t' read -r language version; do
      [[ -n "$language" ]] || continue
      resolve_release_tag_commit "$language" "$version" >/dev/null
    done <<< "$manifest_entries"
    ;;
  *)
    echo "Unsupported DOCS_DEPLOY_MODE: $deploy_mode" >&2
    exit 1
    ;;
esac

if [[ "$DOCS_REMOTE_DIR" != "$expected_remote" ]]; then
  echo "Refusing unexpected remote directory for $deploy_mode: $DOCS_REMOTE_DIR" >&2
  exit 1
fi

# 仅验证制品与路径契约，不触发 SSH、rsync 或远端写入。
if [[ "${DOCS_VALIDATE_ONLY:-false}" == "true" ]]; then
  echo "Validated $deploy_mode deployment contract"
  exit 0
fi

temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT
key_file="$temporary/id_key"
scan_file="$temporary/host.scan"
known_hosts="$temporary/known_hosts"
observed_fingerprints="$temporary/observed-fingerprints"
touch "$observed_fingerprints"
printf '%s\n' "$SSH_PRIVATE_KEY" > "$key_file"
chmod 600 "$key_file"

ssh-keyscan -T 15 "$SSH_REMOTE_HOST" > "$scan_file" || {
  echo "ssh-keyscan failed to retrieve the origin's SSH host key" >&2
  exit 1
}
while IFS= read -r host_key; do
  [[ -n "$host_key" && "$host_key" != \#* ]] || continue
  printf '%s\n' "$host_key" > "$temporary/host.key"
  fingerprint_info=$(ssh-keygen -lf "$temporary/host.key" -E sha256 2>/dev/null) || continue
  fingerprint=$(awk '{print $2}' <<< "$fingerprint_info")
  awk '{print $2 " " $NF}' <<< "$fingerprint_info" >> "$observed_fingerprints"
  if [[ "$fingerprint" == "$SSH_HOST_FINGERPRINT" ]]; then
    printf '%s\n' "$host_key" >> "$known_hosts"
  fi
done < "$scan_file"

if [[ ! -s "$known_hosts" ]]; then
  echo "SSH host fingerprint mismatch for $SSH_REMOTE_HOST" >&2
  echo "Observed SSH host fingerprints:" >&2
  sort -u "$observed_fingerprints" >&2
  exit 1
fi

ssh_options=(-i "$key_file" -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts")
target="$SSH_REMOTE_USER@$SSH_REMOTE_HOST"
remote_root=${DOCS_REMOTE_DIR%/}

if [[ "$deploy_mode" == "api-snapshot" ]]; then
  if ssh "${ssh_options[@]}" "$target" "test -f '$remote_root/snapshot-manifest.json'"; then
    remote_existing_manifest="$temporary/remote-existing-manifest.json"
    ssh "${ssh_options[@]}" "$target" "cat '$remote_root/snapshot-manifest.json'" > "$remote_existing_manifest"
    node "$manifest_verifier" \
      --check-overwrite \
      --local "$DOCS_SOURCE_DIR/snapshot-manifest.json" \
      --remote "$remote_existing_manifest" \
      --target "$API_LANGUAGE" \
      --version "$API_VERSION"
  fi
fi

if [[ "$deploy_mode" == "api-manifest" ]]; then
  while IFS=$'\t' read -r language version; do
    [[ -n "$language" ]] || continue
    [[ "$language" =~ ^(typescript|java)$ && "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
      echo "Invalid entry in versions.json: $language $version" >&2
      exit 1
    }
    entry_tag_commit=$(resolve_release_tag_commit "$language" "$version")
    remote_version_dir="$site_root/api/$language/versions/$version"
    if ! ssh "${ssh_options[@]}" "$target" \
      "test -s '$remote_version_dir/index.html' && test -s '$remote_version_dir/snapshot-manifest.json'"; then
      echo "Remote snapshot $language@$version lacks snapshot-manifest.json; rebuild from immutable release tag before publishing versions.json" >&2
      exit 1
    fi
    remote_entry_manifest="$temporary/remote-manifest-${language}-${version}.json"
    ssh "${ssh_options[@]}" "$target" "cat '$remote_version_dir/snapshot-manifest.json'" > "$remote_entry_manifest"
    node "$manifest_verifier" \
      --verify-remote-manifest \
      --manifest "$remote_entry_manifest" \
      --target "$language" \
      --version "$version" \
      --tag-commit "$entry_tag_commit"
  done <<< "$manifest_entries"
fi

ssh "${ssh_options[@]}" "$target" "mkdir -p '$remote_root'"

rsync "${rsync_options[@]}" \
  -e "ssh ${ssh_options[*]}" \
  "$DOCS_SOURCE_DIR/" "$target:$DOCS_REMOTE_DIR"

case "$deploy_mode" in
  site)
    ssh "${ssh_options[@]}" "$target" \
      "test -s '$remote_root/index.html' &&
       test -s '$remote_root/api/typescript/latest/index.html' &&
       test -s '$remote_root/api/java/latest/index.html' &&
       test -s '$remote_root/deployment.json' &&
       grep -F '\"commit\": \"$DEPLOY_COMMIT\"' '$remote_root/deployment.json' >/dev/null"
    ;;
  api-latest|api-snapshot)
    expected_channel="latest"
    if [[ "$deploy_mode" == "api-snapshot" ]]; then expected_channel="snapshot"; fi
    local_manifest_hash=$(sha256_file "$DOCS_SOURCE_DIR/snapshot-manifest.json")
    remote_manifest_hash=$(ssh "${ssh_options[@]}" "$target" \
      "if command -v sha256sum >/dev/null 2>&1; then sha256sum '$remote_root/snapshot-manifest.json'; else shasum -a 256 '$remote_root/snapshot-manifest.json'; fi" \
      | awk '{print $1}')
    [[ "$local_manifest_hash" == "$remote_manifest_hash" ]] || {
      echo "Remote snapshot-manifest.json checksum mismatch on $SSH_REMOTE_HOST" >&2
      exit 1
    }
    expected_file_count=$(node -p 'JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")).fileCount' "$DOCS_SOURCE_DIR/snapshot-manifest.json")
    remote_file_count=$(ssh "${ssh_options[@]}" "$target" \
      "find '$remote_root' -type f ! -name 'snapshot-manifest.json' | wc -l" | tr -d '[:space:]')
    [[ "$expected_file_count" == "$remote_file_count" ]] || {
      echo "Remote snapshot file count mismatch on $SSH_REMOTE_HOST: expected=$expected_file_count actual=$remote_file_count" >&2
      exit 1
    }
    node "$manifest_verifier" \
      --verify-dir "$DOCS_SOURCE_DIR" \
      --target "$API_LANGUAGE" \
      --channel "$expected_channel" \
      ${API_VERSION:+--version "$API_VERSION"} \
      --print-sha256sum | ssh "${ssh_options[@]}" "$target" \
      "cd '$remote_root' && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c - >/dev/null; else shasum -a 256 -c - >/dev/null; fi"
    ;;
  api-manifest)
    local_hash=$(sha256_file "$DOCS_SOURCE_DIR/versions.json")
    remote_hash=$(ssh "${ssh_options[@]}" "$target" \
      "if command -v sha256sum >/dev/null 2>&1; then sha256sum '$remote_root/versions.json'; else shasum -a 256 '$remote_root/versions.json'; fi" \
      | awk '{print $1}')
    [[ "$local_hash" == "$remote_hash" ]] || {
      echo "API version manifest checksum mismatch on $SSH_REMOTE_HOST" >&2
      exit 1
    }
    ;;
esac

echo "Verified $deploy_mode deployment on $SSH_REMOTE_HOST"
