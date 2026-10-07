#!/usr/bin/env bash
# Run hosts-sync.bash exec without repeating the subcommand.
# Copyright Ilia Ross <ilia@ross.gdn>
# Licensed under the MIT License

set -euo pipefail

# Resolve symlink installations before locating the main command.
script_path="${BASH_SOURCE[0]}"
while [ -L "$script_path" ]; do
	script_dir="$(cd -P "$(dirname "$script_path")" && pwd)"
	script_path="$(readlink "$script_path")"
	[[ "$script_path" == /* ]] || script_path="$script_dir/$script_path"
done
script_dir="$(cd -P "$(dirname "$script_path")" && pwd)"

# Use the main script's argument validation and default running-state filter.
exec bash "$script_dir/hosts-sync.bash" exec "$@"
