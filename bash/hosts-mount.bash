#!/usr/bin/env bash
# Manage persistent, on-demand NFS root mounts for running UTM debug VMs.
# Copyright Ilia Ross <ilia@ross.gdn>
# Licensed under the MIT License

set -e -o pipefail

# Locate the shared library when this script is installed through a symlink.
script_path="${BASH_SOURCE[0]}"
while [ -L "$script_path" ]; do
	script_dir="$(cd -P "$(dirname "$script_path")" && pwd)" || exit 1
	script_path="$(readlink "$script_path")"
	[[ "$script_path" == /* ]] || script_path="$script_dir/$script_path"
done
script_dir="$(cd -P "$(dirname "$script_path")" && pwd)" || exit 1
# shellcheck source-path=SCRIPTDIR
# shellcheck source=hosts-local-lib.bash
source "$script_dir/hosts-local-lib.bash" || exit 1

# Keep one direct map per user, with finite NFS retries for offline guests.
readonly hosts_file="/etc/hosts"
readonly mount_base="$HOME/Mounts"
readonly map_file="/etc/auto_hosts_mount_${UID}"
readonly master_file="/etc/auto_master"
readonly mount_options="-fstype=nfs,vers=3,tcp,resvport,rw,nolocks,noquota,soft,intr,timeo=10,retrans=2,retrycnt=0,deadtimeout=10,nosuid,nodev"
readonly map_header="# Managed by hosts-mount.bash: $mount_base"
# A shared lock protects auto_master, which all users' direct maps depend on.
readonly lock_dir="/var/run/hosts-mount.lock"
task_dir=""
have_lock=0

# usage(): describe registration, removal and preview operations.
usage() {
	cat <<'EOF'
Usage:
  hosts-mount.bash --add-mount HOST [HOST ...] [--dry-run]
  hosts-mount.bash --add-mount --all [--dry-run]
  hosts-mount.bash --remove-mount HOST [HOST ...] [--dry-run]
  hosts-mount.bash --remove-mount --all [--dry-run]
  hosts-mount.bash --list

Use full hostnames; the debug- prefix is optional. Adding requires a running
UTM virtual machine matching a local /etc/hosts entry. Duplicate hostnames and
ambiguous matches are skipped. Removal works while guests are off and affects
only this user's registrations.

Run as your normal macOS user. Saving changes uses sudo and may ask for your
Mac password. Registrations survive reboot. macOS mounts them on access and
may unmount them when idle. Adding also tries each new mount. Accessing an
offline guest can pause or return I/O errors.
--dry-run previews changes without sudo or accessing mount paths.
EOF
}

# fail(message): report an error and stop before further changes.
fail() {
	printf 'Error: %s\n' "$*" >&2
	exit 1
}

# cleanup(): remove only this run's temporary files and acquired lock.
cleanup() {
	# Do not remove a lock owned by another invocation.
	if [ "$have_lock" -eq 1 ]; then
		sudo -n /bin/rmdir "$lock_dir" || true
	fi
	# Help and argument errors can exit before a temporary directory exists.
	if [ -n "$task_dir" ]; then
		rm -f "$task_dir"/*
		rmdir "$task_dir"
	fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# requested(host): select all records or exact hostnames from the arguments.
# Read the parsed all flag and names array; do not match hostname substrings.
requested() {
	local name
	[ "$all" -eq 1 ] && return 0
	for name in "${names[@]}"; do
		[ "$name" = "$1" ] && return 0
	done
	return 1
}

# valid_map(file): require our header and the entry format this script writes.
valid_map() {
	local point options remote extra name
	[ "$(head -1 "$1")" = "$map_header" ] || return 1
	# Accept only entries this script could have generated for this home path.
	while read -r point options remote extra; do
		case "$point" in ""|\#*) continue ;; esac
		name="${point#"$mount_base/"}"
		[ "$point" = "$mount_base/$name" ] && hosts_valid_name "$name" &&
			[ "$options" = "$mount_options" ] && [ -z "$extra" ] &&
			[[ "$remote" == *:/ ]] && hosts_valid_ip "${remote%:/}" || return 1
	done <"$1"
}

# Parse the action before any discovery, authentication or system changes.
action="" all=0 dry_run=0
names=()
while [ "$#" -gt 0 ]; do
	case "$1" in
		--add-mount|--remove-mount|--list)
			[ -z "$action" ] || fail 'Specify only one action.'
			action="$1"
			;;
		--all) all=1 ;;
		--dry-run) dry_run=1 ;;
		--help|-h) usage; exit 0 ;;
		--*) fail "Unknown option: $1" ;;
		*)
			name="${1#debug-}"
			hosts_valid_name "$name" || fail "Invalid hostname: $1"
			names+=( "$name" )
			;;
	esac
	shift
done
# Require macOS and valid map paths before reading configuration.
[ -n "$action" ] || { usage; exit 0; }
[ "$(uname -s)" = Darwin ] || fail 'This script manages macOS autofs mounts.'
[ "$UID" -ne 0 ] || fail 'Run as your normal user, without sudo.'
[[ "$mount_base" =~ ^/[a-zA-Z0-9_./-]+$ ]] && [[ "$mount_base" != *..* ]] ||
	fail 'The home path must use only letters, digits, /, _, - and single dots.'
[ ! -L "$map_file" ] && [ ! -L "$master_file" ] || fail 'Autofs configuration must not be a symlink.'

# Listing reads saved registrations without contacting guests.
if [ "$action" = --list ]; then
	[ "$all" -eq 0 ] && [ "${#names[@]}" -eq 0 ] || fail '--list does not take hosts.'
	# Show the saved map without triggering NFS access.
	if [ -f "$map_file" ]; then
		valid_map "$map_file" || fail "Unrecognized map: $map_file"
		cat "$map_file"
	else
		# A first-time user has no map to list.
		printf 'No mounts registered for %s.\n' "$mount_base"
	fi
	exit 0
fi
# Require an explicit removal/addition scope so a typo cannot imply all hosts.
[ "$all" -eq 0 ] || [ "${#names[@]}" -eq 0 ] || fail 'Use hostnames or --all, not both.'
[ "$all" -eq 1 ] || [ "${#names[@]}" -gt 0 ] || fail 'Specify hostnames or --all.'

# Build a complete proposal in a private local directory before using sudo.
umask 077
task_dir="$(mktemp -d /tmp/hosts-mount.XXXXXX)" || exit 1
# Preserve existing entries for both the proposal and rollback.
if [ -e "$map_file" ]; then
	valid_map "$map_file" || fail "Unrecognized map: $map_file"
	cp "$map_file" "$task_dir/old-map" || exit 1
else
	# Start a new map with an ownership marker for subsequent validation.
	printf '%s\n' "$map_header" >"$task_dir/old-map"
fi
cp "$task_dir/old-map" "$task_dir/new-map" || exit 1
# Keep only added or removed entries here for later mount operations.
: >"$task_dir/changed"

# Adding needs live VM discovery; removal uses the saved map below.
if [ "$action" = --add-mount ]; then
	# UTM must already be open; utmctl otherwise launches the application.
	command -v utmctl >/dev/null 2>&1 || fail 'utmctl is not in PATH.'
	pgrep -x -U "$UID" UTM >/dev/null 2>&1 || fail 'UTM is not running.'
	hosts_timeout 5 utmctl list >"$task_dir/utm" 2>"$task_dir/utm-error" ||
		fail 'Could not list UTM VMs within 5 seconds.'
	# Keep duplicate host records so an address cannot be chosen arbitrarily.
	hosts_local_records "$hosts_file" >"$task_dir/hosts" || exit 1
	cut -f1 "$task_dir/hosts" | sort | uniq -d >"$task_dir/duplicates"
	# Keep stopped VMs too: their names can collide with a running VM's key.
	: >"$task_dir/vms"
	while read -r uuid status name; do
		[[ "$uuid" =~ ^[[:xdigit:]-]{36}$ ]] || continue
		printf '%s\t%s\t%s\n' "$(hosts_vm_key "$name")" "$status" "$uuid" >>"$task_dir/vms"
	done <"$task_dir/utm"

	# Match requested local hosts against the complete VM inventory.
	while IFS=$'\t' read -r host ip kind; do
		requested "$host" || continue
		# Physical local hosts must not be matched to similarly named UTM VMs.
		[ "$kind" = local ] || [ "$kind" = mount ] || continue
		# Map fields must be plain names and literal IPv4 addresses.
		if ! hosts_valid_name "$host" || ! hosts_valid_ip "$ip"; then
			printf 'Warning: skipping invalid host or IPv4 address: %s %s\n' "$host" "$ip" >&2
			continue
		fi
		# A duplicate hostname has no unambiguous NFS destination.
		if grep -Fxq "$host" "$task_dir/duplicates"; then
			printf 'Warning: duplicate hostname %s; not registering it.\n' "$host" >&2
			continue
		fi
		key="$(hosts_host_key "$host")"
		count="$(awk -F '\t' -v k="$key" '$1 == k { n++ } END { print n+0 }' "$task_dir/vms")"
		# Refuse a persistent map that could refer to several guests.
		if [ "$count" -gt 1 ]; then
			printf 'Warning: several UTM VMs map to %s; not registering it.\n' "$host" >&2
			continue
		fi
		# A unique match must also be started before registration.
		if ! awk -F '\t' -v k="$key" '$1 == k && $2 == "started" { found=1 } END { exit !found }' "$task_dir/vms"; then
			printf 'Skipped %s: no matching running UTM VM.\n' "$host"
			continue
		fi
		point="$mount_base/$host"
		# Changing an address requires an explicit remove followed by add.
		if awk -v p="$point" '$1 == p { found=1 } END { exit !found }' "$task_dir/old-map"; then
			printf 'Warning: %s is already registered; remove it before changing its address.\n' "$host" >&2
			continue
		fi
		# Record the new entry and the mount to attempt after autofs reloads.
		printf '%s %s %s:/\n' "$point" "$mount_options" "$ip" >>"$task_dir/new-map"
		printf '%s\t%s\n' "$point" "$ip" >>"$task_dir/changed"
	done <"$task_dir/hosts"
else
	# Removal depends only on saved registrations, never on VM state or hosts.
	printf '%s\n' "$map_header" >"$task_dir/new-map"
	while read -r point options remote; do
		case "$point" in ""|\#*) continue ;; esac
		# Selected entries leave the map and become unmount candidates.
		if requested "${point##*/}"; then
			printf '%s\t%s\n' "$point" "${remote%:/}" >>"$task_dir/changed"
		else
			# Keep every registration outside the requested removal set.
			printf '%s %s %s\n' "$point" "$options" "$remote" >>"$task_dir/new-map"
		fi
	done <"$task_dir/old-map"
fi

# A preview is also useful when no selected VM can be registered.
printf '\nProposed %s:\n' "$map_file"
cat "$task_dir/new-map"
# An empty change set needs neither sudo nor a reload.
if [ ! -s "$task_dir/changed" ]; then
	printf 'No changes. Check exact hostnames and the warnings above.\n'
	exit 0
fi
[ "$dry_run" -eq 0 ] || exit 0

# Refuse existing paths instead of hiding local data or another mount.
if [ "$action" = --add-mount ]; then
	[ ! -L "$mount_base" ] || fail "$mount_base is a symlink."
	while IFS=$'\t' read -r point ip; do
		# Listing the parent detects offline autofs entries without entering them.
		if ! hosts_timeout 5 hosts_mount_path_free "$mount_base" "${point##*/}"; then
			fail "Existing or unresponsive path: $point; nothing was installed."
		fi
	done <"$task_dir/changed"
	mkdir -p "$mount_base" || exit 1
fi

# Lock out concurrent updates and back up both files before replacing them.
sudo -v || exit 1
sudo /bin/mkdir "$lock_dir" || fail "Another update holds $lock_dir; nothing was installed."
have_lock=1
# Detect another writer before replacing an existing map.
if [ -e "$map_file" ]; then
	cmp -s "$map_file" "$task_dir/old-map" || fail 'The map changed during discovery; retry.'
fi
cp "$master_file" "$task_dir/old-master" || exit 1
cp "$task_dir/old-master" "$task_dir/new-master" || exit 1
# Add our direct map once, accepting either supported path spelling.
if ! awk -v map="${map_file##*/}" '$1 == "/-" && ($2 == map || $2 == "/etc/" map) { found=1 } END { exit !found }' "$master_file"; then
	printf '\n/-\t%s\t-nobrowse,nosuid,nodev\n' "${map_file##*/}" >>"$task_dir/new-master"
fi
# Keep timestamped backups after the update.
backup_suffix="$(date +%Y%m%d%H%M%S).$$"
sudo /bin/cp -p "$master_file" "$master_file.hosts-mount.$backup_suffix.bak" || exit 1
# A first installation has no earlier map to back up.
if [ -e "$map_file" ]; then
	sudo /bin/cp -p "$map_file" "$map_file.$backup_suffix.bak" || exit 1
fi

# Install each file atomically; restore the previous map if master install fails.
if ! { sudo /usr/bin/install -o root -g wheel -m 644 "$task_dir/new-map" "$map_file.new" &&
	   sudo /bin/mv -f "$map_file.new" "$map_file"; }; then
	fail 'Could not install the mount map.'
fi
# Restore the map if its corresponding master entry could not be saved.
if ! { sudo /usr/bin/install -o root -g wheel -m 644 "$task_dir/new-master" "$master_file.hosts-mount.new" &&
	   sudo /bin/mv -f "$master_file.hosts-mount.new" "$master_file"; }; then
	sudo /usr/bin/install -o root -g wheel -m 644 "$task_dir/old-map" "$map_file"
	fail 'Could not update auto_master; the previous mount map was restored.'
fi

# Unmount only removed, matching NFS exports. Keep underlying directories intact.
if [ "$action" = --remove-mount ]; then
	while IFS=$'\t' read -r point ip; do
		# Never unmount a different server mounted at the same path.
		if hosts_timeout 5 hosts_nfs_mounted "$point" "$ip"; then
			hosts_timeout 10 sudo -n /sbin/umount -f "$point" ||
				printf 'Warning: could not unmount %s; close open files and retry unmounting.\n' "$point" >&2
		fi
	done <"$task_dir/changed"
fi
# Leave saved configuration in place if the system reload needs a later retry.
hosts_timeout 15 sudo -n /usr/sbin/automount -vc ||
	fail 'Configuration saved, but autofs reload failed or timed out. Run sudo automount -vc to retry.'
printf 'Saved. Backup suffix: %s\n' "$backup_suffix"

# Try each new registration now; failure leaves it available for later access.
if [ "$action" = --add-mount ]; then
	while IFS=$'\t' read -r point ip; do
		# A successful probe verifies the export, not just the directory name.
		if hosts_timeout 5 hosts_mount_probe "$point" "$ip"; then
			printf 'Mounted %s\n' "$point"
		else
			# Registration remains useful when a guest export is not ready yet.
			printf 'Warning: registered %s, but NFS is unavailable. Access it after fixing the VM export.\n' "$point" >&2
		fi
	done <"$task_dir/changed"
fi
