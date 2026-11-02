#!/usr/bin/env bash
# Shared host parsing, VM naming, timed commands and NFS mount checks.
# Copyright Ilia Ross <ilia@ross.gdn>
# Licensed under the MIT License

# hosts_error(message, [prefix]): print errors with red labels on terminals.
# Prepend the optional prefix to each nonempty line, after the error label.
# Shorten Bash's source-file prefix without removing paths from error details.
hosts_error() {
	local message="$1" prefix="${2:-}" line source label='[ERROR]'
	# Redirected diagnostics and NO_COLOR must remain plain text.
	if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
		label=$'\033[91m[ERROR]\033[0m'
	fi
	while IFS= read -r line || [ -n "$line" ]; do
		# Skip blank lines instead of printing empty error labels.
		if [ -z "$line" ]; then
			continue
		fi
		source="${line%%: *}"
		# Bash prefixes its own diagnostics with the sourced script's path.
		if [[ "$source" == */*.bash ]] && [[ "$line" == *': '* ]]; then
			line="${source##*/}: ${line#*: }"
		fi
		printf '%s %s%s\n' "$label" "$prefix" "$line" >&2
	done <<<"$message"
}

# hosts_vm_key(name): map a VM display name to its debug-host key.
hosts_vm_key() {
	local name="$1" os version edition prefix=""
	# Debug names use lowercase OS names and a rounded release number.
	read -r os version _ <<<"$name"
	os="$(printf '%s' "$os" | tr '[:upper:]' '[:lower:]')"
	# Round numeric releases; leave special-purpose version labels unchanged.
	if [[ "$version" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
		version="$(LC_ALL=C printf '%.0f' "$version")"
	fi
	# Interim Ubuntu releases use an "i" suffix in the hosts file.
	if [[ "$name" =~ Ubuntu\ .*\.10|Ubuntu\ [0-9]+\.0[13579] ]]; then
		version="$(printf '%s' "$name" | grep -oE '[0-9]+' | head -1)i"
	fi
	# Webmin and FreeBSD hosts have no edition suffix.
	case "$name" in
		*FreeBSD*|*Webmin*) edition="" ;;
		*Pro*) edition="-pro" ;;
		*) edition="-gpl" ;;
	esac
	# Separate product keys and preserve the shop VM's explicit alias.
	case "$name" in
		*"Rocky 10 (Virtualmin Shop)"*) printf 'local\n'; return ;;
		*Cloudmin*) prefix="cloudmin:" ;;
		*Webmin*) prefix="webmin:" ;;
	esac
	printf '%s%s%s%s\n' "$prefix" "$os" "$version" "$edition"
}

# hosts_is_shop_host(host): recognize the current and legacy Shop hostnames.
hosts_is_shop_host() {
	case "$1" in
		shop.virtualmin.dev|local.virtualmin.dev) return 0 ;;
		*) return 1 ;;
	esac
}

# hosts_host_key(host): distinguish Cloudmin, Webmin and Virtualmin editions.
hosts_host_key() {
	# Both Shop aliases refer to the explicit Virtualmin Shop VM mapping above.
	if hosts_is_shop_host "$1"; then
		printf 'local\n'
		return
	fi
	# The domain separates guests with the same OS and edition labels.
	case "$1" in
		*.cloudmin.*) printf 'cloudmin:%s\n' "${1%%.*}" ;;
		*.webmin.*) printf 'webmin:%s\n' "${1%%.*}" ;;
		*) printf '%s\n' "${1%%.*}" ;;
	esac
}

# hosts_local_records(file, [raw=0]): print host, IP and segment kind, tab-separated.
# raw=1 retains debug- and trailing * for sync's SSH alias handling.
# Keep duplicate records so callers can reject ambiguous mount destinations.
# Kinds: remote, physical (local SSH), local VM, or mount (NFS required).
hosts_local_records() {
	LC_ALL=C awk -v raw="${2:-0}" '
		/^[[:space:]]*#[[:space:]]*Segment[[:space:]]*:/ {
			kind = "remote"
			# The mount marker also identifies a local VM segment.
			if ($0 ~ /\[auto-local-mount\]/) kind = "mount"
			# Older local markers and UTM headers retain their meaning.
			else if ($0 ~ /\[auto-local\]/ ||
			         $0 ~ /:[[:space:]]*UTM([[:space:]]|$)/) kind = "local"
			# Minisforum is local hardware, not a guest in the VM inventory.
			if (kind == "local" &&
			    tolower($0) ~ /:[[:space:]]*minisforum([[:space:]]|$)/) kind = "physical"
			next
		}
		# Comments and records disabled by a trailing bare # are not hosts.
		/^[[:space:]]*#/ || /#[[:space:]]*$/ { next }
		# Skip unrelated records before splitting potentially long alias lists.
		!index($0, "debug-") { next }
		{
			# Remove inline comments, including those attached to an alias.
			sub(/#.*/, "")
			# Ignore the address field and read only active debug aliases.
			for (i = 2; i <= NF; i++) {
				# Several domains can contribute debug aliases on the same row.
				if ($i ~ /^debug-/) {
					host = $i
					# Mount callers need plain names; sync retains the raw alias.
					if (!raw) {
						host = substr(host, 7)
						sub(/\*$/, "", host)
					}
					printf "%s\t%s\t%s\n", host, $1, kind ? kind : "remote"
				}
			}
		}
	' "$1"
}

# hosts_valid_name(host): accept a plain hostname, never a path or map syntax.
hosts_valid_name() {
	[[ "$1" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] &&
		[[ "$1" != *..* ]] && [ "${#1}" -le 253 ]
}

# hosts_valid_ip(ip): accept an IPv4 address for a literal NFS server address.
hosts_valid_ip() {
	local part parts
	[[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
	# Parse octets as decimal even when a hosts entry contains leading zeroes.
	IFS=. read -r -a parts <<<"$1"
	for part in "${parts[@]}"; do
		[ "${#part}" -le 3 ] && [ "$((10#$part))" -le 255 ] || return 1
	done
}

# hosts_valid_timeout(seconds): accept whole seconds from 1 through 86400.
hosts_valid_timeout() {
	[[ "$1" =~ ^[1-9][0-9]*$ ]] && [ "${#1}" -le 5 ] && [ "$1" -le 86400 ]
}

# hosts_timeout(seconds, command, [args...]): limit a worker's runtime.
# A separate process group lets the deadline stop rsync children as well.
# Do not wait after SIGKILL: a kernel-blocked NFS process may not exit at once.
hosts_timeout() (
	local limit="$1" worker start status
	shift
	hosts_valid_timeout "$limit" || return 2
	# Give the worker its own process group, then return to normal job handling.
	set -m
	( set +m; "$@" ) &
	worker=$!
	set +m
	# Forward cancellation to the worker and any transfer subprocesses.
	trap 'kill -TERM -- "-$worker" 2>/dev/null; exit 130' INT
	trap 'kill -TERM -- "-$worker" 2>/dev/null; exit 143' TERM HUP
	start=$SECONDS
	while kill -0 "$worker" 2>/dev/null; do
		# Return on deadline without waiting for blocked kernel I/O to finish.
		if [ "$((SECONDS - start))" -ge "$limit" ]; then
			kill -TERM -- "-$worker" 2>/dev/null || true
			sleep 0.2
			kill -KILL -- "-$worker" 2>/dev/null || true
			return 124
		fi
		sleep 0.1
	done
	# Preserve the command's exit code when it finishes within the deadline.
	wait "$worker" 2>/dev/null
	status=$?
	return "$status"
)

# hosts_nfs_mounted(point, ip): read NFS mount metadata from the kernel.
# Require the expected root export and soft, interruptible NFS operations.
# Invoke nfsstat without a path; resolving an offline mount path can block.
hosts_nfs_mounted() {
	/usr/bin/nfsstat -m 2>/dev/null | awk -v header="$1 from $2:/" '
		# Read effective parameters for the exact server and mountpoint only.
		/^[^[:space:]].* from / { active = ($0 == header); current = 0 }
		/^[[:space:]]*-- / { current = /Current mount parameters:/ }
		active && current {
			# Original options can differ from the options currently in effect.
			if ($0 ~ /[,[:space:]]soft([,[:space:]]|$)/) soft = 1
			# Both options are required before a caller may access the mount.
			if ($0 ~ /[,[:space:]]intr([,[:space:]]|$)/) intr = 1
		}
		END { exit !(soft && intr) }
	'
}

# hosts_capture(seconds, command, [args...]): capture both streams with a timeout.
# A temporary file keeps a stalled child from holding a capture pipe open.
# Set hosts_capture_output on success; clear it on failure. Return the status.
hosts_capture() {
	local output_file status
	hosts_capture_output=""
	output_file="$(mktemp /tmp/hosts-discovery.XXXXXX)" || return 1
	# Collect diagnostics without leaving a pipe attached to a stalled child.
	hosts_timeout "$@" >"$output_file" 2>&1
	status=$?
	hosts_capture_output="$(cat "$output_file")"
	rm -f "$output_file"
	# Do not let partial output from a failed lookup select VM targets.
	if [ "$status" -ne 0 ]; then
		printf 'Warning: VM discovery failed (exit %s): %s\n' "$status" "$hosts_capture_output" >&2
		hosts_capture_output=""
	fi
	return "$status"
}

# hosts_mount_registered(point, ip): check only our persistent autofs map.
hosts_mount_registered() {
	local map="/etc/auto_hosts_mount_${UID}"
	[ -f "$map" ] || return 1
	awk -v point="$1" -v remote="$2:/" '
		$1 == point && $3 == remote { found = 1 }
		END { exit !found }
	' "$map"
}

# hosts_mount_path_free(base, name): check names without entering child mounts.
# Offline autofs entries can fail test -e despite reserving a directory name.
hosts_mount_path_free() {
	[ -e "$1" ] || return 0
	[ -d "$1" ] || return 1
	/bin/ls -1A "$1" | awk -v name="$2" '
		$0 == name { found = 1 }
		END { exit found }
	'
}

# hosts_mount_probe(point, ip): trigger a known mount and verify its identity.
# Call through hosts_timeout because even a directory check can block on NFS.
hosts_mount_probe() {
	local point="$1" ip="$2"
	hosts_valid_ip "$ip" || return 1
	# Do not trigger an arbitrary directory or an unrelated autofs entry.
	if ! hosts_nfs_mounted "$point" "$ip" &&
	   ! hosts_mount_registered "$point" "$ip"; then
		return 1
	fi
	# Test the service before touching an autofs path for a powered-off VM.
	/usr/bin/nc -G 2 -w 2 -z "$ip" 2049 >/dev/null 2>&1 || return 1
	# Access triggers autofs; verify the resulting mount before any file copy.
	[ ! -L "$point" ] && [ ! -L "$point/root" ] &&
		[ -d "$point/root" ] || return 1
	hosts_nfs_mounted "$point" "$ip"
}

# hosts_safe_target(relative_path): reject symlinks and parent-path traversal.
# Linux absolute symlinks would otherwise resolve against the Mac filesystem.
# The caller must enter the verified mount and put this check under a deadline.
hosts_safe_target() {
	local part path="." parts
	case "$1" in ""|/*|..|../*|*/../*|*/..) return 1 ;; esac
	# Check each destination component, including any ancestor directories.
	IFS=/ read -r -a parts <<<"$1"
	for part in "${parts[@]}"; do
		path="$path/$part"
		[ ! -L "$path" ] || return 1
	done
}
