#!/usr/bin/env bash
# hosts-sync.bash (https://github.com/iliaross/script-stash)
# Copyright Ilia Ross <ilia@ross.gdn>
# Licensed under the MIT License
#
# Sync Git projects to debug-* hosts or run explicit maintenance commands.
# File sync to local VMs prefers NFS; --ssh bypasses mount checks.
# Explicit commands always use SSH. Password-based SSH reads DEBUG_SSHPASS.
# Run with --help for named options and examples.

# Include discovery and setup in the final wall-clock duration.
sync_started_at=$SECONDS

# Resolve symlink installations before loading the shared VM and NFS helpers.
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

readonly hosts_file="/etc/hosts"
readonly git_home="${HOME}/Git"

readonly sed_cmd="sed"
readonly rsync_cmd="rsync"
readonly ssh_cmd="ssh"
readonly sshpass_cmd="sshpass"
readonly nohup_cmd="nohup"

readonly default_user="root"
# Keep SSH failures visible while suppressing routine connection notices.
readonly sshnocheck='-o ConnectTimeout=2 -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR'

# Mount probes and transfers have independent deadlines.
for mount_timeout in "${HOSTS_SYNC_MOUNT_TIMEOUT:-5}" "${HOSTS_SYNC_MOUNT_TRANSFER_TIMEOUT:-120}"; do
	# Reject invalid timeouts before checking any guests.
	if ! hosts_valid_timeout "$mount_timeout"; then
		printf 'Error: mount timeouts must be whole seconds from 1 through 86400.\n' >&2
		exit 1
	fi
done

# Zero disables sharing; positive values bound idle connection lifetime.
ssh_persist="${HOSTS_SYNC_SSH_PERSIST:-15}"
# Reject invalid idle durations before any host selection or socket creation.
if [ "$ssh_persist" != 0 ] && ! hosts_valid_timeout "$ssh_persist"; then
	printf 'Error: HOSTS_SYNC_SSH_PERSIST must be 0 or whole seconds from 1 through 86400\n' >&2
	exit 1
fi

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
	use_color=1
else
	use_color=0
fi

color() {
	local c="$1" s="$2"
	if [ "$use_color" -eq 0 ]; then
		printf '%s' "$s"
		return
	fi
	local code=""
	case "$c" in
		reset)   code=0 ;;
		bold)    code=1 ;;
		dim)     code=2 ;;
		red)     code=91 ;;
		green)   code=92 ;;
		yellow)  code=93 ;;
		blue)    code=94 ;;
		magenta) code=95 ;;
		cyan)    code=96 ;;
		gray)    code=90 ;;
		output)  code='30;47' ;;
		badge_success) code='92;48;5;22' ;;
		badge_warning) code='93;48;5;58' ;;
		badge_danger)  code='91;48;5;52' ;;
		badge_neutral) code='90;48;5;236' ;;
		*)       printf '%s' "$s"; return ;;
	esac
	printf '\033[%sm%s\033[0m' "$code" "$s"
}

badge() {
	local kind="$1" label="$2"
	local padded

	padded="$(printf '%-7s' "$label")"

	if [ "$use_color" -eq 0 ]; then
		printf '%s' "$padded"
		return
	fi

	case "$kind" in
		success) color badge_success "$padded" ;;
		warning) color badge_warning "$padded" ;;
		danger)  color badge_danger "$padded" ;;
		*)       color badge_neutral "$padded" ;;
	esac
}

section() {
	local title="$1"
	local bar
	bar=$(printf '%*s' $(( ${#title} + 4 )) '' | tr ' ' '-')
	printf '%s\n%s\n%s\n' \
		"$(color gray "$bar")" \
		"$(color bold "| $title |")" \
		"$(color gray "$bar")"
}

trim() {
	$sed_cmd -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

in_list() {
	local needle="$1"; shift || true
	for x in "$@"; do
		[ "$x" = "$needle" ] && return 0
	done
	return 1
}

git_rel_from_arg() {
	local path_arg="$1"
	local rel=""

	[ -z "$path_arg" ] && return 1

	case "$path_arg" in
		~/*) path_arg="${HOME}/${path_arg#~/}" ;;
	esac

	case "$path_arg" in
		"$git_home"/*)
			rel="${path_arg#"${git_home}/"}"
			;;
		/*)
			return 1
			;;
		*)
			rel="${project_rel}/${path_arg}"
			;;
	esac

	while [[ "$rel" == ./* ]]; do
		rel="${rel#./}"
	done
	rel="${rel//\/.\//\/}"
	rel="${rel%/}"

	case "$rel" in
		".."|../*|*/../*|*/..)
			return 1
			;;
	esac

	[ -n "$rel" ] || return 1
	printf '%s\n' "$rel"
}

# find_project_root_rel(context_rel): find the enclosing repository below Git.
# A .git file also marks a worktree. Unversioned trees retain the flat layout.
find_project_root_rel() {
	local context_rel="$1" dir="$git_home/$1"
	while [ "$dir" != "$git_home" ]; do
		# Stop at the nearest repository, even inside a grouping directory.
		if [ -d "$dir/.git" ] || [ -f "$dir/.git" ]; then
			printf '%s\n' "${dir#"$git_home/"}"
			return 0
		fi
		dir="${dir%/*}"
	done
	printf '%s\n' "${context_rel%%/*}"
}

find_module_source_rel() {
	local context_rel="$1"
	local context_path="$git_home/$context_rel"
	local dir=""
	local module=""

	if [ -d "$context_path" ]; then
		dir="$context_path"
	else
		dir="${context_path%/*}"
	fi

	while [ -n "$dir" ] && [ "$dir" != "$git_home" ] && [ "$dir" != "/" ]; do
		if [ -f "$dir/module.info" ] || [ -f "$dir/module.info.dist" ]; then
			printf '%s\n' "${dir#"${git_home}/"}"
			return 0
		fi
		[ "$dir" = "$git_home/$project_root_rel" ] && break
		dir="${dir%/*}"
	done

	# Use the logical project name for routing, without its grouping folders.
	case "$project_root${context_rel#"$project_root_rel"}" in
		webmin/*/*)
			module="${context_rel#"$project_root_rel/"}"
			module="${module%%/*}"
			[ -n "$module" ] && printf '%s/%s\n' "$project_root_rel" "$module" && return 0
			;;
		usermin/*/*)
			module="${context_rel#"$project_root_rel/"}"
			module="${module%%/*}"
			[ -n "$module" ] && printf '%s/%s\n' "$project_root_rel" "$module" && return 0
			;;
	esac

	if [ "$project_root" != "webmin" ] && [ "$project_root" != "usermin" ]; then
		# Cloudmin Pro extends server-manager without its own module.info.
		if [ -f "$git_home/$project_root_rel/module.info" ] || \
		   [ -f "$git_home/$project_root_rel/module.info.dist" ] || \
		   [ "$project_root" = "cloudmin-pro" ]; then
			printf '%s\n' "$project_root_rel"
			return 0
		fi
	fi

	return 1
}

get_host_port() {
	local key="$1"
	local i
	for (( i = 0; i < ${#host_ports_keys[@]}; i++ )); do
		if [ "${host_ports_keys[$i]}" = "$key" ]; then
			printf '%s\n' "${host_ports_vals[$i]}"
			return 0
		fi
	done
	return 1
}

get_host_ip() {
	local key="$1"
	local i
	for (( i = 0; i < ${#host_ips_keys[@]}; i++ )); do
		if [ "${host_ips_keys[$i]}" = "$key" ]; then
			printf '%s\n' "${host_ips_vals[$i]}"
			return 0
		fi
	done
	return 1
}

# usage(): describe the two operations and their independent selection options.
usage() {
	cat <<'EOF'
Usage:
  hosts-sync.bash sync --project DIR [--file PATH] [--module] [options]
  hosts-sync.bash exec [options] -- COMMAND [ARG ...]

Selection (shared by sync and exec):
  --running       Select running local VMs, Minisforum and remote hosts (default).
  --all           Include local VMs without checking their running state.
  --local         Select only hosts in local segments.
  --host HOST     Match an exact full hostname or its first label.
  --match TEXT    Match a literal substring of a hostname.

File sync:
  --project DIR   Project or context directory under ~/Git.
  --file PATH     Copy one path relative to DIR, or an absolute path under it.
  --module        Copy the module containing DIR or --file PATH.
  --ssh           Use SSH directly, including hosts marked [auto-local-mount].
  --copy-links    Copy the contents of source symlinks.

Commands:
  Use -- before the command. Arguments are passed as literal command arguments.
  For shell syntax, use -- sh -c '...'. Single-word maintenance commands are
  upgrade-packages, sync-time and sync-ssl.

Examples:
  hosts-sync.bash sync --project ~/Git/webmin --host alma10-pro
  hosts-sync.bash sync --project ~/Git/webmin --file mysql/index.cgi --module --ssh
  hosts-sync.bash sync --project ~/Git/webmin --all --match synology.gdn
  hosts-sync.bash exec --local -- upgrade-packages
  hosts-sync.bash exec --host alma10-pro -- systemctl restart webmin usermin

On macOS, --running selects local VMs only when UTM reports them as started,
even if they have saved or active mounts. This applies to sync and exec.
Minisforum [auto-local] hosts use SSH and do not require a running UTM VM.
Use --all to skip VM discovery.

File sync to local VMs tries NFS first, then SSH if no usable mount is found.
Hosts marked [auto-local-mount] are skipped instead of falling back to SSH.
--ssh bypasses NFS for every host. A failed NFS copy is never retried over SSH.
Use --ssh for large module or project copies; NFS is optional for single files.
SSH file sync keeps idle connections for 15 seconds. Set HOSTS_SYNC_SSH_PERSIST
to another number of seconds to change this, or to 0 to disable reuse.
The old positional/empty-argument interface is no longer supported.
EOF
}

# argument_error(message): reject invalid input before discovery or transfers.
argument_error() {
	printf 'Error: %s\nRun %s --help for usage.\n' "$1" "${0##*/}" >&2
	exit 2
}

# shell_single_quote(value): protect one argument for a POSIX guest shell.
shell_single_quote() {
	printf "'"
	printf '%s' "$1" | "$sed_cmd" "s/'/'\\\\''/g"
	printf "'"
}

# Parse options directly instead of searching file names or command text.
action="${1:-}"
case "$action" in
	--help|-h) usage; exit 0 ;;
	"")
		[ "$#" -eq 0 ] || argument_error 'Empty positional arguments are no longer supported.'
		usage; exit 0
		;;
	sync|exec) shift ;;
	*) argument_error 'Start with sync or exec; use named options instead of positional arguments.' ;;
esac
project_arg="" single_file_name="" target_name="" domain_filter=""
# File sync and explicit commands share host selectors and have separate inputs.
sshcmd="" sshcmd_display="" exec_action="" running_mode=1 selection_set=0 local_only=0
single_file_sync=0 module_sync=0 copy_links=0 sync_ssh=0
command_args=()
while [ "$#" -gt 0 ]; do
	case "$1" in
		--help|-h) usage; exit 0 ;;
		--project=*|--file=*|--host=*|--match=*)
			# Normalize equals syntax so value validation has one implementation.
			option="${1%%=*}" value="${1#*=}"
			shift
			set -- "$option" "$value" "$@"
			;;
	esac
	case "$1" in
		--project|--file|--host|--match)
			# Reject absent values before consuming the following option.
			[ "$#" -ge 2 ] && [ -n "$2" ] && [[ "$2" != --* ]] ||
				argument_error "Missing value for $1."
			case "$1" in
				--project) [ -z "$project_arg" ] || argument_error 'Specify --project once.'; project_arg="$2" ;;
				--file) [ "$single_file_sync" -eq 0 ] || argument_error 'Specify --file once.'; single_file_sync=1; single_file_name="$2" ;;
				--host)
					[ -z "$target_name" ] || argument_error 'Specify --host once.'
					target_name="${2#debug-}"
					[ -n "$target_name" ] || argument_error 'Specify a hostname after debug-.'
					;;
				--match) [ -z "$domain_filter" ] || argument_error 'Specify --match once.'; domain_filter="$2" ;;
			esac
			shift 2
			;;
		--running|--all)
			# Conflicting selectors must not silently change the target set.
			[ "$selection_set" -eq 0 ] || argument_error 'Use only one of --running and --all.'
			selection_set=1
			[ "$1" != --all ] || running_mode=0
			shift
			;;
		--local) local_only=1; shift ;;
		--module) module_sync=1; shift ;;
		--ssh) sync_ssh=1; shift ;;
		--copy-links) copy_links=1; shift ;;
		--)
			# Keep command arguments intact, including words starting with dashes.
			[ "$action" = exec ] || argument_error 'Commands are only accepted by exec.'
			shift
			command_args=( "$@" )
			break
			;;
		*) argument_error "Unknown argument: $1" ;;
	esac
done

# File options never silently turn a maintenance command into a transfer.
if [ "$action" = exec ]; then
	[ -z "$project_arg" ] && [ "$single_file_sync" -eq 0 ] &&
		[ "$module_sync" -eq 0 ] && [ "$copy_links" -eq 0 ] && [ "$sync_ssh" -eq 0 ] ||
		argument_error 'exec does not accept file-sync options.'
	[ "${#command_args[@]}" -gt 0 ] && [ -n "${command_args[0]}" ] ||
		argument_error 'Provide a command after --.'
	# Maintenance aliases apply only when explicitly invoked on their own.
	[ "${#command_args[@]}" -ne 1 ] || exec_action="${command_args[0]}"
	for argument in "${command_args[@]}"; do
		# Leave ordinary words readable; quote everything with shell meaning.
		if [[ "$argument" =~ ^[a-zA-Z0-9_./:=+-]+$ ]]; then
			quoted_argument="$argument"
		else
			# Quote shell syntax so it reaches the guest as one literal argument.
			quoted_argument="$(shell_single_quote "$argument")"
		fi
		sshcmd="${sshcmd:+$sshcmd }$quoted_argument"
		# Summarize embedded scripts only in the preview; send every byte.
		if [[ "$argument" == *$'\n'* ]] || [ "${#argument}" -gt 200 ]; then
			quoted_argument="'[argument omitted: ${#argument} characters]'"
		fi
		sshcmd_display="${sshcmd_display:+$sshcmd_display }$quoted_argument"
	done
else
	# A project is required even when --file supplies an absolute path.
	[ -n "$project_arg" ] || argument_error 'sync requires --project DIR.'
fi

# Arguments and mode
section "Arguments and mode"

# A sync context must name an existing directory below the Git workspace.
# exec has no project context and cannot enter file-copy mode accidentally.
project_abs="${project_arg%/}"
project_rel=""
project_root_rel=""
# Only file transfers need a local source directory.
if [ "$action" = sync ]; then
	case "$project_abs" in
		\~/*) project_abs="$HOME/${project_abs#\~/}" ;;
	esac
	case "$project_abs" in
		"$git_home"/?*) project_rel="${project_abs#"$git_home/"}" ;;
		*) argument_error "--project must name a directory below $git_home." ;;
	esac
	case "$project_rel" in
		..|../*|*/../*|*/..) argument_error 'Project paths must not contain .. components.' ;;
	esac
	[ -d "$project_abs" ] || argument_error "Project directory does not exist: $project_abs"
	project_root_rel="$(find_project_root_rel "$project_rel")"
fi
# Show the resolved project and shared selectors before host discovery.
project_root="${project_root_rel##*/}"
pretty_git_home="${git_home/$HOME/~}"
pretty_project="${project_abs/$HOME/~}"
# Explicit commands have no local project to display.
if [ -n "$pretty_project" ]; then
	printf "Project : %s\n" "$(color cyan "$pretty_project")"
fi
printf "Running : %s\n" "$(color cyan "$([ "$running_mode" -eq 1 ] && echo yes || echo no)")"
printf "Target  : %s\n" "$(color cyan "${target_name:-<all>}")"
# Show optional selectors only when the caller supplied a value.
if [ -n "$domain_filter" ]; then
	printf "Match   : %s\n" "$(color cyan "$domain_filter")"
fi
# Module selection applies to file sync, never to explicit commands.
if [ "$action" = sync ]; then
	printf "Module  : %s\n" "$(color cyan "$([ "$module_sync" -eq 1 ] && echo yes || echo no)")"
fi
# Show an explicit transport override before selecting or contacting hosts.
if [ "$sync_ssh" -eq 1 ]; then
	printf 'Via     : %s\n' "$(color cyan SSH)"
fi
printf '\n'

# Project details apply only to file transfers.
if [ "$action" = sync ]; then
	section "Project detection"
	printf "Git home : %s\n" "$(color cyan "$pretty_git_home")"
	printf "Project  : %s\n" "$(color cyan "$pretty_project")"
	printf "Root     : %s\n\n" "$(color cyan "$project_root")"
fi

# Debug-bash should never sync
if [ "$project_root" = "debug-bash" ]; then
	printf "%s\n" "$(color yellow "Project root 'debug-bash' is configured to not sync. Exiting.")"
	exit 0
fi

# Project-specific routing overrides
project_only_server_key=""
project_target_override=""

case "$project_root" in
	rostovtsev.io)
		project_only_server_key="kali"
		project_target_override="var/www/html"
		;;
esac

# Rsync / mode / source
rsyncdefflags="-rvz"
rsyncextraflags=""
rsyncdefexcludeflags="--exclude=*.wbt.gz* --exclude=*.css.gz* --exclude=*.js.gz* --exclude=.git --exclude=.git-data --exclude=.scripts --exclude=.art --exclude=node_modules --exclude=*.fuse_* --exclude=.build --exclude=.backups --exclude=.vscode"

# Resolve module context first; otherwise select one path or the entire project.
module_source_rel=""
module_context_rel=""
# Module mode uses the selected file or directory to locate its module root.
if [ "$module_sync" -eq 1 ]; then
	module_context_arg="$single_file_name"

	# An explicit --file overrides the directory used to find the module.
	if [ -n "$module_context_arg" ]; then
		# Reject traversal and absolute paths outside the Git directory.
		if ! module_context_rel="$(git_rel_from_arg "$module_context_arg")"; then
			printf "%s\n" "$(color red "Error: Module context path must be inside '$git_home'.")" >&2
			exit 1
		fi
	else
		# Without --file, search from the supplied project/context directory.
		module_context_rel="$project_rel"
	fi

	# A module search must stay within the selected repository.
	case "$module_context_rel" in
		"$project_root_rel"|"$project_root_rel"/*)
			;;
		*)
			printf "%s\n" "$(color red "Error: Module context path must be inside project root '$project_root'.")" >&2
			exit 1
			;;
	esac

	# Never fall back to copying the whole project when module detection fails.
	if ! module_source_rel="$(find_module_source_rel "$module_context_rel")"; then
		printf "%s\n" "$(color red "Error: Could not detect a module directory for '$module_context_rel'.")" >&2
		exit 1
	fi

	# Add a trailing slash to copy the detected module's contents.
	project_source_rel="$module_source_rel"
	source_rel="${project_source_rel}/"
	mode_label="module"
elif [ "$single_file_sync" -eq 1 ]; then
	# Keep a single-file source below the exact editor context directory.
	project_source_rel="$project_rel"
	source_rel="$(git_rel_from_arg "$single_file_name")" ||
		argument_error 'File paths must stay inside the project context.'
	case "$source_rel" in
		"$project_rel"/*) ;;
		*) argument_error 'File paths must stay inside the project context.' ;;
	esac
	mode_label="single"
else
	# With neither narrowing option, copy from the repository root.
	project_source_rel="$project_root_rel"
	source_rel="${project_source_rel}/"
	mode_label="full"
fi

# Ignore source symlinks unless copying their contents was explicitly requested.
rsyncextraflags="--no-links"

# Keep transfer details with the project section; exec has no source tree.
if [ "$action" = sync ]; then
	printf "Mode     : %s\n" "$(color cyan "$mode_label")"
	printf "Source   : %s\n" "$(color cyan "$source_rel")"
	printf "Rsync    : %s\n\n" "$(color cyan "$rsyncdefflags $rsyncextraflags")"
fi

# Keep the running inventory separate from hosts-file parsing.
declare -a incl_instances
declare -a incl_instances_lemp
incl_instances=()
incl_instances_lemp=()

# add_running_instance(name): record a running VM by its shared host key.
# Product prefixes keep Cloudmin and Webmin separate from Virtualmin.
add_running_instance() {
	local name="$1"
	local running_key
	running_key="$(hosts_vm_key "$name")"

	incl_instances+=( "$running_key" )
	# Nginx projects also require a matching web-server variant.
	if echo "$name" | grep -q "Nginx"; then
		incl_instances_lemp+=( "$running_key" )
	fi
}

# host_running_key(host): use the same product key as VM discovery.
host_running_key() {
	hosts_host_key "$1"
}

# Mount-only runs need no credentials. Read the password only on the SSH path.
password=""

# Parallel arrays retain each alias's address and optional SSH port on Bash 3.2.
declare -a host_ports_keys
declare -a host_ports_vals
declare -a host_ips_keys
declare -a host_ips_vals
declare -a debug_hosts_all
declare -a local_bases
host_ports_keys=()
host_ports_vals=()
host_ips_keys=()
host_ips_vals=()
debug_hosts_all=()
local_bases=()
physical_hosts=()
mount_only_hosts=()
duplicate_host_names=()
seen_host_names=()

# Show the scan before parsing or VM discovery can delay the output.
section "Scanning local hosts file"

# One awk pass emits only debug aliases, addresses and segment policy.
# Long DNS alias lists never reach Bash, and duplicate checks reuse this pass.
while IFS=$'\t' read -r tok ip_field segment_kind; do
	# Queue each raw alias once while retaining its first address and SSH port.
	if ! in_list "$tok" "${debug_hosts_all[@]}"; then
		debug_hosts_all+=( "$tok" )
		host_ips_keys+=( "$tok" )
		host_ips_vals+=( "$ip_field" )
		# Legacy aliases may encode a port, such as debug-cloud-IP:2222-alma.
		if [[ "$tok" =~ ^debug-[^:[:space:]]*:([0-9]{1,5})[^[:space:]]*$ ]]; then
			port="${BASH_REMATCH[1]}"
			# Ignore out-of-range port suffixes.
			if (( port >= 1 && port <= 65535 )); then
				host_ports_keys+=( "$tok" )
				host_ports_vals+=( "$port" )
			fi
		fi
	fi

	server_fqdn="${tok#debug-}"
	server_fqdn="${server_fqdn%\*}"
	# A repeated name, including one with a display marker, is ambiguous.
	if in_list "$server_fqdn" "${seen_host_names[@]}"; then
		duplicate_host_names+=( "$server_fqdn" )
	else
		# Keep the first occurrence for duplicate detection on later records.
		seen_host_names+=( "$server_fqdn" )
	fi

	# Segment policy still applies when an alias also occurs in another block.
	if [ "$segment_kind" != remote ] && [ -n "$server_fqdn" ]; then
		# Local membership uses full hostnames across product domains.
		if ! in_list "$server_fqdn" "${local_bases[@]}"; then
			local_bases+=( "$server_fqdn" )
		fi
		# Physical machines stay eligible for --local without a VM match.
		if [ "$segment_kind" = physical ]; then
			physical_hosts+=( "$server_fqdn" )
		fi
		# Keep the mount requirement when aliases appear in several segments.
		# --ssh overrides this transfer policy after duplicate-name checks.
		if [ "$segment_kind" = mount ]; then
			mount_only_hosts+=( "$server_fqdn" )
		fi
	fi
done < <(hosts_local_records "$hosts_file" 1)

# An empty hosts file selection is a no-op, not a discovery error.
if [ "${#debug_hosts_all[@]}" -eq 0 ]; then
	printf "%s\n" "$(color yellow "No debug-* hosts found in $hosts_file")"
	exit 0
fi

# Print discovered aliases before querying running guests.
display_debug_hosts=()
for h in "${debug_hosts_all[@]}"; do
	s="${h#debug-}"
	s="${s%\*}"
	display_debug_hosts+=( "$s" )
done

printf "Found all debug hosts:\n    %s\n" \
	"$(color gray "${display_debug_hosts[*]}")"

# macOS local VM selection uses only UTM; Linux keeps its libvirt inventory.
if [ "$running_mode" -eq 1 ]; then
	# UTM is the sole source of local running state on macOS.
	if [ "$(uname -s)" = Darwin ]; then
		# utmctl launches UTM, so discovery requires the app to be open already.
		if command -v utmctl >/dev/null 2>&1 && pgrep -x -U "$UID" UTM >/dev/null 2>&1; then
			printf 'Discovery : %s\n' "$(color gray 'Checking running UTM virtual machines ..')"
			hosts_capture 5 utmctl list
			while read -r _ utm_status utm_name; do
				[ "$utm_status" = started ] || continue
				add_running_instance "$utm_name"
			done <<<"$hosts_capture_output"
		fi
	elif command -v virsh >/dev/null 2>&1; then
		# libvirt lists active guests by default; skip its two header lines.
		printf 'Discovery : %s\n' "$(color gray 'Checking running libvirt virtual machines ..')"
		hosts_capture 5 virsh list --title
		line_counter=0
		while IFS= read -r line; do
			((line_counter++))
			[ "$line_counter" -le 2 ] && continue
			add_running_instance "$(echo "$line" | awk '{print substr($0, index($0,$4))}')"
		done <<<"$hosts_capture_output"
	fi
fi

# Select hosts that will actually be synced
declare -a selected_hosts
selected_hosts=()

for h in "${debug_hosts_all[@]}"; do
	server_raw="$h"
	server_no_debug="${server_raw#debug-}"
	server_no_star="${server_no_debug%\*}"
	server="$server_no_star"
	server_key="${server%%.*}"
	server_running_key="$(host_running_key "$server")"
	
	is_local=0
	# Local membership includes both VM segments and physical Minisforum hosts.
	if [ "${#local_bases[@]}" -ne 0 ] && in_list "$server" "${local_bases[@]}"; then
		is_local=1
	fi

	# --local selects hosts by segment, without inferring machine type.
	[ "$local_only" -eq 0 ] || [ "$is_local" -eq 1 ] || continue

	# Match literal text in either the display hostname or original debug alias.
	if [ -n "$domain_filter" ]; then
		case "$server" in
			*"$domain_filter"*) ;;
			*)
				case "$server_raw" in
					*"$domain_filter"*) ;;
					*) continue ;;
				esac
				;;
		esac
	fi

	# Full hostnames distinguish products; short names select matching OS
	# labels.
	if [ -n "$target_name" ] && [ "$server" != "$target_name" ] && [ "$server_key" != "$target_name" ]; then
		continue
	fi

	# Apply any project-specific host restriction before probing mounts.
	if [ -n "$project_only_server_key" ] && [ "$server_key" != "$project_only_server_key" ]; then
		continue
	fi

	# Saved mounts and stale NFS metadata do not prove a guest is running.
	# Apply the same VM filter before either transport; physical hosts bypass it.
	if [ "$running_mode" -eq 1 ] && [ "$is_local" -eq 1 ] &&
	   ! in_list "$server" "${physical_hosts[@]}"; then
		# An empty inventory cannot confirm any local guest is running.
		if [ "${#incl_instances[@]}" -eq 0 ]; then
			continue
		fi
		# Match product as well as OS and edition.
		if ! in_list "$server_running_key" "${incl_instances[@]}"; then
			continue
		fi
	fi

	# Shop files belong only on the current or legacy Shop alias.
	if [ "$project_root" = "shop.virtualmin.com" ] && ! hosts_is_shop_host "$server"; then
		continue
	fi

	# Pro sources normally require a Pro alias; Shop is an explicit exception.
	if [ "$project_root" = "virtualmin-pro" ]; then
		# Check the Shop exception only when the edition marker is absent.
		if ! printf '%s\n' "$server_raw" | grep -q -- '-pro'; then
			# Ordinary GPL hosts must never receive Pro sources.
			if ! hosts_is_shop_host "$server"; then
				continue
			fi
		fi
	fi

	# Cloudmin GPL is shared by both editions; Pro adds files below pro/.
	if [ "$project_root" = "cloudmin-pro" ] && ! printf '%s\n' "$server_raw" | grep -q -- '-pro'; then
		continue
	fi

	# Use known Nginx variants to narrow Nginx-specific projects.
	if printf '%s\n' "$project_root" | grep -q 'nginx'; then
		# An absent Nginx inventory leaves the existing host selection intact.
		if [ "${#incl_instances_lemp[@]}" -ne 0 ] && ! in_list "$server_running_key" "${incl_instances_lemp[@]}"; then
			continue
		fi
	fi

	selected_hosts+=( "$server_raw" )
done

# Pretty list of selected hosts (without "debug-" and "*")
display_hosts=()
for h in "${selected_hosts[@]}"; do
	s="${h#debug-}"
	s="${s%\*}"
	display_hosts+=( "$s" )
done

# Compute local running bases in intersection
# of "local_bases" and "incl_instances"
declare -a running_local_bases
running_local_bases=()
for b in "${local_bases[@]}"; do
	if in_list "$b" "${incl_instances[@]}"; then
		running_local_bases+=( "$b" )
	fi
done

# Explain a no-op without displaying an empty selected-host list.
if [ "${#selected_hosts[@]}" -eq 0 ]; then
	printf '%s\n\n' "$(color yellow 'No matching debug hosts found')"
	exit 0
fi
printf "Selected debug hosts for sync:\n    %s\n\n" \
	"$(color gray "${display_hosts[*]}")"

# Project-specific target mapping
projectroottarget="$project_root"
projectroottarget_usermin=""
target_project_rel="$project_rel"
if [ "$mode_label" = "module" ]; then
	target_project_rel="${module_source_rel%/}"
fi
# Grouping directories belong only to local source paths, never guest paths.
target_project_rel="$project_root${target_project_rel#"$project_root_rel"}"

# If the repo itself is a Webmin module (standalone module repo),
# treat it as webmin/<module>. This covers repos like "nftables".
if [ "$project_root" != "webmin" ] && [ "$project_root" != "usermin" ]; then
	if [ -f "$git_home/$project_root_rel/module.info" ] || \
	   [ -f "$git_home/$project_root_rel/module.info.dist" ] || \
	   [ -d "$git_home/$project_root_rel/lang" ]; then
		projectroottarget="webmin/$project_root"
	fi
fi

# Special handling for Webmin modules (e.g. webmin/xterm, webmin/filemin)
if [ "$project_root" = "webmin" ] && [ "$mode_label" != "full" ]; then
	case "$target_project_rel" in
		webmin/*)
			# Take first component after "webmin/" as module name
			module="${target_project_rel#webmin/}"
			module="${module%%/*}"
			if [ -n "$module" ]; then
				projectroottarget="webmin/$module"
			fi
			;;
	esac
fi

if [ "$project_root" = "usermin" ] && [ "$mode_label" != "full" ]; then
	case "$target_project_rel" in
		usermin/*)
			module="${target_project_rel#usermin/}"
			module="${module%%/*}"
			if [ -n "$module" ]; then
				projectroottarget="usermin/$module"
			fi
			;;
	esac
fi

# Product and theme repositories install inside the host's Webmin tree.
if [[ "$project_root" =~ ^(authentic-theme-src|virtual-server-theme|cloudmin-gpl|cloudmin-pro|virtualmin-.*)$ ]]; then
	# Module copies already include their context directory in the target.
	if [ "$mode_label" = "module" ]; then
		subprojectdir="$target_project_rel"
	else
		# Single-file routing adds the path below the repo root once, later.
		subprojectdir="$project_root"
	fi
	projectroottarget="webmin/$subprojectdir"

	# Authentic sources populate the installed theme name in both services.
	if [ "$project_root" = "authentic-theme-src" ]; then
		projectroottarget_usermin="usermin/$subprojectdir"
		rsyncextraflags=""
		projectroottarget="${projectroottarget/$project_root/authentic-theme}"
		projectroottarget_usermin="${projectroottarget_usermin/$project_root/authentic-theme}"
	fi

	# The legacy theme also has separate Webmin and Usermin destinations.
	if [ "$project_root" = "virtual-server-theme" ]; then
		projectroottarget_usermin="usermin/$subprojectdir"
		rsyncextraflags=""
		projectroottarget="${projectroottarget/$project_root/virtual-server-theme}"
		projectroottarget_usermin="${projectroottarget_usermin/$project_root/virtual-server-theme}"
	fi

	# Keep the guest's installed module metadata when syncing GPL sources.
	if [ "$project_root" = "virtualmin-gpl" ]; then
		projectroottarget="${projectroottarget/$project_root/virtual-server}"
		rsyncextraflags+=" --exclude=module.info"
	fi

	# Pro code lives below the shared virtual-server module.
	if [ "$project_root" = "virtualmin-pro" ]; then
		projectroottarget="${projectroottarget/$project_root/virtual-server/pro}"
	fi

	# The shared Cloudmin module keeps the guest's installed metadata.
	if [ "$project_root" = "cloudmin-gpl" ]; then
		projectroottarget="${projectroottarget/$project_root/server-manager}"
		rsyncextraflags+=" --exclude=module.info"
	fi
	# Pro is an extension of the shared server-manager module.
	if [ "$project_root" = "cloudmin-pro" ]; then
		projectroottarget="${projectroottarget/$project_root/server-manager/pro}"
	fi
fi

# Apply the explicit link option after project-specific exclusions are added.
if [ "$copy_links" -eq 1 ]; then
	rsyncextraflags+=" --copy-links"
fi

section "Sync overview"

if [ -n "$sshcmd" ]; then
	printf "%s\n\n" "$(color cyan "Executing remote command across selected debug hosts...")"
else
	if [ "$mode_label" = "single" ]; then
		printf "%s\n\n" "$(color cyan "Syncing single file across selected debug hosts...")"
	elif [ "$mode_label" = "module" ]; then
		printf "%s\n\n" "$(color cyan "Syncing current module across selected debug hosts...")"
	else
		printf "%s\n\n" "$(color cyan "Syncing full project across selected debug hosts...")"
	fi
fi

host_result_file=""
host_progress_file=""

# set_host_progress(message): publish the current stage outside buffered output.
# The parent reads this local file while the host worker is still running.
set_host_progress() {
	[ -n "$host_progress_file" ] || return 0
	printf '%s\n' "$1" >"$host_progress_file"
}

# record_sync_result(host, label, state, message): append one target result.
# label identifies Webmin, Usermin or a command; state is success/skipped/error.
# The parent reads host_result_file after this host worker finishes.
record_sync_result() {
	local host="$1"
	local target_label="$2"
	local state="$3"
	local status_text="$4"

	# Results occupy one tab-separated line even when diagnostics span lines.
	[ -n "${host_result_file:-}" ] || return 0
	status_text="${status_text//$'\n'/ }"
	printf '%s\t%s\t%s\t%s\n' "$host" "$target_label" "$state" "$status_text" >>"$host_result_file"
}

detached_remote_disconnect_command() {
	local cmd="$1"
	local normalized=""
	local delayed=""
	local command_name=""
	local command_check=""

	normalized="$(printf '%s\n' "$cmd" | trim)"
	case "$normalized" in
		reboot|reboot\ *|\
		/sbin/reboot|/sbin/reboot\ *|\
		/usr/sbin/reboot|/usr/sbin/reboot\ *|\
		systemctl\ reboot|systemctl\ reboot\ *|\
		/bin/systemctl\ reboot|/bin/systemctl\ reboot\ *|\
		/usr/bin/systemctl\ reboot|/usr/bin/systemctl\ reboot\ *|\
		shutdown\ -r|shutdown\ -r\ *|\
		/sbin/shutdown\ -r|/sbin/shutdown\ -r\ *|\
		/usr/sbin/shutdown\ -r|/usr/sbin/shutdown\ -r\ *|\
		poweroff|poweroff\ *|\
		/sbin/poweroff|/sbin/poweroff\ *|\
		/usr/sbin/poweroff|/usr/sbin/poweroff\ *|\
		systemctl\ poweroff|systemctl\ poweroff\ *|\
		/bin/systemctl\ poweroff|/bin/systemctl\ poweroff\ *|\
		/usr/bin/systemctl\ poweroff|/usr/bin/systemctl\ poweroff\ *|\
		halt|halt\ *|\
		/sbin/halt|/sbin/halt\ *|\
		/usr/sbin/halt|/usr/sbin/halt\ *)
			delayed="sleep 1; $normalized"
			command_name="${normalized%% *}"
			case "$command_name" in
				*/*) command_check="[ -x $(shell_single_quote "$command_name") ]" ;;
				*)   command_check="command -v $(shell_single_quote "$command_name") >/dev/null 2>&1" ;;
			esac
			printf '%s && nohup sh -c %s >/dev/null 2>&1 </dev/null &' "$command_check" "$(shell_single_quote "$delayed")"
			return 0
			;;
	esac

	return 1
}

short_error_text() {
	local output="$1"
	local status="$2"
	local short_err=""

	short_err="$(
		printf '%s\n' "$output" \
		| "$sed_cmd" '/^[[:space:]]*$/d' \
		| head -n 2 \
		| tr '\n' '; ' \
		| "$sed_cmd" 's/[;[:space:]]*$//'
	)"
	[ -z "$short_err" ] && short_err="non-zero exit $status"
	printf '%s\n' "$short_err"
}

is_transient_remote_error() {
	local status="$1"
	local output="$2"
	local clean_output=""

	clean_output="$(
		printf '%s\n' "$output" \
		| "$sed_cmd" '/^[[:space:]]*$/d'
	)"

	if printf '%s\n' "$clean_output" | grep -q '__SYNC_SKIP_PARENT_MISSING__:'; then
		return 1
	fi

	if printf '%s\n' "$clean_output" | grep -qiE 'Permission denied|Host key verification failed|Could not resolve hostname|Name or service not known|No such file or directory'; then
		return 1
	fi

	if [ "$status" -eq 255 ] && [ -z "$clean_output" ]; then
		return 0
	fi

	printf '%s\n' "$clean_output" | grep -qiE 'Connection (closed|reset|refused|timed out)|closed by remote host|Operation timed out|No route to host|Network is unreachable|kex_exchange_identification|ssh_exchange_identification|banner exchange|Broken pipe|connection unexpectedly closed|protocol data stream \(code 12\)|unexplained error \(code 255\)'
}

# run_command_with_retries(command, label): retry prepared shell text.
# label describes the operation in progress output. HOSTS_SYNC_RETRIES counts
# total attempts, not extra retries. Leave the last attempt in retry_output,
# retry_status and retry_attempts; return zero only for a successful command.
run_command_with_retries() {
	local cmd="$1"
	local label="$2"
	local max_attempts="${HOSTS_SYNC_RETRIES:-3}"
	local delay="${HOSTS_SYNC_RETRY_DELAY:-1}"
	local attempt=1
	local output=""
	local status=0

	# Invalid settings fall back to defaults; every call gets at least one try.
	case "$max_attempts" in
		""|*[!0-9]*) max_attempts=3 ;;
	esac
	case "$delay" in
		""|*[!0-9]*) delay=1 ;;
	esac
	[ "$max_attempts" -lt 1 ] && max_attempts=1

	while :; do
		# Capture both streams from this attempt without interleaving host logs.
		set_host_progress "Running $label via SSH .."
		output=$(eval "$cmd" 2>&1)
		status=$?

		# Keep the command's exit status separate from this helper's.
		retry_output="$output"
		retry_status="$status"
		retry_attempts="$attempt"

		[ "$status" -eq 0 ] && return 0

		# Stop on a permanent error or when the attempt budget is exhausted.
		if [ "$attempt" -ge "$max_attempts" ] || ! is_transient_remote_error "$status" "$output"; then
			return 1
		fi

		# Record the retry and delay in this host's captured log.
		printf "Retry         : %s transient SSH error; attempt %s/%s failed, retrying attempt %s/%s in %ss\n" \
			"$(color yellow "$label")" "$attempt" "$max_attempts" "$(( attempt + 1 ))" "$max_attempts" "$delay"
		[ "$delay" -gt 0 ] && sleep "$delay"
		attempt=$(( attempt + 1 ))
		# Double delays below eight seconds; leave zero delays immediate.
		if [ "$delay" -gt 0 ] && [ "$delay" -lt 8 ]; then
			delay=$(( delay * 2 ))
		fi
	done
}

# sync_ssh_reuse(auth): set sync_ssh_options for pubkey or password file sync.
# On an unsafe socket directory, return failure with fresh-connection options.
# Private sockets survive script exits, but SSH closes idle masters automatically.
sync_ssh_reuse() {
	local auth="$1" directory="/tmp/hosts-sync-ssh-${UID}" permissions
	sync_ssh_options='-o ControlMaster=no -o ControlPath=none'
	# Explicitly disable sharing, including any inherited SSH configuration.
	[ "$ssh_persist" != 0 ] || return 0
	# Concurrent saves may create this directory at the same time.
	(umask 077; mkdir -m 700 "$directory") 2>/dev/null || true
	# Never use another user's directory or follow a substituted symlink.
	if [ -L "$directory" ] || [ ! -d "$directory" ] || [ ! -O "$directory" ]; then
		return 1
	fi
	# BSD and GNU stat spell the permission query differently.
	permissions="$(stat -f '%Lp' "$directory" 2>/dev/null)" ||
		permissions="$(stat -c '%a' "$directory" 2>/dev/null)" || return 1
	[ "$permissions" = 700 ] || return 1
	# %C separates endpoints and users; the prefix separates authentication modes.
	# Keepalives let the client discard an unresponsive shared connection.
	sync_ssh_options="-o ControlMaster=auto -o ControlPersist=$ssh_persist -o ControlPath=$directory/$auth-%C -o ServerAliveInterval=5 -o ServerAliveCountMax=1"
}

# rsync_guard_option(path): return a shell-quoted --rsync-path directory guard.
# Quote the remote shell text and then the local --rsync-path argument separately.
rsync_guard_option() {
	local path="$1" guard
	# Missing directories emit a skip marker; existing ones run rsync's server.
	guard="if ! test -d $(shell_single_quote "$path"); then printf '%s\\n' $(shell_single_quote "__SYNC_SKIP_PARENT_MISSING__:$path") >&2; exit 1; fi; exec rsync"
	printf '%q' "--rsync-path=$guard"
}

print_command_output() {
	local output="$1"
	local clean_output=""
	local line
	local wrapped_line=""
	local box_width=0
	local content_width=0
	local padded=""
	local block_indent="    "

	clean_output="${output//$'\r'/$'\n'}"
	clean_output="$(
		printf '%s' "$clean_output" | perl -pe '
			s/\e\[[0-9;?]*[ -\/]*[@-~]//g;
			s/\e\][^\a]*(?:\a|\e\\)//g;
			s/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]//g;
		'
	)"

	if [ -z "$(printf '%s\n' "$clean_output" | "$sed_cmd" '/^[[:space:]]*$/d' | head -n 1)" ]; then
		return 0
	fi

	box_width="${COLUMNS:-}"
	if ! [[ "$box_width" =~ ^[0-9]+$ ]] || [ "$box_width" -le 0 ]; then
		if [ -t 1 ] && command -v tput >/dev/null 2>&1; then
			box_width="$(tput cols 2>/dev/null || true)"
		fi
	fi
	if ! [[ "$box_width" =~ ^[0-9]+$ ]] || [ "$box_width" -le 0 ]; then
		box_width=96
	fi

	box_width=$(( box_width - ${#block_indent} ))
	[ "$box_width" -lt 12 ] && box_width=12
	content_width=$(( box_width - 2 ))
	[ "$content_width" -lt 1 ] && content_width=1

	printf "Output        :\n"
	while IFS= read -r line || [ -n "$line" ]; do
		if [ -z "$line" ]; then
			printf -v padded '%-*s' "$box_width" "  "
			printf '%s%s\n' "$block_indent" "$(color output "$padded")"
			continue
		fi

		while IFS= read -r wrapped_line || [ -n "$wrapped_line" ]; do
			printf -v padded '%-*s' "$box_width" " $wrapped_line "
			printf '%s%s\n' "$block_indent" "$(color output "$padded")"
		done < <(printf '%s\n' "$line" | fold -s -w "$content_width")
	done <<<"$clean_output"
}

target_label_suffix() {
	case "$1" in
		Webmin|webmin)   printf '[webmin]' ;;
		Usermin|usermin) printf '[usermin]' ;;
		command)         printf '[command]' ;;
		*)               printf '[%s]' "$1" ;;
	esac
}

sync_results_need_target_labels() {
	local result_file host target_label state status_text first_label label saw_label
	first_label=""
	saw_label=0

	for result_file in "${job_results[@]}"; do
		[ -s "$result_file" ] || continue
		while IFS=$'\t' read -r host target_label state status_text; do
			[ -n "$target_label" ] || continue
			saw_label=1
			case "$target_label" in
				Webmin|webmin)   label="webmin" ;;
				Usermin|usermin) label="usermin" ;;
				command)         label="command" ;;
				*)               label="$target_label" ;;
			esac
			if [ -z "$first_label" ]; then
				first_label="$label"
			elif [ "$label" != "$first_label" ]; then
				return 0
			fi
		done <"$result_file"
	done

	[ "$saw_label" -eq 1 ] || return 1
	[ "$first_label" = "webmin" ] && return 1
	return 0
}

# format_sync_duration(seconds): format a delta from Bash's whole-second timer.
format_sync_duration() {
	# Bash's timer cannot distinguish durations shorter than one second.
	if [ "$1" -eq 0 ]; then
		printf '<1s'
	else
		# Nonzero timer deltas retain their whole-second precision.
		printf '%ss' "$1"
	fi
}

# print_sync_results(): summarize per-host result files and elapsed times.
# Read the job arrays populated below; return nonzero for recorded errors.
print_sync_results() {
	local i result_file host target_label state status_text host_label state_label saw_result show_target_labels has_error
	local elapsed
	saw_result=0
	show_target_labels=0
	has_error=0

	# Include service labels when results would otherwise be ambiguous.
	if sync_results_need_target_labels; then
		show_target_labels=1
	fi

	section "Sync results"

	for i in "${!job_results[@]}"; do
		result_file="${job_results[$i]}"
		# Use the host's completion time, excluding waits for other hosts.
		elapsed="$(format_sync_duration "${job_elapsed[$i]}")"
		# An early worker exit may leave no result; show the host as a warning.
		if [ ! -s "$result_file" ]; then
			host="${selected_hosts[$i]#debug-}"
			host="${host%\*}"
			saw_result=1
			printf '%s %s in %s\n' "$(badge warning "warning")" "$(color cyan "$host")" "$elapsed"
			continue
		fi
		# A shared theme can produce separate Webmin and Usermin rows per host.
		while IFS=$'\t' read -r host target_label state status_text; do
			[ -n "$host" ] || continue
			saw_result=1
			host_label="$host"
			# Keep Webmin-only output short while identifying mixed targets.
			if [ "$show_target_labels" -eq 1 ] && [ -n "$target_label" ]; then
				host_label="$host_label $(target_label_suffix "$target_label")"
			fi

			# Skips are warnings; only explicit error results fail the batch.
			case "$state" in
				success) state_label="$(badge success "success")" ;;
				skipped) state_label="$(badge warning "warning")" ;;
				error)
					state_label="$(badge danger "error")"
					has_error=1
					;;
				*) state_label="$(badge neutral "$state")" ;;
			esac

			printf '%s %s in %s\n' "$state_label" "$(color cyan "$host_label")" "$elapsed"
		done <"$result_file"
	done

	# Avoid a blank summary when no worker produced a usable result.
	if [ "$saw_result" -eq 0 ]; then
		printf "%s\n" "$(color yellow "No per-host sync results were recorded.")"
	fi
	# Parallel host durations overlap; report wall-clock time rather than a sum.
	printf '\nTime taken : %s\n\n' "$(format_sync_duration "$((SECONDS - sync_started_at))")"

	return "$has_error"
}

# mounted_sync_worker(point, ip, source, target): copy inside a verified mount.
# Relative destinations keep a lost mount from falling back to a Mac directory.
# point is the guest mount; ip is its server; target is a path inside the guest.
# source is the local file/tree. Return 65 for an unsafe mount/path, 66 for an
# absent destination, or rsync's exit status once copying starts.
# shellcheck disable=SC2329 # Invoked as a worker by hosts_timeout.
mounted_sync_worker() {
	local point="$1" ip="$2" source="$3" target_rel="${4#/}"
	local flags extra_flags exclude_flags
	# Verify before and after changing directory to catch a disappearing mount.
	hosts_nfs_mounted "$point" "$ip" || return 65
	cd -P "$point" || return 65
	hosts_nfs_mounted "$point" "$ip" || return 65
	[ ! -L root ] && [ -d root ] || return 65
	hosts_safe_target "$target_rel" || return 65
	[ -d "./$target_rel" ] || return 66

	# Preserve the existing sync flags without evaluating shell command text.
	read -r -a flags <<<"$rsyncdefflags"
	read -r -a extra_flags <<<"$rsyncextraflags"
	read -r -a exclude_flags <<<"$rsyncdefexcludeflags"
	# Keep file times so repeated tree copies can skip unchanged files.
	# Directory times are unnecessary metadata writes over NFS.
	extra_flags+=( --times --omit-dir-times )
	# A saved file may change twice within rsync's timestamp resolution.
	if [ "$mode_label" = single ]; then
		extra_flags+=( --ignore-times )
	fi
	# Avoid Mac metadata and defer destination replacements until copying ends.
	set_host_progress "Copying /$target_rel via NFS .."
	COPYFILE_DISABLE=1 "$rsync_cmd" "${flags[@]}" "${extra_flags[@]}" \
		"${exclude_flags[@]}" --no-owner --no-group --delay-updates \
		--exclude=.DS_Store '--exclude=._*' -- "$source" "./$target_rel/"
}

# sync_mounted_target(point, ip, source, target, label): copy with a deadline.
# source is a local path; label identifies Webmin/Usermin in the host's results.
# point/ip identify the guest mount; target is the destination inside it.
# Use the host name and flags from process_host's subshell; record the result.
sync_mounted_target() {
	local point="$1" ip="$2" source="$3" destination="$4" label="$5"
	local output_file status state message
	# A missing log file must be a sync error, not an empty success report.
	if ! output_file="$(mktemp /tmp/hosts-sync-mount.XXXXXX)"; then
		record_sync_result "$server" "$label" error 'Could not create the NFS sync output file.'
		return 1
	fi
	# Keep output in a file so a stalled worker cannot hold a pipe open.
	printf '\nSyncing to    : %s %s\n' "$server" "$(target_label_suffix "$label")"
	printf 'Transport     : %s\n' "$(color cyan NFS)"
	set_host_progress "Checking $destination via NFS .."
	hosts_timeout "${HOSTS_SYNC_MOUNT_TRANSFER_TIMEOUT:-120}" \
		mounted_sync_worker "$point" "$ip" "$source" "$destination" >"$output_file" 2>&1
	status=$?
	# Worker guard codes are distinct from rsync's own failure codes.
	case "$status" in
		0) state=success; message="Success (NFS mount)" ;;
		66) state=skipped; message="Skipped: $destination is not an existing directory on the mounted guest." ;;
		65) state=error; message="Error: cannot verify the NFS mount or safely access the destination." ;;
		124) state=error; message="Error: mounted sync timed out after ${HOSTS_SYNC_MOUNT_TRANSFER_TIMEOUT:-120}s; transfer incomplete. Use --ssh for large copies." ;;
		*) state=error; message="Error: mounted sync failed (exit $status). No SSH fallback." ;;
	esac
	# Show transfer diagnostics only for failures; skips already explain why.
	if [ "$state" = error ]; then
		print_command_output "$(cat "$output_file")"
	fi
	rm -f "$output_file"
	printf 'Status        : %s\n\n' "$message"
	record_sync_result "$server" "$label" "$state" "$message"
}

# process_host(debug_host): sync mapped project files or run an explicit command.
# Read parsed options and project routing from the caller's per-host subshell.
process_host() {
	local server_raw="$1"

	local server_no_debug="${server_raw#debug-}"
	local server_no_star="${server_no_debug%\*}"
	local server="$server_no_star"
	local server_key="${server%%.*}"

	# Per-host routing and transport choices must not affect other workers.
	local initial_source="$source_rel"
	local user="$default_user"
	local local_sshnocheck="$sshnocheck"
	local status_text=""
	local mount_only=0 mount_ready=0 mount_ip="" mount_point=""
	# The marker requires mounts for file transfers unless --ssh overrides it.
	if in_list "$server" "${mount_only_hosts[@]}"; then
		mount_only=1
	fi

	# If a port was recorded for this host, add it to SSH options
	local local_sshport_opt=""
	local ssh_port=""
	ssh_port="$(get_host_port "$server_raw" 2>/dev/null || true)"
	# Pass the recorded port to SSH and rsync transport.
	if [ -n "$ssh_port" ]; then
		local_sshport_opt=" -p $ssh_port"
	fi

	local ssh_host="debug-$server"  # default: normal debug-FQDN
	# Port-encoded aliases use the hosts-file address for SSH and rsync.
	if [ -n "$ssh_port" ]; then
		local ssh_ip=""
		ssh_ip="$(get_host_ip "$server_raw" 2>/dev/null || true)"
		# A literal address avoids resolving aliases with a port suffix.
		if [ -n "$ssh_ip" ]; then
			ssh_host="$ssh_ip"
		fi
	fi


	local freebsdwebmindir=0
	local rhelwebmindir=0

	local is_local=0
	# Membership uses the full hostname to distinguish product domains.
	if [ "${#local_bases[@]}" -ne 0 ] && in_list "$server" "${local_bases[@]}"; then
		is_local=1
	fi

	# Reject ambiguous local file targets before selecting either transport.
	# Port-encoded SSH names cannot be mountpoint names; keep their SSH routing
	# unless the segment explicitly requires mounts.
	if [ "$is_local" -eq 1 ] && [ -z "$sshcmd" ] &&
	   { [ "$mount_only" -eq 1 ] || hosts_valid_name "$server"; }; then
		# Refuse destinations whose name or address selection is ambiguous.
		if ! hosts_valid_name "$server" || in_list "$server" "${duplicate_host_names[@]}"; then
			record_sync_result "$server" "Webmin" "error" 'Invalid or duplicate hostname; sync refused.'
			return 0
		fi
	fi
	# Explicit SSH and physical hosts bypass mounts but keep the name guards.
	if [ "$sync_ssh" -eq 0 ] && [ "$is_local" -eq 1 ] && [ -z "$sshcmd" ] &&
	   ! in_list "$server" "${physical_hosts[@]}" &&
	   { [ "$mount_only" -eq 1 ] || hosts_valid_name "$server"; }; then
		mount_point="$HOME/Mounts/$server"
		mount_ip="$(get_host_ip "$server_raw")"
		set_host_progress 'Checking NFS mount ..'
		# A verified export selects the mounted copy path below.
		if hosts_timeout "${HOSTS_SYNC_MOUNT_TIMEOUT:-5}" hosts_mount_probe "$mount_point" "$mount_ip"; then
			mount_ready=1
		elif [ "$mount_only" -eq 1 ]; then
			# Mandatory mounts never fall back to an SSH file transfer.
			status_text='Skipped: NFS mount unavailable; [auto-local-mount] requires mounted file sync.'
			printf '%s: %s\n' "$server" "$status_text"
			record_sync_result "$server" "Webmin" "skipped" "$status_text"
			return 0
		fi
	fi

	# FreeBSD installs Webmin under /usr/local.
	if printf '%s\n' "$server" | grep -qi 'freebsd'; then
		freebsdwebmindir=1
		rhelwebmindir=0
	# RHEL-family guests and Shop use /usr/libexec.
	elif hosts_is_shop_host "$server" || printf '%s\n' "$server" | grep -qiE 'rhel|fedora|centos|rocky|alma|oracle'; then
		freebsdwebmindir=0
		rhelwebmindir=1
	# Other supported Linux guests use /usr/share.
	else
		freebsdwebmindir=0
		rhelwebmindir=0
	fi

	# Recheck Pro eligibility inside the per-host worker.
	if [ "$project_root" = "virtualmin-pro" ] && ! printf '%s\n' "$server_raw" | grep -q -- '-pro'; then
		# Shop is the Pro exception without a -pro hostname.
		if ! hosts_is_shop_host "$server"; then
			return 0
		fi
	fi

	# Nginx projects retain their server-variant restriction.
	if printf '%s\n' "$project_root" | grep -q 'nginx'; then
		# Apply that restriction only when Nginx guests were discovered.
		if [ "${#incl_instances_lemp[@]}" -ne 0 ]; then
			# Skip hosts outside the product-specific Nginx inventory.
			if ! in_list "$(host_running_key "$server")" "${incl_instances_lemp[@]}"; then
				return 0
			fi
		fi
	fi

	# Preserve project-to-host restrictions after shared selection.
	if [ -n "$project_only_server_key" ] && [ "$server_key" != "$project_only_server_key" ]; then
		return 0
	fi

	local target=""
	local target_usermin=""
	local single_rel_subdir=""

	# Use the FreeBSD prefix for supported project families.
	if [ "$freebsdwebmindir" -eq 1 ]; then
		# These projects have a configured FreeBSD installation layout.
		if printf '%s\n' "$project_root" | grep -qE 'webmin|usermin|authentic-theme|virtual-server|virtualmin-'; then
			target="usr/local/$projectroottarget"
			# Shared themes also need the FreeBSD Usermin prefix.
			if [ -n "$projectroottarget_usermin" ]; then
				target_usermin="usr/local/$projectroottarget_usermin"
			fi
		# Skip projects with no configured FreeBSD destination.
		else
			return 0
		fi
	# Use the packaged RHEL paths for both services.
	elif [ "$rhelwebmindir" -eq 1 ]; then
		target="usr/libexec/$projectroottarget"
		# Shared projects also need a Usermin destination.
		if [ -n "$projectroottarget_usermin" ]; then
			target_usermin="usr/libexec/$projectroottarget_usermin"
		fi
	# Use the shared-data layout for other Linux guests.
	else
		target="usr/share/$projectroottarget"
		# Mirror shared themes into the matching Usermin tree.
		if [ -n "$projectroottarget_usermin" ]; then
			target_usermin="usr/share/$projectroottarget_usermin"
		fi
	fi

	# A project override selects one dedicated destination.
	if [ -n "$project_target_override" ]; then
		target="$project_target_override"
		target_usermin=""
	fi

	# Shop sources belong to the application's home and its owning account.
	if [ "$project_root" = "shop.virtualmin.com" ]; then
		projectroottarget="virtualmin"
		target="home/$projectroottarget"
		user="virtualmin"
	fi

	# For single-file/path syncs, mirror the subdirectory layout
	# inside the repo on the remote side.
	if [ "$mode_label" = "single" ] && [ "$project_root" != "Virtualmin-Config" ] &&
	   [ "$project_root" != "Cloudmin-Config" ]; then
		local base_rel rel_to_base rel_subdir

		# Webmin contexts include the module name already used in the target.
		if [ "$project_root" = "webmin" ]; then
			case "$target_project_rel" in
				webmin/*)
					local module="${target_project_rel#webmin/}"
					module="${module%%/*}"
					# Remove the Webmin module prefix already present in the
					# target.
					if [ -n "$module" ]; then
						base_rel="$project_root_rel/$module"
					# An empty module name uses the Webmin tree.
					else
						base_rel="$project_root_rel"
					fi
					;;
				*)
					base_rel="$project_root_rel"
					;;
			esac
		# Usermin uses the same module-relative single-file routing.
		elif [ "$project_root" = "usermin" ]; then
			case "$target_project_rel" in
				usermin/*)
					local module="${target_project_rel#usermin/}"
					module="${module%%/*}"
					# Remove the Usermin module prefix already present in the
					# target.
					if [ -n "$module" ]; then
						base_rel="$project_root_rel/$module"
					# An empty module name uses the Usermin tree.
					else
						base_rel="$project_root_rel"
					fi
					;;
				*)
					base_rel="$project_root_rel"
					;;
			esac
		# Standalone repositories map from their own root directory.
		else
			base_rel="$project_root_rel"
		fi

		# Example:
		#   base_rel    = webmin/mysql
		#   source_rel  = webmin/mysql/lang/en
		#   rel_to_base = lang/en
		rel_to_base="${source_rel#"$base_rel"/}"

		# Only adjust if we actually stripped the prefix and still
		# have a subdirectory part.
		if [ "$rel_to_base" != "$source_rel" ] && [[ "$rel_to_base" == */* ]]; then
			# A directory contributes its full relative path to the target.
			if [ -d "$git_home/$source_rel" ]; then
				rel_subdir="$rel_to_base"
			# A file contributes only its parent directory to the target.
			else
				rel_subdir="${rel_to_base%/*}"
			fi

			# Append a nonempty relative directory exactly once.
			if [ -n "$rel_subdir" ]; then
				single_rel_subdir="$rel_subdir"
				target="${target}/${rel_subdir}"
				# Keep Usermin at the same relative depth as Webmin.
				if [ -n "$target_usermin" ]; then
					target_usermin="${target_usermin}/${rel_subdir}"
				fi
			fi
		fi
	fi

	# Rename the jailkit project label after the initial destination was chosen.
	if [ "$project_root" = "webmin-jailkit" ]; then
		projectroottarget="${projectroottarget/webmin-jailkit/webmin/jailkit}"
	fi

	# Virtualmin-Config installs in the Perl library, outside Webmin.
	if [ "$project_root" = "Virtualmin-Config" ]; then
		projectroottarget="Virtualmin-Config/lib/Virtualmin"
		projectroottarget="${projectroottarget/$project_root/Virtualmin}"
		projectroottarget="${projectroottarget/\/lib\/Virtualmin/}"
		# This Perl-library mapping has no FreeBSD destination.
		if [ "$freebsdwebmindir" -eq 1 ]; then
			return 0
		# RHEL places these Perl modules under vendor_perl.
		elif [ "$rhelwebmindir" -eq 1 ]; then
			# A full copy starts at the installed Virtualmin namespace.
			if [ "$mode_label" = "full" ]; then
				target="usr/share/perl5/vendor_perl/$projectroottarget"
			# Narrow copies use the editor context to select namespace depth.
			else
				# Plugin files belong below Config/Plugin.
				if [[ "$project_abs" =~ /Plugin ]]; then
					target="usr/share/perl5/vendor_perl/$projectroottarget/Config/Plugin"
				# Other Config files belong directly below Config.
				elif [[ "$project_abs" =~ /Config ]]; then
					target="usr/share/perl5/vendor_perl/$projectroottarget/Config/"
				# Other contexts use the Virtualmin namespace root.
				else
					target="usr/share/perl5/vendor_perl/$projectroottarget/"
				fi
			fi
		# Other Linux guests use the shared Perl library directly.
		else
			# A full copy updates the Virtualmin namespace contents.
			if [ "$mode_label" = "full" ]; then
				target="usr/share/perl5/$projectroottarget"
			# Narrow copies retain the Config and Plugin hierarchy.
			else
				# Plugin context selects the deepest configured Perl path.
				if [[ "$project_abs" =~ /Plugin ]]; then
					target="usr/share/perl5/$projectroottarget/Config/Plugin"
				# Config context selects its containing Perl package.
				elif [[ "$project_abs" =~ /Config ]]; then
					target="usr/share/perl5/$projectroottarget/Config/"
				# Use the namespace root for other contexts.
				else
					target="usr/share/perl5/$projectroottarget/"
				fi
			fi
		fi
		# Exclude repository packaging files from a full Perl-library copy.
		if [ "$mode_label" = "full" ]; then
			initial_source="${source_rel}lib/Virtualmin/"
		fi
	fi

	# Cloudmin-Config libraries follow the package's Perl namespace layout.
	if [ "$project_root" = "Cloudmin-Config" ]; then
		target="usr/share/perl5/Cloudmin"
		# RHEL packages install architecture-independent Perl in vendor_perl.
		if [ "$rhelwebmindir" -eq 1 ]; then
			target="usr/share/perl5/vendor_perl/Cloudmin"
		fi
		# Full sync copies library contents without packaging or test files.
		if [ "$mode_label" = "full" ]; then
			initial_source="$project_root_rel/lib/Cloudmin/"
		else
			# Derive saved-file destinations from the file, not the editor folder.
			local config_rel="${source_rel#"$project_root_rel/"}"
			case "$config_rel" in
				lib/Cloudmin/*)
					config_rel="${config_rel#lib/Cloudmin/}"
					# Retain subdirectories below the installed namespace.
					if [[ "$config_rel" == */* ]]; then
						single_rel_subdir="${config_rel%/*}"
						target+="/$single_rel_subdir"
					fi
					;;
				bin/cloudmin-config-system) target="usr/bin" ;;
				*)
					# Other repository files have no installed destination.
					status_text="Skipped: no installed Cloudmin-Config path for $config_rel."
					printf '%s: %s\n' "$server" "$status_text"
					record_sync_result "$server" Webmin skipped "$status_text"
					return 0
					;;
			esac
		fi
	fi

	# Installer and shell-library repositories are used from guest /root.
	if [ "$project_root" = "virtualmin-install" ] || \
	   [ "$project_root" = "cloudmin-install" ] || \
	   [ "$project_root" = "slib" ]; then
		projectroottarget="root"
		target="root"
	fi

	# Build automation has its own directory below guest /root.
	if [ "$project_root" = "webmin-ci-cd" ]; then
		projectroottarget="root"
		target="root/build-scripts"
	fi
	# Rocky Pro signing tools use the build user's local bin tree.
	if [ "$project_root" = "webmin-ci-cd" ] && [ "$server_key" = "rocky10-pro" ]; then
		# Only these two signing scripts use the per-file destination.
		if [[ "$single_file_name" == *"sign-repo.bash" ]] || [[ "$single_file_name" == *"sign-all-repos.bash" ]]; then
			target="home/rocky10-pro/.local/sbin"
		fi
	fi

	# Build hosts keep sources below root, outside installed services.
	if printf '%s\n' "$server" | grep -q 'build'; then
		target="root/$projectroottarget"
		# Keep the second service tree for shared build sources.
		if [ -n "$projectroottarget_usermin" ]; then
			target_usermin="root/$projectroottarget_usermin"
		fi
		# Exclude theme sources from build-host transfers.
		if printf '%s\n' "$project_root" | grep -q 'authentic-theme'; then
			return 0
		fi
	fi

	local target_project_parent="$target"
	local target_project_parent_usermin="$target_usermin"
	# Single-file SSH guards check the project root, not the file path.
	if [ "$mode_label" = "single" ] && [ -n "$single_rel_subdir" ]; then
		# Remove only the relative suffix appended by routing.
		if [ "${target%/"$single_rel_subdir"}" != "$target" ]; then
			target_project_parent="${target%/"$single_rel_subdir"}"
		fi
		# Derive the Usermin guard from its own target path.
		if [ -n "$target_usermin" ] && [ "${target_usermin%/"$single_rel_subdir"}" != "$target_usermin" ]; then
			target_project_parent_usermin="${target_usermin%/"$single_rel_subdir"}"
		fi
	fi

	# Mounted copies reuse all project routing above and never enter SSH code.
	if [ "$mount_ready" -eq 1 ]; then
		sync_mounted_target "$mount_point" "$mount_ip" "$git_home/$initial_source" "/$target" Webmin
		# Shared themes may also have a Usermin destination.
		if [ -n "$target_usermin" ]; then
			sync_mounted_target "$mount_point" "$mount_ip" "$git_home/$initial_source" "/$target_usermin" Usermin
		fi
		# Leave restarts to an explicit command after a mounted miniserv copy.
		if [ "$mode_label" = single ] && [[ "$source_rel" == *miniserv.pl* ]]; then
			printf 'Restart Webmin/Usermin inside %s if needed; mounted sync does not run SSH commands.\n' "$server"
		fi
		return 0
	fi

	local local_nohup_sshpass=""
	# Pubkey aliases use the caller's SSH authentication setup.
	if printf '%s\n' "$server_raw" | grep -q -- '-pubkey'; then
		# Cloud key-authenticated hosts get a longer connection timeout.
		if printf '%s\n' "$server_raw" | grep -q 'cloud-'; then
			local_sshnocheck="${sshnocheck/ConnectTimeout=2/ConnectTimeout=3}"
		fi
		local_sshnocheck="${local_sshnocheck/ -o PubkeyAuthentication=no/}"
	else
		# Only password-based SSH targets require this environment variable.
		password="${DEBUG_SSHPASS:-}"
		# Report missing credentials on this host without prompting or retrying.
		if [ -z "$password" ]; then
			status_text='Error: DEBUG_SSHPASS is not set for this SSH target.'
			printf '%s: %s\n' "$server" "$status_text"
			local result_label=Webmin
			[ -z "$sshcmd" ] || result_label="command"
			record_sync_result "$server" "$result_label" "error" "$status_text"
			return 0
		fi
		# Password targets disable key authentication before sshpass.
		if ! printf '%s\n' "$local_sshnocheck" | grep -q ' -o PubkeyAuthentication=no'; then
			local_sshnocheck="$local_sshnocheck -o PubkeyAuthentication=no"
		fi
		# Non-cloud password targets keep the short connection timeout.
		if ! printf '%s\n' "$server_raw" | grep -q 'cloud-'; then
			local_sshnocheck="${local_sshnocheck/ConnectTimeout=3/ConnectTimeout=2}"
		fi
		local_nohup_sshpass="$sshpass_cmd -p $password "
	fi

	# Resolve absolute guest paths and the required guard directories.
	local sourcefull="$git_home/$initial_source"
	local targetfull="/$target"
	local targetfull_usermin=""
	local targetparentfull=""
	local targetparentfull_usermin=""
	# Shared content also needs an absolute Usermin destination.
	if [ -n "$target_usermin" ]; then
		targetfull_usermin="/$target_usermin"
	fi
	# Single-file copies need the project root for their SSH guard.
	if [ "$mode_label" = "single" ]; then
		targetparentfull="/$target_project_parent"
		# Prepare the Usermin guard independently of Webmin.
		if [ -n "$target_project_parent_usermin" ]; then
			targetparentfull_usermin="/$target_project_parent_usermin"
		fi
	fi

	# Explicit commands use SSH and return before any file-copy operation.
	if [ -n "$sshcmd" ]; then
		local sshcmdprelocal=""
		local sshcmdlocal="$sshcmd"
		local detached_cmd=""
		local detached_sshcmd=0

		# Select the package tools and retain a guest log.
		if [ "$exec_action" = upgrade-packages ]; then
			# RHEL destination paths select dnf and chronyd.
			if printf '%s\n' "$target" | grep -q 'libexec'; then
				sshcmdlocal="systemctl restart chronyd || true; sleep 15; dnf clean all && dnf -y upgrade"
			# Other package updates use apt and an available time service.
			else
				sshcmdlocal="{ systemctl restart systemd-timesyncd || systemctl restart chronyd || true; }; sleep 15; apt-get clean && apt-get update && apt-get -y upgrade --with-new-pkgs --allow-change-held-packages --fix-missing -o APT::Get::Always-Include-Phased-Updates=true && apt -y autoremove"
			fi
			# Replay the guest log through the shared output formatter, keeping
			# the package command's status. Refuse to run if log creation fails.
			sshcmdlocal=": > /root/package-updates.log && { { $sshcmdlocal; } >> /root/package-updates.log 2>&1; rc=\$?; cat /root/package-updates.log; exit \$rc; }"
		fi

		# Stream the domain's certificate files to the install command.
		if [ "$exec_action" = sync-ssl ]; then
			local domdef="$server"
			local cert_domain="$server"
			local cert_dir=""
			# Certificates are grouped by the hostname's parent domain.
			if printf '%s\n' "$server" | grep -q '\.'; then
				cert_domain="${server#*.}"
			fi
			cert_dir="$git_home/.ssl/$cert_domain"

			# Require the certificate directory before starting SSH.
			if [ ! -d "$cert_dir" ]; then
				status_text="Error: Missing local SSL directory ${cert_dir/$HOME/~}"
				printf "Status        : %s\n\n" "$(color red "$status_text")"
				record_sync_result "$server" "command" "error" "$status_text"
				return 0
			fi

			# Replay output and remove uploaded inputs; keep the install status.
			sshcmdprelocal="tar -cf - -C $(shell_single_quote "$cert_dir") ssl.cert ssl.key ssl.ca | "
			sshcmdlocal="tar -xf - -C /root && { virtualmin install-cert --domain \"$domdef\" --cert /root/ssl.cert --key /root/ssl.key --ca /root/ssl.ca > /root/virtualmin-install-cert.log 2>&1; rc=\$?; [ ! -s /root/virtualmin-install-cert.log ] || cat /root/virtualmin-install-cert.log; rm -f /root/ssl.cert /root/ssl.key /root/ssl.ca; exit \$rc; }"
		fi

		# Keep time-service diagnostics in the captured SSH output.
		if [ "$exec_action" = sync-time ]; then
			sshcmdlocal="systemctl restart systemd-timesyncd || systemctl restart chronyd"
		fi

		# Queue shutdown commands so SSH can finish before disconnect.
		if detached_cmd="$(detached_remote_disconnect_command "$sshcmdlocal")"; then
			sshcmdlocal="$detached_cmd"
			detached_sshcmd=1
		fi

		# Quote local argv separately from the already-quoted guest command.
		local cmd="$sshcmdprelocal" cmd_print="$sshcmdprelocal" word quoted_word
		local ssh_options command_parts
		read -r -a ssh_options <<<"$local_sshnocheck"
		command_parts=()
		# Only password-authenticated targets need the password helper.
		if [ -n "$local_nohup_sshpass" ]; then
			command_parts+=( "$sshpass_cmd" -p "$password" )
		fi
		command_parts+=( "$ssh_cmd" )
		# Keep the explicit port as separate local arguments.
		if [ -n "$ssh_port" ]; then
			command_parts+=( -p "$ssh_port" )
		fi
		command_parts+=( -t -T "${ssh_options[@]}" "root@$ssh_host" "$sshcmdlocal" )
		for word in "${command_parts[@]}"; do
			printf -v quoted_word '%q' "$word"
			cmd+="$quoted_word "
			# Compare original arguments so shell escaping cannot hide a password.
			if [ -n "$password" ] && [ "$word" = "$password" ]; then
				cmd_print+='<password> '
			# Keep large inline payloads out of the displayed SSH invocation.
			elif [ "$word" = "$sshcmdlocal" ] && [ "$sshcmdlocal" = "$sshcmd" ]; then
				printf -v quoted_word '%q' "$sshcmd_display"
				cmd_print+="$quoted_word "
			# Display ordinary arguments with the same quoting as execution.
			else
				cmd_print+="$quoted_word "
			fi
		done

		printf "\nSyncing to    : %s %s\n" "$(color cyan "$server")" "$(target_label_suffix "command")"
		printf 'Transport     : %s\n' "$(color cyan SSH)"
		printf "Command used  : %s\n" "$(color dim "$cmd_print")"

		# Show the final attempt's output before reporting its status.
		local ssh_output ssh_status ssh_attempts short_err
		run_command_with_retries "$cmd" "remote command"
		ssh_output="$retry_output"
		ssh_status="$retry_status"
		ssh_attempts="$retry_attempts"
		print_command_output "$ssh_output"

		# Distinguish SSH acceptance from a detached action's completion.
		if [ "$ssh_status" -eq 0 ]; then
			# A detached command is queued; its eventual result is unknown.
			if [ "$detached_sshcmd" -eq 1 ]; then
				# Retain the retry count when queueing eventually succeeds.
				if [ "$ssh_attempts" -gt 1 ]; then
					status_text="Success (queued after $ssh_attempts attempts; command continues after SSH disconnect)"
				# The first SSH attempt queued the command.
				else
					status_text="Success (queued; command continues after SSH disconnect)"
				fi
			# A foreground command completed after a transient failure.
			elif [ "$ssh_attempts" -gt 1 ]; then
				status_text="Success (after $ssh_attempts attempts)"
			# A foreground command completed on its first attempt.
			else
				status_text="Success"
			fi
			printf "Status        : %s\n\n" "$(color green "$status_text")"
			record_sync_result "$server" "command" "success" "$status_text"
		# Preserve command or SSH failures in the per-host result.
		else
			short_err="$(short_error_text "$ssh_output" "$ssh_status")"
			status_text="Error: $short_err"
			printf "Status        : %s\n\n" "$(color red "$status_text")"
			record_sync_result "$server" "command" "error" "$status_text"
		fi
		return 0
	fi

	# Reuse file-sync sessions only; explicit maintenance commands keep their setup.
	local sync_ssh_options auth_mode=pubkey
	[ -z "$local_nohup_sshpass" ] || auth_mode=password
	# An unusable private directory disables reuse without preventing the sync.
	if ! sync_ssh_reuse "$auth_mode"; then
		printf 'Warning: private SSH socket directory unavailable; using a fresh connection\n' >&2
	fi
	local_sshnocheck+=" $sync_ssh_options"

	# Each destination has its own guarded rsync call and reported result.
	local rsync_output rsync_status rsync_attempts short_err
	local cmdsync cmd_print rsyncpathguard skipped_parent

	printf "\nSyncing to    : %s %s\n" "$(color cyan "$server")" "$(target_label_suffix "Webmin")"
	printf 'Transport     : %s\n' "$(color cyan SSH)"
	# Single files guard their project root; whole copies guard the destination.
	rsyncpathguard="$(rsync_guard_option "${targetparentfull:-$targetfull}")"

	cmdsync="${local_nohup_sshpass}${rsync_cmd} ${rsyncdefflags} ${rsyncextraflags} ${rsyncdefexcludeflags} ${rsyncpathguard} -e \"$ssh_cmd$local_sshport_opt ${local_sshnocheck}\" \"$sourcefull\" $user@$ssh_host:\"$targetfull\"/"
	cmd_print="$cmdsync"
	# Hide the password in the displayed transfer command.
	if [ -n "$password" ]; then
		cmd_print="${cmd_print//$password/<password>}"
	fi
	printf "Command used  : %s\n" "$(color dim "$cmd_print")"

	# Keep the transfer's final output, status and attempt count for reporting.
	run_command_with_retries "$cmdsync" "rsync"
	rsync_output="$retry_output"
	rsync_status="$retry_status"
	rsync_attempts="$retry_attempts"

	# Record transfer success separately from later restarts.
	if [ "$rsync_status" -eq 0 ]; then
		# Show recovered transient failures in the success message.
		if [ "$rsync_attempts" -gt 1 ]; then
			status_text="Success (after $rsync_attempts attempts)"
		# The transfer completed without a retry.
		else
			status_text="Success"
		fi
		printf "Status        : %s\n\n" "$(color green "$status_text")"
		record_sync_result "$server" "Webmin" "success" "$status_text"
	# The remote guard distinguishes absent installs from rsync errors.
	elif printf '%s\n' "$rsync_output" | grep -q '__SYNC_SKIP_PARENT_MISSING__:'; then
		skipped_parent="$(
			printf '%s\n' "$rsync_output" \
			| "$sed_cmd" -n 's/.*__SYNC_SKIP_PARENT_MISSING__://p' \
			| head -n1 \
			| "$sed_cmd" 's/[[:space:]]*$//'
		)"
		[ -z "$skipped_parent" ] && skipped_parent="${targetparentfull:-$targetfull}"
		status_text="Skipped: $skipped_parent does not exist on the remote host ($mode_label mode requires existing project directory)."
		printf "Status        : %s\n\n" "$(color yellow "$status_text")"
		record_sync_result "$server" "Webmin" "skipped" "$status_text"
	# Every other nonzero transfer result is an error.
	else
		short_err="$(short_error_text "$rsync_output" "$rsync_status")"
		status_text="Error: $short_err"
		printf "Status        : %s\n\n" "$(color red "$status_text")"
		record_sync_result "$server" "Webmin" "error" "$status_text"
	fi

	# Shared themes need a separately reported Usermin copy.
	if [ -n "$target_usermin" ]; then
		printf "Syncing to    : %s %s\n" "$(color cyan "$server")" "$(target_label_suffix "Usermin")"
		printf 'Transport     : %s\n' "$(color cyan SSH)"
		# Single files guard their project root; whole copies guard the destination.
		rsyncpathguard="$(rsync_guard_option "${targetparentfull_usermin:-$targetfull_usermin}")"

		cmdsync="${local_nohup_sshpass}${rsync_cmd} ${rsyncdefflags} ${rsyncextraflags} ${rsyncdefexcludeflags} ${rsyncpathguard} -e \"$ssh_cmd$local_sshport_opt ${local_sshnocheck}\" \"$sourcefull\" $user@$ssh_host:\"$targetfull_usermin\"/"
		cmd_print="$cmdsync"
		# Hide the password in the Usermin command display too.
		if [ -n "$password" ]; then
			cmd_print="${cmd_print//$password/<password>}"
		fi
		printf "Command used  : %s\n" "$(color dim "$cmd_print")"

		# Usermin reuses the transport but keeps its own result and retry count.
		run_command_with_retries "$cmdsync" "rsync"
		rsync_output="$retry_output"
		rsync_status="$retry_status"
		rsync_attempts="$retry_attempts"

		# Record Usermin success separately from Webmin success.
		if [ "$rsync_status" -eq 0 ]; then
			# Show recovered transient failures in the Usermin result.
			if [ "$rsync_attempts" -gt 1 ]; then
				status_text="Success (after $rsync_attempts attempts)"
			# The Usermin transfer succeeded on its first attempt.
			else
				status_text="Success"
			fi
			printf "Status        : %s\n\n" "$(color green "$status_text")"
			record_sync_result "$server" "Usermin" "success" "$status_text"
		# A missing Usermin root is an intentional guard skip.
		elif printf '%s\n' "$rsync_output" | grep -q '__SYNC_SKIP_PARENT_MISSING__:'; then
			skipped_parent="$(
				printf '%s\n' "$rsync_output" \
				| "$sed_cmd" -n 's/.*__SYNC_SKIP_PARENT_MISSING__://p' \
				| head -n1 \
				| "$sed_cmd" 's/[[:space:]]*$//'
			)"
			[ -z "$skipped_parent" ] && skipped_parent="${targetparentfull_usermin:-$targetfull_usermin}"
			status_text="Skipped: $skipped_parent does not exist on the remote host ($mode_label mode requires existing project directory)."
			printf "Status        : %s\n\n" "$(color yellow "$status_text")"
			record_sync_result "$server" "Usermin" "skipped" "$status_text"
		# Other Usermin transfer failures make the overall result an error.
		else
			short_err="$(short_error_text "$rsync_output" "$rsync_status")"
			status_text="Error: $short_err"
			printf "Status        : %s\n\n" "$(color red "$status_text")"
			record_sync_result "$server" "Usermin" "error" "$status_text"
		fi
	fi

	# Only the SSH path schedules an automatic miniserv restart.
	if [ "$mode_label" = "single" ] && printf '%s\n' "$source_rel" | grep -q 'miniserv.pl'; then
		(
			sleep 2
			local min_restart_cmd=""
			# Usermin sources require a Usermin service restart.
			if [ "$project_root" = "usermin" ]; then
				min_restart_cmd="systemctl restart usermin"
			# Other miniserv sources select the Webmin service.
			else
				min_restart_cmd="systemctl restart webmin"
			fi

			local cmd
			# The background restart uses the same password authentication.
			if printf '%s\n' "$local_sshnocheck" | grep -q ' -o PubkeyAuthentication=no'; then
				cmd="$sshpass_cmd -p $password $ssh_cmd$local_sshport_opt -t -T $local_sshnocheck root@$ssh_host \"$min_restart_cmd\""
			# Key-authenticated restarts bypass sshpass.
			else
				cmd="$ssh_cmd$local_sshport_opt -t -T $local_sshnocheck root@$ssh_host \"$min_restart_cmd\""
			fi
			eval "$nohup_cmd $cmd >/dev/null 2>&1 &"
		) &
	fi
}

# Run hosts in parallel, keeping detailed output grouped and progress visible.
declare -a job_pids
declare -a job_logs
declare -a job_results
declare -a job_progress job_last_progress job_progress_at job_started_at job_elapsed
job_pids=()
job_logs=()
job_results=()
job_progress=() job_last_progress=() job_progress_at=() job_started_at=()
job_elapsed=()

idx=0
for h in "${selected_hosts[@]}"; do
	# Separate logs, result rows and progress so the parent can poll safely.
	log_file="$(mktemp "/tmp/sync-host-${idx}.XXXX")"
	result_file="$(mktemp "/tmp/sync-host-result-${idx}.XXXX")"
	progress_file="$(mktemp "/tmp/sync-host-progress-${idx}.XXXX")"
	job_logs[idx]="$log_file"
	job_results[idx]="$result_file"
	job_progress[idx]="$progress_file"
	job_last_progress[idx]=""
	job_progress_at[idx]=$SECONDS
	job_started_at[idx]=$SECONDS

	# Isolate host-specific variables and keep both output streams together.
	(
		host_result_file="$result_file"
		host_progress_file="$progress_file"
		process_host "$h"
	) >"$log_file" 2>&1 &

	job_pids[idx]=$!
	((idx++))
done

# Print finished hosts promptly; a slow first host must not hide other results.
pending_jobs=${#job_pids[@]}
while [ "$pending_jobs" -gt 0 ]; do
	for i in "${!job_pids[@]}"; do
		# Completed hosts keep their full report together, without interleaving.
		if ! kill -0 "${job_pids[$i]}" 2>/dev/null; then
			wait "${job_pids[$i]}" >/dev/null 2>&1
			job_elapsed[i]=$((SECONDS - job_started_at[i]))
			cat "${job_logs[$i]}"
			rm -f "${job_logs[$i]}" "${job_progress[$i]}"
			unset "job_pids[$i]"
			pending_jobs=$((pending_jobs - 1))
			continue
		fi
		# Read the latest worker stage separately from its captured output.
		progress=""
		IFS= read -r progress <"${job_progress[$i]}" || true
		# Show stage changes immediately and repeat pending stages every 10s.
		if [ -n "$progress" ] &&
		   { [ "$progress" != "${job_last_progress[$i]}" ] ||
		     [ "$((SECONDS - job_progress_at[i]))" -ge 10 ]; }; then
			progress_text="$progress"
			# Elapsed time confirms that the parent still monitors a slow worker.
			if [ "$progress" = "${job_last_progress[$i]}" ]; then
				progress_text+=" ($((SECONDS - job_started_at[i]))s elapsed)"
			fi
			printf 'Progress      : %s : %s\n' \
				"$(color cyan "${display_hosts[$i]}")" "$(color gray "$progress_text")"
			job_last_progress[i]="$progress"
			job_progress_at[i]=$SECONDS
		fi
	done
	# Poll only while workers remain; transfer deadlines stay in their workers.
	[ "$pending_jobs" -eq 0 ] || sleep 0.1
done

# Preserve the summary's exit status while deleting its temporary result files.
print_sync_results
sync_exit_status=$?

for i in "${!job_results[@]}"; do
	rm -f "${job_results[$i]}"
done

exit "$sync_exit_status"
