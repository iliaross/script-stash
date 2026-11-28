#!/usr/bin/env bash
# Restore or replace named snapshots of currently running UTM VMs.
# Copyright Ilia Ross <ilia@ross.gdn>
# Licensed under the MIT License

set -uo pipefail

# Resolve symlink installations before loading the shared timeout helper.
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

# Match hosts-sync's terminal colors while keeping redirected logs unstyled.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
	use_color=1
else
	# Redirected output and NO_COLOR use the same layout without ANSI styling.
	use_color=0
fi

# color(style, text): apply the hosts-sync palette when terminal colors are on.
color() {
	local style="$1" text="$2" code
	# Keep captured output readable by editors and other commands.
	if [ "$use_color" -eq 0 ]; then
		printf '%s' "$text"
		return
	fi
	case "$style" in
		bold) code=1 ;;
		dim) code=2 ;;
		red) code=91 ;;
		green) code=92 ;;
		yellow) code=93 ;;
		cyan) code=96 ;;
		gray) code=90 ;;
		badge_success) code='92;48;5;22' ;;
		badge_warning) code='93;48;5;58' ;;
		badge_danger) code='91;48;5;52' ;;
		badge_neutral) code='90;48;5;236' ;;
		*) printf '%s' "$text"; return ;;
	esac
	printf '\033[%sm%s\033[0m' "$code" "$text"
}

# badge(kind, label): give status labels the same width and colors as sync.
badge() {
	local kind="$1" label="$2" padded
	printf -v padded '%-7s' "$label"
	color "badge_$kind" "$padded"
}

# section(title): separate phases with the boxed headings used by hosts-sync.
section() {
	local title="$1" bar
	bar=$(printf '%*s' $(( ${#title} + 4 )) '' | tr ' ' '-')
	printf '%s\n%s\n%s\n' \
		"$(color gray "$bar")" \
		"$(color bold "| $title |")" \
		"$(color gray "$bar")"
}

# field(label, value, [style=cyan]): align the label and colored detail text.
field() {
	printf '%-16s: %s\n' "$1" "$(color "${3:-cyan}" "$2")"
}

# status(kind, label, message): show a badge followed by a short status message.
status() {
	printf '%-16s: %s %s\n' 'Status' "$(badge "$1" "$2")" "$3"
}

# Track the displayed step so failures appear beside the operation that failed.
progress_label="" progress_failed=0

# progress_begin(label, message): announce a step using the two-dot suffix.
progress_begin() {
	progress_label="$1" progress_failed=0
	field "$progress_label" "$2 .." gray
}

# progress_done(message): complete the current step and clear its label.
progress_done() {
	field "$progress_label" ".. done : $1" green
	progress_label=""
}

# progress_fail(message): report a step or validation failure on stderr.
progress_fail() {
	local message="${1%.}"
	hosts_error "$message" "${progress_label:-Status}: .. failed : "
	progress_failed=1
}

# usage(): describe restore, rotation, target selection and previews.
usage() {
	cat <<'EOF'
Usage:
  utm-snapshots.bash restore --snapshot NAME [--host FQDN | --vm UUID_OR_NAME] [--dry-run]
  utm-snapshots.bash rotate  --snapshot NAME [--host FQDN | --vm UUID_OR_NAME] [--dry-run]

Without --host or --vm, select all running UTM virtual machines (status: started).
--host matches an exact full hostname in a local UTM segment of /etc/hosts.
The debug- prefix is optional. Full hostnames distinguish Virtualmin from
Cloudmin; remote hosts, duplicate hostnames and ambiguous VM matches are refused.
--vm matches an exact UUID or complete VM name. Both selectors require a running
VM. Use either --host or --vm, not both.

restore replaces the guest's current state with the named snapshot.
rotate replaces an existing named snapshot with the guest's disks after shutdown.
Both actions request a clean shutdown, wait for it, then perform the snapshot
operation and start the VM again. Rotation does not save running memory.
Missing snapshots are skipped. If a VM fails validation, shutdown, the snapshot
operation, or startup, the script moves on to the next VM and exits nonzero
after the batch. VMs that were initially stopped stay untouched.
Shutdown is never forced. On failure, check UTM before restarting or retrying.

--dry-run validates and lists the plan without stopping VMs or changing snapshots.
Requires utmctl with snapshot list --json, snapshot restore and snapshot overwrite.
UTM_SNAPSHOT_TIMEOUT limits each command and each wait for a VM state change
(default: 300 seconds).
EOF
}

# fail(message): stop the batch with a useful error and a nonzero exit status.
fail() {
	progress_fail "$1"
	exit 1
}

# Parse arguments before querying UTM or acquiring a lock.
action="${1:-}"
case "$action" in
	--help|-h|"") usage; exit 0 ;;
	restore|rotate) shift ;;
	*) fail 'Choose restore or rotate; use --help for usage.' ;;
esac
snapshot="" vm_filter="" host_filter="" dry_run=0
# Reject invalid or repeated selectors before contacting UTM.
while [ "$#" -gt 0 ]; do
	case "$1" in
		--snapshot=*|--vm=*|--host=*)
			# Keep equals syntax consistent with the host sync CLI.
			option="${1%%=*}" value="${1#*=}"
			shift
			set -- "$option" "$value" "$@"
			;;
	esac
	case "$1" in
		--snapshot|--vm|--host)
			[ "$#" -ge 2 ] && [ -n "$2" ] && [[ "$2" != --* ]] || fail "Missing value for $1."
			case "$1" in
				--snapshot) [ -z "$snapshot" ] || fail 'Specify --snapshot once.'; snapshot="$2" ;;
				--vm) [ -z "$vm_filter" ] || fail 'Specify --vm once.'; vm_filter="$2" ;;
				--host)
					[ -z "$host_filter" ] || fail 'Specify --host once.'
					host_filter="${2#debug-}"
					hosts_valid_name "$host_filter" && [[ "$host_filter" == *.* ]] ||
						fail '--host requires a full hostname, such as alma10-pro.virtualmin.dev.'
					;;
			esac
			shift 2
			;;
		--dry-run) dry_run=1; shift ;;
		--help|-h) usage; exit 0 ;;
		*) fail "Unknown option: $1" ;;
	esac
done
# Reject incompatible selectors and invalid deadlines before acquiring a lock.
[ -n "$snapshot" ] || fail 'Specify --snapshot NAME.'
[ -z "$host_filter" ] || [ -z "$vm_filter" ] || fail 'Use either --host or --vm, not both.'
timeout="${UTM_SNAPSHOT_TIMEOUT:-300}"
hosts_valid_timeout "$timeout" || fail 'UTM_SNAPSHOT_TIMEOUT must be 1–86400 whole seconds.'
# Require the platform and metadata tools before creating temporary files.
[ "$(uname -s)" = Darwin ] || fail 'UTM snapshot management requires macOS.'
command -v utmctl >/dev/null 2>&1 || fail 'utmctl is not in PATH.'
command -v jq >/dev/null 2>&1 || fail 'jq is required to read UTM snapshot metadata.'

# Keep logs private and avoid pipes that a stalled child can hold open.
umask 077
task_dir="$(mktemp -d /tmp/utm-snapshots.XXXXXX)" || exit 1
lock_dir="/tmp/utm-snapshots-${UID}.lock"
have_lock=0
active_vm="" active_step=""

# report_incomplete_vm(message): identify the VM and step that need attention.
report_incomplete_vm() {
	printf '\n' >&2
	field 'Virtual machine' "$active_vm" >&2
	status danger error "$1 during $active_step" >&2
	field 'Recovery' 'Check UTM before starting the virtual machine or retrying' yellow >&2
	field 'Details' 'The operation may be incomplete' yellow >&2
}

# cleanup(): report unfinished work and remove this invocation's logs and lock.
cleanup() {
	# An interrupted operation needs a state check before retrying.
	if [ -n "$active_vm" ]; then
		# Cancellation can bypass the ordinary command failure reporter.
		if [ "$progress_failed" -eq 0 ]; then
			progress_fail "Interrupted during $active_step"
		fi
		report_incomplete_vm 'Batch stopped'
	fi
	rm -f "$task_dir"/*
	rmdir "$task_dir"
	# Another invocation's lock is never removed after a failed acquisition.
	if [ "$have_lock" -eq 1 ]; then
		rmdir "$lock_dir"
	fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# run_utm(command, [args...]): capture one UTM call without retrying it.
# Some utmctl Apple-event failures print an error but return status zero.
# Set utm_output from stdout; report failures separately on stderr.
run_utm() {
	local status message line
	utm_output=""
	hosts_timeout "$timeout" utmctl "$@" >"$task_dir/output" 2>"$task_dir/error"
	status=$?
	utm_output="$(cat "$task_dir/output")"
	# A deadline does not cancel an operation already accepted by the app.
	if [ "$status" -eq 124 ]; then
		progress_fail 'UTM command timed out'
		field 'Recovery' 'Check the virtual machine in UTM before retrying' yellow >&2
		field 'Details' 'The operation may still be running' yellow >&2
		return 1
	fi
	# Treat scripting errors as failures even when the CLI exits successfully.
	if [ "$status" -ne 0 ] || grep -qiE 'error from event:|^error:' "$task_dir/error" "$task_dir/output"; then
		# UTM commonly puts the actionable reason after the Apple-event header.
		message="$(awk 'NF { line = $0 } END { print line }' "$task_dir/output" "$task_dir/error")"
		message="${message#Error from event: }"
		message="${message#Error: }"
		progress_fail "${message:-utmctl failed (exit $status)}"
		printf '\n%s\n' "$(color red 'UTM output:')" >&2
		hosts_error "$(cat "$task_dir/output" "$task_dir/error")"
		field 'Command used' "utmctl $*" dim >&2
		# An Apple-event error is distinct from a failing CLI exit status.
		if [ "$status" -eq 0 ]; then
			field 'Details' 'utmctl reported an error despite exit status 0' yellow >&2
		else
			# A nonzero process status is useful even without an Apple-event
			# error.
			field 'Details' "utmctl failed (exit $status)" yellow >&2
		fi
		return 1
	fi
	# Shell diagnostics can accompany successful commands. Format those errors
	# without changing the meaning of ordinary utmctl warnings or notes.
	while IFS= read -r line || [ -n "$line" ]; do
		# Bash errors use a short filename and the shared error label.
		if [[ "$line" == *.bash:\ * ]]; then
			hosts_error "$line"
		else
			# Preserve other diagnostics without assigning them an error level.
			printf '%s\n' "$line" >&2
		fi
	done <"$task_dir/error"
}

# wait_for_state(uuid, expected, name): wait for a VM state within the timeout.
# expected is started or stopped; name is the VM name shown in errors.
wait_for_state() {
	local uuid="$1" expected="$2" name="$3" deadline=$((SECONDS + timeout))
	local timeout="$timeout" last_state=unknown
	while :; do
		# Give status calls only the remaining time, not a fresh full deadline.
		timeout=$((deadline - SECONDS))
		# Stop polling at the shared deadline without forcing a state change.
		if [ "$timeout" -le 0 ]; then
			progress_fail "Timed out waiting for the virtual machine to become $expected"
			field 'Virtual machine' "$name" >&2
			field 'Last state' "$last_state" yellow >&2
			field 'Details' 'No forced shutdown or further action was attempted' yellow >&2
			return 1
		fi
		# Check the reported state rather than trusting stop/start exit status.
		run_utm status "$uuid" || return 1
		last_state="$utm_output"
		# Start/stop calls can return before the guest reaches the requested state.
		if [ "$last_state" = "$expected" ]; then
			return 0
		fi
		sleep 1
	done
}

# Show the requested scope before building the virtual machine plan.
section 'Arguments and mode'
field 'Action' "$action"
field 'Snapshot' "$snapshot"
field 'Target' "${host_filter:-${vm_filter:-<all started virtual machines>}}"
mode=apply
# A preview builds the same plan but exits before shutdown or snapshot writes.
[ "$dry_run" -eq 0 ] || mode=dry-run
field 'Mode' "$mode"
field 'Timeout' "$timeout seconds"
field 'Sequence' "shutdown -> $action -> start" gray
printf '\n'

# Resolve one local debug hostname before making any UTM requests.
host_key=""
# Exact hostname selection also requires one local hosts-file record.
if [ -n "$host_filter" ]; then
	hosts_local_records "$hosts_file" >"$task_dir/hosts" || fail "Cannot read $hosts_file."
	host_matches=0 host_kind=""
	while IFS=$'\t' read -r host _ kind; do
		[ "$host" = "$host_filter" ] || continue
		host_matches=$((host_matches + 1))
		host_kind="$kind"
	done <"$task_dir/hosts"
	# Reject duplicates and non-VM hosts before deriving the shared guest key.
	[ "$host_matches" -gt 0 ] || fail "No debug-$host_filter entry in $hosts_file."
	[ "$host_matches" -eq 1 ] || fail "Duplicate hostname: $host_filter."
	[ "$host_kind" = local ] || [ "$host_kind" = mount ] ||
		fail "$host_filter is not a local UTM host; physical and remote machines have no UTM snapshots."
	host_key="$(hosts_host_key "$host_filter")"
fi

# Probe capabilities through help only; do not launch UTM for discovery.
for operation in list restore overwrite; do
	run_utm snapshot "$operation" --help || fail 'This utmctl lacks the required native snapshot interface.'
done
for operation in stop start status; do
	run_utm "$operation" --help || fail "This utmctl lacks the required $operation command."
done
# Serialize snapshot runs only after the app and required commands are present.
pgrep -x -U "$UID" UTM >/dev/null 2>&1 || fail 'Open UTM before managing snapshots.'
mkdir "$lock_dir" 2>/dev/null || fail "Another snapshot run holds $lock_dir."
have_lock=1
# Keep discovery output local so later steps use the same initial inventory.
run_utm list || exit 1
printf '%s\n' "$utm_output" >"$task_dir/vms"
: >"$task_dir/selected"
matches=0 host_vm_matches=0
while read -r uuid state name; do
	[[ "$uuid" =~ ^[[:xdigit:]-]{36}$ ]] || continue
	# Exact names and UUIDs avoid substring matches against unrelated VMs.
	if [ -n "$vm_filter" ] && [ "$uuid" != "$vm_filter" ] && [ "$name" != "$vm_filter" ]; then
		continue
	fi
	# Count stopped matches too: a duplicate mapping must require an exact UUID.
	if [ -n "$host_filter" ]; then
		[ "$(hosts_vm_key "$name")" = "$host_key" ] || continue
		host_vm_matches=$((host_vm_matches + 1))
	fi
	# Only initially started guests are eligible for shutdown and restart.
	[ "$state" = started ] || continue
	matches=$((matches + 1))
	printf '%s\t%s\n' "$uuid" "$name" >>"$task_dir/selected"
done <"$task_dir/vms"
# Resolve the entire selection before inspecting or changing any snapshots.
[ "$host_vm_matches" -le 1 ] || fail "Several UTM virtual machines map to $host_filter; select an exact UUID with --vm."
[ "$matches" -gt 0 ] || fail 'No matching started UTM virtual machines.'
# An exact display name can still belong to more than one VM.
if [ -n "$vm_filter" ] && [ "$matches" -gt 1 ]; then
	fail 'Several started virtual machines have that name; select a UUID.'
fi

# plan_snapshot(uuid, name): add a VM only if its named snapshot is usable.
plan_snapshot() {
	local uuid="$1" name="$2" count snapshot_id
	field 'Virtual machine' "$name"
	run_utm snapshot list "$uuid" --json || return 1
	# Validate field types before matching names or trusting snapshot IDs.
	printf '%s\n' "$utm_output" >"$task_dir/snapshots" || fail 'Cannot save snapshot metadata.'
	if ! jq -e 'type == "array" and all(.[];
		(.id | type == "string" and length > 0) and
		(.name | type == "string") and (.dataMissing | type == "boolean"))' \
		"$task_dir/snapshots" >/dev/null; then
		progress_fail "Invalid snapshot metadata for $name."
		return 1
	fi
	count="$(jq --arg label "$snapshot" '[.[] | select(.name == $label)] | length' "$task_dir/snapshots")" || return 1
	# Missing snapshots must be created in UTM before this script can use them.
	if [ "$count" -eq 0 ]; then
		status warning warning "Skipped: no snapshot named $snapshot"
		printf '\n'
		return 0
	fi
	# Require a unique name and metadata reporting no missing snapshot data.
	if [ "$count" -ne 1 ]; then
		progress_fail "Several snapshots named $snapshot on $name; rename them in UTM first."
		return 1
	fi
	if ! jq -e --arg label "$snapshot" '.[] | select(.name == $label) | .dataMissing == false' \
		"$task_dir/snapshots" >/dev/null; then
		progress_fail "Snapshot data is missing for $name."
		return 1
	fi
	snapshot_id="$(jq -r --arg label "$snapshot" '.[] | select(.name == $label) | .id' "$task_dir/snapshots")" || return 1
	if ! [[ "$snapshot_id" =~ ^[[:xdigit:]-]{36}$ ]]; then
		progress_fail "Invalid snapshot identifier for $name."
		return 1
	fi
	# Save IDs, not names, so execution uses exactly the snapshots just checked.
	printf '%s\t%s\t%s\n' "$uuid" "$snapshot_id" "$name" >>"$task_dir/plan" || fail 'Cannot write the snapshot plan.'
	field 'Snapshot ID' "$snapshot_id" gray
	status neutral planned "$action"
	printf '\n'
}

# apply_snapshot(uuid, snapshot_id, name): stop at the first failed step on this VM.
apply_snapshot() {
	local uuid="$1" snapshot_id="$2" name="$3"
	field 'Virtual machine' "$name"
	field 'Snapshot' "$snapshot"
	# Recheck running state immediately before each action.
	run_utm status "$uuid" || return 1
	if [ "$utm_output" != started ]; then
		progress_fail "$name is no longer started."
		return 1
	fi
	# Clean shutdown works for disk-only snapshots and the Apple VM backend.
	active_vm="$name" active_step="shutdown"
	progress_begin 'Shutdown' 'Requesting clean shutdown'
	run_utm stop "$uuid" --request || return 1
	wait_for_state "$uuid" stopped "$name" || return 1
	progress_done 'virtual machine is stopped'
	# Report success only after UTM returns without an error.
	active_step="$action"
	progress_begin 'Progress' "Applying $action"
	run_utm snapshot "$operation" "$uuid" --snapshot "$snapshot_id" || return 1
	progress_done "snapshot $action succeeded"
	# Start only after confirmed success; a failed restore may be incomplete.
	active_step="startup after $action"
	progress_begin 'Startup' 'Starting virtual machine'
	run_utm start "$uuid" || return 1
	wait_for_state "$uuid" started "$name" || return 1
	progress_done 'virtual machine is started'
	active_vm="" active_step=""
	status success success "Completed $action; virtual machine is started"
	printf '\n'
}

# Check all selected snapshots before changing any VM.
section 'Snapshot plan'
: >"$task_dir/plan" || fail 'Cannot create the snapshot plan.'
failed_vms=0
while IFS=$'\t' read -r uuid name; do
	plan_snapshot "$uuid" "$name" || failed_vms=$((failed_vms + 1))
done <"$task_dir/selected"

if [ ! -s "$task_dir/plan" ]; then
	field 'Status' 'No snapshots planned; nothing to do' yellow
elif [ "$dry_run" -eq 0 ]; then
	section 'Applying snapshots'
	operation=restore
	[ "$action" != rotate ] || operation=overwrite
	while IFS=$'\t' read -r uuid snapshot_id name; do
		if ! apply_snapshot "$uuid" "$snapshot_id" "$name"; then
			failed_vms=$((failed_vms + 1))
			# A failure before shutdown leaves the guest untouched.
			[ -z "$active_vm" ] || report_incomplete_vm 'Failed'
			active_vm="" active_step="" progress_label="" progress_failed=0
		fi
	done <"$task_dir/plan"
fi

if [ "$failed_vms" -gt 0 ]; then
	field 'Failed VMs' "$failed_vms" red >&2
	exit 1
fi
