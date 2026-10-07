#!/usr/bin/env bash
# Configure a Linux guest for root NFS mounts from the connected Mac.
# Copyright Ilia Ross <ilia@ross.gdn>
# Licensed under the MIT License

set -Eeuo pipefail

# fail(message): stop setup with a readable error.
fail() { printf '[ERROR] %s\n' "$*" >&2; exit 1; }

# on_error(status, line): preserve the failing command's status.
on_error() {
    printf '[ERROR] NFS setup failed at line %s (exit %s)\n' "$2" "$1" >&2
    exit "$1"
}
trap 'on_error "$?" "$LINENO"' ERR

# usage(): describe standalone guest setup and saved profile selection.
usage() {
    cat <<'EOF'
Usage:
  utm-nfs-setup.bash [--profile NAME] [--dry-run]
  utm-nfs-setup.bash --list-profiles

Run as root inside the Linux guest over SSH from the Mac, using hosts-sync.bash
exec if needed. The script reads the Mac's address from SSH_CONNECTION and uses
the installed Webmin nftables module to update an existing firewall profile.

--profile NAME   Select a saved nftables table by name, or family/name.
                 Default: the first saved ip/inet table with an input filter
                 chain, in the order shown by --list-profiles.
--list-profiles  List eligible saved tables without changing the guest.
--dry-run        Check the selected profile and exports without changing them.

Setup installs NFS on Rocky/AlmaLinux or Debian/Ubuntu and exports / to the Mac
with root access. It adds NFS rules for the Mac's IPv4 address to the selected
table's input filter chains. Backups are saved in /root/macos-nfs-backup.*
on the guest.
Use hosts-mount.bash separately to register the Mac's mounts.
EOF
}

# Parse options before checking guest services or making any changes.
action=apply profile=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --profile=*)
            # Route both option spellings through the same validation.
            value="${1#*=}"
            shift
            set -- --profile "$value" "$@"
            ;;
    esac
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --profile)
            [ "$#" -ge 2 ] && [ -n "$2" ] && [[ "$2" != --* ]] ||
                fail 'Specify a name after --profile'
            [ -z "$profile" ] || fail 'Specify --profile once'
            [[ "$2" =~ ^((ip|inet)/)?[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] ||
                fail 'Use a profile name, optionally prefixed by ip/ or inet/'
            profile="$2"
            shift 2
            ;;
        --list-profiles|--dry-run)
            [ "$action" = apply ] || fail 'Use either --list-profiles or --dry-run, not both'
            # Listing reads configuration; a preview also validates the selection.
            if [ "$1" = --list-profiles ]; then action=list; else action=check; fi
            shift
            ;;
        *) fail "Unknown option: $1" ;;
    esac
done
[ "$action" != list ] || [ -z "$profile" ] || fail '--list-profiles does not take --profile'

# Require root on Linux and use the SSH peer as the NFS client.
[[ "$(uname -s)" == Linux && "$EUID" -eq 0 ]] || fail 'Run on a Linux guest as root'
read -r mac_ip _ <<< "${SSH_CONNECTION:-}"
[[ "$mac_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    fail 'SSH_CONNECTION must contain the Mac IPv4 address'
# shellcheck source=/dev/null
source /etc/os-release
case "$ID" in
    rocky|almalinux) nfs_service=nfs-server ;;
    debian|ubuntu) nfs_service=nfs-kernel-server ;;
    *) fail "Unsupported distribution: $ID" ;;
esac

# Use the same installed module and rules files as Webmin's firewall editor.
command -v nft >/dev/null || fail 'nft is not installed'
[[ "$(systemctl show -p LoadState --value nftables.service)" == loaded ]] ||
    fail 'The nftables service is not installed'
webmin_root="$(awk -F= '$1 == "root" { print substr($0, 6); exit }' /etc/webmin/miniserv.conf)"
[[ "$webmin_root" == /* && -f "$webmin_root/nftables/nftables-lib.pl" ]] ||
    fail 'Cannot locate the installed Webmin nftables module'

# firewall(mode, [backup_dir]): check or update the saved and live NFS rules.
# mode is list, check or apply; apply requires a directory for the file backup.
# Webmin locates included tables; nft applies only NFS client rules at runtime.
firewall() (
    cd "$webmin_root/nftables"
    WEBMIN_CONFIG=/etc/webmin FOREIGN_MODULE_NAME=nftables \
        FOREIGN_ROOT_DIRECTORY="$webmin_root" \
        perl -I"$webmin_root" - "$1" "$mac_ip" "${2:-}" "$profile" <<'NFT_PERL'
use strict;
use warnings;
use File::Copy qw(copy);
use File::Temp qw(tempfile);
use JSON::PP qw(decode_json);
# Convert Webmin errors to exceptions so a failed save can restore its backup.
our $error_must_die;
require './nftables-lib.pl';
$error_must_die = 1;

# Validate inputs independently of the calling shell before building any rules.
my ($mode, $ip, $backup_dir, $requested) = @ARGV;
die "Unknown firewall action\n" if $mode !~ /\A(?:list|check|apply)\z/;
die "Invalid Mac IPv4 address\n" if
    $ip !~ /\A\d+\.\d+\.\d+\.\d+\z/ || grep { $_ > 255 } split(/\./, $ip);
# Refuse older Webmin modules that cannot preserve and validate saved tables.
foreach my $function (qw(get_nftables_save rewrite_nftables_file parse_rule_text
                        reindex_table_rules validate_nftables_files
                        get_nft_command update_last_config_change)) {
    die "Update Webmin's nftables module: missing $function\n" if !main->can($function);
}

# input_chains(table): find input filter chains in their saved order.
sub input_chains {
    my ($table) = @_;
    my $chains = $table->{'chains'} || {};
    my @chains = sort {
        ($chains->{$a}->{'order'} || 0) <=> ($chains->{$b}->{'order'} || 0) || $a cmp $b
    } grep {
        ($chains->{$_}->{'type'} || '') eq 'filter' &&
        ($chains->{$_}->{'hook'} || '') eq 'input'
    } keys %$chains;
    return @chains;
}

# Profiles are saved IPv4-capable tables with an input filter chain.
# Preserve Webmin's list order so the default matches --list-profiles.
my @tables = get_nftables_save();
my @profiles = grep {
    ($_->{'family'} eq 'inet' || $_->{'family'} eq 'ip') && input_chains($_)
} @tables;
die "No saved IPv4 nftables profile with an input filter chain found\n" if !@profiles;
# Listing stops before selecting a table or preparing a rule transaction.
if ($mode eq 'list') {
    print "[INFO] Available nftables profiles (first is the default)\n";
    print "$_->{'family'}/$_->{'name'}\n" foreach @profiles;
    exit 0;
}
# Match a requested name or family/name; default to the first table.
my @matches = $requested ne '' ? grep {
    $requested eq $_->{'name'} || $requested eq "$_->{'family'}/$_->{'name'}"
} @profiles : ($profiles[0]);
die "Nftables profile not found: $requested\n" if !@matches;
die "Ambiguous nftables profile: $requested; use family/name\n" if @matches > 1;
my $table = $matches[0];
# A table repeated across saved files cannot be updated unambiguously.
my ($family, $name) = @{$table}{'family', 'name'};
my $selected = "$family/$name";
die "Duplicate saved profile: $selected\n" if
    (grep { $_->{'family'} eq $family && $_->{'name'} eq $name } @tables) > 1;
my @chains = input_chains($table);
# Plain identifiers prevent rule-file syntax from entering the nft batch.
foreach my $identifier ($name, @chains) {
    die "Unsupported nftables identifier: $identifier\n" if
        $identifier !~ /\A[a-zA-Z_][a-zA-Z0-9_.-]*\z/;
}
# Save only through a regular file and validate the full existing ruleset.
my $file = $table->{'file'};
die "Expected a regular saved firewall file\n" if !$file || !-f $file || -l $file;
print STDERR "[INFO] Selected nftables profile: $selected\n";
# Accepting in this table does not bypass another table's input policy.
if (@profiles > 1) {
    print STDERR "[INFO] Other profiles are unchanged; their input chains may also filter NFS\n";
}
my $error = validate_nftables_files();
die "Saved firewall validation failed: $error\n" if $error;

# NFSv3 over TCP also needs rpcbind and the fixed mountd port.
# Prepare one transaction for all input chains in the selected table.
my $nft = get_nft_command() or die "Cannot locate nft\n";
my @rules = (
    qq{ip saddr $ip tcp dport { 111, 2049, 20048 } accept comment "webmin-nfs-client-tcp"},
    qq{ip saddr $ip udp dport { 111, 20048 } accept comment "webmin-nfs-client-udp"},
);
my ($batch, $batch_file) = tempfile('macos-nfs-nft.XXXXXX', TMPDIR => 1, UNLINK => 1);
foreach my $chain (@chains) {
    # Read live handles instead of assuming saved rules match kernel handles.
    open(my $live, '-|', $nft, '-j', 'list', 'chain', $family, $name, $chain)
        or die "Cannot read $selected $chain: $!\n";
    my $json = do { local $/; <$live> };
    close($live) or die "Cannot read $selected $chain\n";
    my $active = decode_json($json);
    # Remove only earlier rules carrying this setup's markers.
    foreach my $entry (@{$active->{'nftables'}}) {
        my $rule = $entry->{'rule'} || next;
        next if ($rule->{'comment'} || '') !~ /\Awebmin-nfs-client-(tcp|udp)\z/;
        die "Invalid nft rule handle\n" if $rule->{'handle'} !~ /\A\d+\z/;
        print $batch "delete rule $family $name $chain handle $rule->{'handle'}\n";
    }
    # Each insert goes to the front; reverse the list to keep TCP first.
    foreach my $rule (reverse @rules) {
        print $batch "insert rule $family $name $chain $rule\n";
    }
}
close($batch) or die "Cannot finish the NFS rule batch: $!\n";
system($nft, '-c', '-f', $batch_file) == 0 or die "NFS rule validation failed\n";
# A preview validates the batch without saving or applying firewall rules.
if ($mode eq 'check') {
    # Return the exact selection to Bash so package installation cannot change it.
    print "$selected\n";
    exit 0;
}

# Back up the selected table's file and retain all other tables and rules.
my $backup = "$backup_dir/nftables.rules";
copy($file, $backup) or die "Cannot back up $file: $!\n";
print "[INFO] Firewall backup: $file -> $backup\n";
# Replace only this setup's marked rules in the selected input chains.
my %input = map { $_ => 1 } @chains;
$table->{'rules'} = [grep {
    !$input{$_->{'chain'} || ''} ||
    ($_->{'comment'} || '') !~ /\Awebmin-nfs-client-(tcp|udp)\z/
} @{$table->{'rules'}}];
# Prepend the same allow rules to the saved model used by Webmin.
foreach my $chain (@chains) {
    unshift(@{$table->{'rules'}}, map {
        my $rule = parse_rule_text($_);
        $rule->{'chain'} = $chain;
        $rule->{'text'} = $_;
        $rule;
    } @rules);
}
reindex_table_rules($table);
# Validate the saved replacement before applying the atomic live rule batch.
eval {
    rewrite_nftables_file($file, [grep { $_->{'file'} eq $file } @tables]);
    $error = validate_nftables_files();
    die "Saved firewall validation failed: $error\n" if $error;
    system($nft, '-f', $batch_file) == 0 or die "Applying NFS rules failed\n";
    1;
} or do {
    # A save or apply failure restores the saved file and retains the error.
    my $failure = $@;
    copy($backup, $file) or $failure .= "Restore $file from $backup: $!\n";
    die $failure;
};
update_last_config_change();
print "[SUCCESS] NFS rules applied and saved for $selected\n";
NFT_PERL
)

# Listing reads saved profiles without installing packages or applying rules.
if [[ "$action" == list ]]; then
    firewall list
    exit 0
fi

# Resolve the exact profile before installing packages or writing exports.
profile="$(firewall check)"
for config in /etc/exports /etc/exports.d/*.exports; do
    [[ -f "$config" ]] || continue
    [[ "$config" != /etc/exports.d/macos-lab.exports ]] || continue
    # Another root export may grant different clients or access rights.
    if awk '$1 == "/" { found=1 } END { exit !found }' "$config"; then
        fail "Review the existing / export in $config before running setup"
    fi
done
# Do not overwrite a symlink when installing either managed configuration file.
for config in /etc/exports.d/macos-lab.exports /etc/nfs.conf.d/macos-lab.conf; do
    [[ ! -L "$config" ]] || fail "Configuration is a symlink: $config"
done
# A preview checks the same inputs without changing the guest.
if [[ "$action" == check ]]; then
    printf '[SUCCESS] NFS setup checks passed for %s; no changes made\n' "$profile"
    exit 0
fi

# Install the distribution's NFS server without interactive package prompts.
printf '[INFO] Installing NFS on %s for Mac %s\n' "$PRETTY_NAME" "$mac_ip"
case "$ID" in
    rocky|almalinux) dnf -y install nfs-utils ;;
    debian|ubuntu)
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        apt-get -y -o Dpkg::Options::=--force-confold install nfs-kernel-server
        ;;
esac

# Keep earlier files in a private backup directory on the guest.
backup_dir="$(mktemp -d /root/macos-nfs-backup.XXXXXX)"
for config in /etc/exports.d/macos-lab.exports /etc/nfs.conf.d/macos-lab.conf; do
    # Preserve managed files from an earlier setup.
    if [[ -e "$config" ]]; then
        cp -a "$config" "$backup_dir/"
    fi
done
printf '[INFO] Configuration backup: %s\n' "$backup_dir"
# Map the Mac's NFS identities to root and require a reserved client port.
install -d -m 755 /etc/exports.d /etc/nfs.conf.d
printf '/ %s(rw,sync,all_squash,anonuid=0,anongid=0,no_subtree_check,secure)\n' \
    "$mac_ip" > /etc/exports.d/macos-lab.exports
# Fix mountd's port so the firewall rules cover its RPC traffic after restarts.
cat > /etc/nfs.conf.d/macos-lab.conf <<'NFS_CONF'
[nfsd]
vers3=y
tcp=y
udp=n
[mountd]
port=20048
NFS_CONF
chmod 644 /etc/exports.d/macos-lab.exports /etc/nfs.conf.d/macos-lab.conf

# Allow writable exports without disabling SELinux.
if command -v selinuxenabled >/dev/null && selinuxenabled; then
    setsebool -P nfs_export_all_rw on
fi
# Save the client rules before enabling or restarting NFS services.
firewall apply "$backup_dir"
systemctl enable nftables.service
systemctl enable --now rpcbind "$nfs_service"
systemctl restart nfs-mountd "$nfs_service"
# Reload exports and show the effective exports, RPC ports and filesystem tree.
exportfs -rav
exportfs -v
rpcinfo -p localhost
findmnt -R / -o TARGET,SOURCE,FSTYPE
printf '[SUCCESS] NFS server configured for %s\n' "$mac_ip"
