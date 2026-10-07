## Script Stash

A collection of useful scripts for sysadmin tasks, automation, and everyday
problem-solving. This is my personal toolbox of utilities I built over time.

### Scripts

#### Perl Scripts

- **check-apache-vhosts.pl**  
  Tests Apache virtual host configurations by enabling them one by one and
  verifying the configuration remains valid.
- **net-ip-lookup.pl**  
  Lookup comprehensive network information about an IP address or hostname
  including geolocation, ISP, ASN, timezone. Performs network diagnostics (ping,
  traceroute, port scanning).

#### Bash Scripts

- **age.bash**  
  Encrypts and decrypts files using `age` with SSH public key recipients found
  in the `~/.age` directory. Supports listing available recipient keys,
  encrypting for all or specific recipients, and decrypting with default or
  specified private keys.
- **apache-log-stats.bash** [ &#x26D3; ](https://forum.virtualmin.com/t/fast-apache-access-and-error-log-analyzer-with-rotated-logs-geoip/136282?u=ilia)  
  Streaming parser for Apache access and error logs. Extracts top IPs, URLs,
  status codes, methods, 404s, 5xx errors, busiest hours, and bandwidth stats.
  Supports rotated `.gz`/`.tar.gz` files, multiple inputs, optional GeoIP
  lookups, and progress meter. Lite mode for fast analysis, full mode for
  UA/referrer tables.
- **discourse-user-triage.bash**  
  Builds a Discourse support triage report for a target user, including profile
  details, recent activity, latest unique topics, optional same-IP correlation,
  and AI-generated scoring/recommendations for prioritization.
- **gh-update-mentions.bash**  
  Replaces an old GitHub username with a new one in issue and pull request
  bodies and comments across all repositories using the GitHub CLI.
- **hosts-update-segment.bash**  
  Recreates `/etc/hosts` entries for a specific segment block based on the
  template while keeping the rest of the file unchanged and saving a backup
  first.
- **hosts-sync.bash**  
  Syncs local Git projects to remote `debug-*` hosts defined in `/etc/hosts`,
  with specific support for Webmin and its modules, filtering by running virtual
  machine or domain patterns, and syncing full projects, current module
  directories, or single files over `rsync`.
- **hosts-mount.bash**
  Manages persistent NFS automounts for UTM guest filesystems on macOS.
- **hosts-local-lib.bash**
  Shared helpers for host parsing, VM matching, timeouts and NFS checks.
- **hosts-sync-exec.bash**  
  Runs an arbitrary shell command across selected debug hosts via
  `hosts-sync.bash` remote-command mode, defaulting to currently running local
  VMs and preserving command arguments through shell-quoting.
- **utm-nfs-setup.bash**
  Sets up NFS root exports on Linux guests for the connected Mac, with
  client-specific rules in a selected nftables profile.
- **hosts-connect.bash**  
  Convenience wrapper around `ssh` to connect to `debug-*` hosts using short
  names, resolving the full hostname from `/etc/hosts` and reading the SSH
  password from an environment variable or standard input if needed.
- **package-diff.bash**  
  Compares two packages or archives (RPM, DEB, TAR), summarizing added, removed,
  and changed files (including package scripts), with optional metadata,
  side-by-side diffs, and the ability to skip diffing selected paths.
- **ssh-dl.bash**  
  Downloads files or directory trees from a remote host over SSH with filtering
  by size, extension, name patterns, or content, optional list/stats-only modes,
  and sorted selection before streaming selected results to a local destination.

### Requirements

Scripts might have different dependencies. Check the comments at the top of each
script for any specific requirements.

### Contributing

This is a personal collection, but if you find a bug or have a suggestion, feel
free to open an issue.

### License

MIT License
