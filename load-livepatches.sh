#!/bin/sh
# load-livepatches.sh
#
# Load every livepatch module found in
#   /lib/modules/$(uname -r)/livepatches
# at boot. Intended to be driven by load-livepatches.service, but can be
# run by hand too.
#
# A "livepatch module" is an ordinary .ko whose modinfo carries the
# `livepatch=Y` tag. We insmod each one directly (they usually live
# outside the standard module search path and have no modules.dep entry,
# so modprobe-by-name would not find them). Already-loaded patches are
# skipped; failures are logged but do not abort the rest.
#
# The kernel permits only ONE livepatch in transition at a time: a second
# klp_enable_patch() issued while another patch is still transitioning
# returns -EBUSY (-16). insmod returns as soon as the transition *starts*,
# so between patches we wait for the previous one's transition to finish.
#
# Exit status: 0 if every patch in the directory is loaded (or already
# was), 1 if one or more failed.

set -u

PATH="/sbin:/usr/sbin:/bin:/usr/bin:${PATH:-}"
export PATH

# Resolve the tools we need to absolute-ish commands.
find_tool() {
	for c in "$@"; do
		if command -v "$c" >/dev/null 2>&1; then
			printf '%s\n' "$c"
			return 0
		fi
	done
	return 1
}

MODINFO="$(find_tool modinfo /sbin/modinfo /usr/sbin/modinfo)" || MODINFO=""
INSMOD="$(find_tool insmod /sbin/insmod /usr/sbin/insmod)" || INSMOD=""

KREL="$(uname -r)"
LPDIR="${LIVEPATCH_DIR:-/lib/modules/${KREL}/livepatches}"

log() {
	# Log to the journal (stderr is captured by systemd) and be quiet
	# about it when run interactively without a tty.
	echo "load-livepatches: $*" >&2
}

# Translate a .ko filename into the module name the kernel uses:
# basename, drop .ko[.xz|.gz|.zst], and replace '-' with '_'.
ko_modname() {
	bn="$(basename "$1")"
	bn="${bn%.ko}"
	bn="${bn%.ko.xz}"
	bn="${bn%.ko.gz}"
	bn="${bn%.ko.zst}"
	# in case compression suffix stripped before .ko
	bn="${bn%.ko}"
	printf '%s\n' "$bn" | tr '-' '_'
}

is_loaded() {
	# $1 = module name (underscored)
	[ -d "/sys/module/$1" ]
}

is_livepatch_ko() {
	# $1 = path to .ko. True if modinfo reports livepatch=Y.
	# If modinfo is unavailable we cannot verify the tag; treat the
	# module as a livepatch candidate rather than silently skipping it.
	[ -z "$MODINFO" ] && return 0
	"$MODINFO" -F livepatch "$1" 2>/dev/null | grep -qi '^Y$'
}

# Wait for a patch's transition to finish so the next klp_enable_patch()
# does not hit -EBUSY. Poll /sys/kernel/livepatch/<name>/transition until
# it reads 0 (idle). $1 = module name, $2 = timeout seconds (default 60).
wait_transition() {
	wt_name="$1"
	wt_max="${2:-60}"
	wt_f="/sys/kernel/livepatch/${wt_name}/transition"
	[ -e "$wt_f" ] || return 0
	wt_n=0
	while [ "$(cat "$wt_f" 2>/dev/null || echo 0)" = "1" ]; do
		wt_n=$((wt_n + 1))
		if [ "$wt_n" -gt "$wt_max" ]; then
			log "WARN: $wt_name still transitioning after ${wt_max}s"
			return 1
		fi
		sleep 1
	done
	return 0
}

if [ ! -d "$LPDIR" ]; then
	log "no livepatch directory at $LPDIR; nothing to do"
	exit 0
fi

# Collect candidate modules (sorted for deterministic order).
set --
for ko in "$LPDIR"/*.ko "$LPDIR"/*.ko.xz "$LPDIR"/*.ko.gz "$LPDIR"/*.ko.zst; do
	[ -e "$ko" ] || continue
	set -- "$@" "$ko"
done

if [ "$#" -eq 0 ]; then
	log "no .ko files in $LPDIR; nothing to do"
	exit 0
fi

rc=0
for ko in "$@"; do
	name="$(ko_modname "$ko")"

	if ! is_livepatch_ko "$ko"; then
		log "skip $ko (not tagged livepatch=Y)"
		continue
	fi

	if is_loaded "$name"; then
		log "already loaded: $name"
		continue
	fi

	if [ -z "$INSMOD" ]; then
		log "FATAL: insmod not found in PATH"
		exit 1
	fi

	# Serialize: never start an enable while another patch transitions.
	for other in /sys/kernel/livepatch/*/transition; do
		[ -e "$other" ] || continue
		busy="$(cat "$other" 2>/dev/null || echo 0)"
		if [ "$busy" = "1" ]; then
			onm="$(basename "$(dirname "$other")")"
			log "waiting for in-flight transition of $onm before loading $name"
			wait_transition "$onm" 60
		fi
	done

	if "$INSMOD" "$ko" 2>/dev/null; then
		# Confirm the klp patch registered, then wait for its
		# transition so the NEXT enable does not hit -EBUSY.
		if [ -d "/sys/kernel/livepatch/$name" ]; then
			wait_transition "$name" 60
			state="$(cat "/sys/kernel/livepatch/$name/enabled" 2>/dev/null || echo '?')"
			log "loaded $name (livepatch enabled=$state)"
		else
			log "loaded $name"
		fi
	else
		# insmod may fail because it is already loaded (race) — re-check.
		if is_loaded "$name"; then
			log "already loaded: $name"
		else
			log "FAILED to load $ko"
			rc=1
		fi
	fi
done

exit "$rc"
