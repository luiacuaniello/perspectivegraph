#!/bin/sh
# The backup service of the single-VM recipe (docker-compose.vm.yml): dumps the graph
# database into /backups (./backups on the host) every BACKUP_HOURS (24), keeping the newest
# BACKUP_KEEP (14).
#
#   (no argument)  the service: a dump whenever the newest is BACKUP_HOURS old
#   once           one dump, then exit:  docker compose run --rm backup once
#   check          the healthcheck: is there a dump younger than BACKUP_HOURS + 1h?
#
# A dump is pg_dump's custom format: compressed, and what scripts/prod-restore.sh reads.
# It holds the whole engine - the graph, triage decisions, tickets, verdicts and the audit
# chain, because the recipe keeps all of them in Postgres - so it is as sensitive as the
# attack map itself: written 600, and to be copied off this machine encrypted.
set -eu
umask 077

hours=${BACKUP_HOURS:-24}
keep=${BACKUP_KEEP:-14}
case "$hours$keep" in
	*[!0-9]*) echo "backup: BACKUP_HOURS and BACKUP_KEEP must be whole numbers" >&2; exit 2 ;;
esac
# Zero hours is a loop that dumps without pause; zero kept deletes the dump just written.
if [ "$hours" -lt 1 ] || [ "$keep" -lt 1 ]; then
	echo "backup: BACKUP_HOURS and BACKUP_KEEP must be at least 1" >&2
	exit 2
fi

# younger_than MINUTES: is there a dump younger than that?
younger_than() { [ -n "$(find /backups -maxdepth 1 -name 'pg-graph-*.dump' -mmin "-$1")" ]; }

if [ "${1:-}" = check ]; then
	younger_than $((hours * 60 + 60))
	exit
fi

PGPASSWORD=$(cat /run/secrets/postgres_password)
export PGPASSWORD

dump() {
	name="pg-graph-$(date -u +%Y%m%dT%H%M%SZ).dump"
	# Written under another name and renamed once pg_dump succeeds, so a dump cut short - a
	# full disk, a restart - never sits in the directory looking like a finished one.
	if pg_dump --format=custom --no-owner --file="/backups/.$name.partial"; then
		mv "/backups/.$name.partial" "/backups/$name"
		echo "backup: wrote $name ($(wc -c <"/backups/$name") bytes)"
	else
		rm -f "/backups/.$name.partial"
		echo "backup: pg_dump failed; the earlier dumps are kept" >&2
		return 1
	fi
	# The names sort by time; everything past the newest $keep goes.
	find /backups -maxdepth 1 -name 'pg-graph-*.dump' | sort -r | tail -n +$((keep + 1)) |
		while read -r old; do
			rm -f "$old" && echo "backup: removed ${old#/backups/}"
		done
}

if [ "${1:-}" = once ]; then
	dump
	exit
fi
# Looked at every five minutes, by the age of the newest dump: a restart of this container
# then takes no extra one, which would push an older one out. A dump that fails is tried again
# after five minutes, then ten, and so on up to BACKUP_HOURS: after a reboot the database can
# come up later than this container, but a full disk stays full.
retry=300
while :; do
	if younger_than $((hours * 60)) || dump; then
		retry=300
		sleep 300
	else
		sleep "$retry"
		retry=$((retry * 2))
		[ "$retry" -le $((hours * 3600)) ] || retry=$((hours * 3600))
	fi
done
