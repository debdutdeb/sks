#!/bin/sh

# file, because direnv subshells, avoiding mistaking wrong process on double  kills etc.
DBUS_SESSION_BUS_PID_FILE="$ROOT/dbus_session.pid"
dbus_session_environment_file="$ROOT/dbus_session.env"

file_exists_and_non_empty() {
	: "${1?filename required as argument}"
	test -f "$1" && tr -d '[[:space:]]' < "$1" | grep -Eq '.+'
}

is_dbus_running() {
	file_exists_and_non_empty $DBUS_SESSION_BUS_PID_FILE
}

log() {
	: ${1?arg1 label required} ${2?arg2+ message required}
	local label="$1"
	shift
	printf "[%s] %s\n" "$label" "$*"
}

info() { log info "$*"; }
error() { log error "$*"; }

start_dbus() {
	eval "$(dbus-launch --sh-syntax)"
	export DBUS_SESSION_BUS_PID
	env | awk '/^DBUS_SESSION_/' > dbus_session.env
	echo "$DBUS_SESSION_BUS_PID" > "$DBUS_SESSION_BUS_PID_FILE"
}

load_dbus() {
	if file_exists_and_non_empty "$dbus_session_environment_file"; then
		set -a
		source "$dbus_session_environment_file"
		info existing dbus session loaded
	else
		error dbus session not running
	fi
}

kill_dbus() {
	if is_dbus_running; then
		kill -9 "$(cat $DBUS_SESSION_BUS_PID_FILE)"
		rm -f $DBUS_SESSION_BUS_PID_FILE
	else
		info dbus is not running
	fi
}

restart_dbus() {
	kill_dbus
	start_dbus
}
