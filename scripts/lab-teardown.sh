# shellcheck shell=bash
# lab-teardown.sh - sourced by the labs that build something on a real AWS account.
#
# Each step of a teardown tolerates "already gone", and with it every other refusal: a session
# that has ended, a missing right. So the steps cannot say that the lab is gone. AWS can.

# gone <what> <command...>: true when AWS answers that there is no such thing, or lists none. A
# deletion takes a moment to show, so it asks for up to half a minute. A question that gets no
# answer proves nothing: that is false too, and said.
gone() {
  local what="$1" answer why err; shift
  err=$(mktemp)
  for _ in 1 2 3 4 5 6; do
    if ! answer=$("$@" 2>"$err"); then
      why=$(cat "$err"); rm -f "$err"
      case "$why" in *NoSuchEntity*) return 0 ;; esac
      say "  COULD NOT VERIFY: $what: ${why#$'\n'}"
      return 1
    fi
    case "$answer" in "" | None) rm -f "$err"; return 0 ;; esac
    sleep 5
  done
  rm -f "$err"
  say "  LEFT BEHIND: $what: $answer"
  return 1
}
