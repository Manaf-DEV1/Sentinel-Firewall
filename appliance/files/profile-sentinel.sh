# /etc/profile.d/sentinel.sh — SentinelFirewall operator shortcuts.
# Lets the operator type bare commands (logs, status, gui, help, …) instead of
# the full `sentinel <cmd>`. The heavy lifting is in /usr/local/sbin/sentinel.
if [ -x /usr/local/sbin/sentinel ]; then
  for _c in status logs gui monitor start stop restart key license fingerprint net gateway update version guide; do
    eval "${_c}() { command sentinel ${_c} \"\$@\"; }"
  done
  help() { command sentinel help; }
  menu() { command sentinel help; }
  unset _c
fi
