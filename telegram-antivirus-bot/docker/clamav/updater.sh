#!/bin/sh
# Runs freshclam on a schedule and when the scan worker asks for it.
#
# Protocol in /control: the worker writes "<number>" to "request"; the answer
# "<number> <exit code> <message>" is written to "result". The request content
# is reduced to digits and never used in a command.
set -u

control=/control
interval="${UPDATE_INTERVAL_SECONDS:-14400}"
config=/tmp/freshclam.conf
output=/tmp/freshclam.out

cat > "$config" <<EOF
DatabaseDirectory /var/lib/clamav
DatabaseMirror ${FRESHCLAM_MIRROR:-database.clamav.net}
Foreground yes
TestDatabases no
ConnectTimeout 30
ReceiveTimeout 300
MaxAttempts 3
EOF

update() {
    freshclam --config-file="$config" --stdout > "$output" 2>&1
    code=$?
    cat "$output"
    touch /tmp/last-run
    return "$code"
}

trap 'exit 0' TERM INT
rm -f "$control/request"
next=0
while :; do
    now=$(date +%s)
    if [ -f "$control/request" ]; then
        id=$(head -c 20 "$control/request" | tr -cd '0-9')
        rm -f "$control/request"
        update
        code=$?
        if [ "$code" -eq 0 ]; then
            if grep -q ' updated (' "$output"; then
                message="New definitions were installed."
            else
                message="The definitions were already up to date."
            fi
        else
            message="freshclam exit code $code (17 means the mirror asked to wait)"
        fi
        echo "$id $code $message" > "$control/.result.tmp"
        mv "$control/.result.tmp" "$control/result"
        next=$(( $(date +%s) + interval ))
    elif [ "$now" -ge "$next" ]; then
        if update; then
            next=$((now + interval))
        else
            echo "scheduled update failed; retrying in 30 minutes"
            next=$((now + 1800))
        fi
    fi
    sleep 5 &
    wait $!
done
