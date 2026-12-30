#!/bin/sh
# Makes real attack-looking log lines on YOUR OWN practice server, for testing the log check. Never point it elsewhere.
# Usage: attack_my_lab.sh WEB_URL SSH_HOST SSH_PORT SSH_KEY
# - sends a few dozen requests that look like scanners and injection attempts to WEB_URL (one each, no payload runs),
# - makes 25 SSH logins as made-up users fail (key-only, no password guessing), then logs in once with your key.
set -eu
URL=$1; HOST=$2; PORT=$3; KEY=$4
req() { curl -s -o /dev/null -A "$1" "$URL$2" || true; }
for i in 1 2 3 4 5 6; do req "sqlmap/1.8#stable (https://sqlmap.org)" "/product?id=1%20AND%20SLEEP(5)--$i"; done
req "sqlmap/1.8#stable" "/product?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"
req "Mozilla/5.0" "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
req "Mozilla/5.0" "/download?file=../../../../etc/passwd"
req '${jndi:ldap://127.0.0.1:1389/a}' "/"
req "Mozilla/5.0 zgrab/0.x" "/.env"
for p in .git/config wp-config.php.bak backup.zip db.sql phpinfo.php; do req "Mozilla/5.0" "/$p"; done
for i in $(seq 1 40); do curl -s -o /dev/null -X POST -d "log=admin&pwd=wrong$i" "$URL/wp-login.php" || true; done
for i in $(seq 1 220); do req "Mozilla/5.0 (compatible; Nikto/2.5.0)" "/admin$i/"; done
for i in $(seq 1 25); do
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=publickey \
      -o IdentitiesOnly=yes -i /dev/null -p "$PORT" "admin$i@$HOST" true 2>/dev/null || true
done
ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$KEY" -p "$PORT" "root@$HOST" true
echo "done"
