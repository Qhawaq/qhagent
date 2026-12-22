#!/usr/bin/env bash
# Minimal installer (Debian/Ubuntu/RHEL). Run as root from a directory containing:
#   qhagent, qhagent.service, agent.toml, ca.pem, plugins/<files signed with qhctl>
# and EITHER agent.pem + agent.key (certificate made by hand, as in v0.1)
# OR     activation.code (created by the server: no agent.toml and no ca.pem needed)
# OR     enroll.token (core v0.2a: the agent makes its key and asks for its certificate; agent.toml
#        must set server.enroll_token_file = "/etc/qhagent/enroll.token" and client_cert/client_key
#        to /etc/qhagent/agent.pem and /etc/qhagent/agent.key).
# Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).
set -euo pipefail
id qhagent-plugin >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin qhagent-plugin
install -o root -g root -m 0755 qhagent /usr/bin/qhagent
install -d -o root -g root -m 0755 /usr/lib/qhagent/plugins /etc/qhagent
install -o root -g root -m 0755 plugins/qh-plugin-* /usr/lib/qhagent/plugins/
install -o root -g root -m 0644 plugins/*.manifest.json plugins/*.manifest.sig /usr/lib/qhagent/plugins/
install -o root -g root -m 0644 qhagent.service /etc/systemd/system/qhagent.service
systemctl daemon-reload
if [[ -f activation.code ]]; then
  /usr/bin/qhagent activate --code-file activation.code
  systemctl enable --now qhagent
  /usr/bin/qhagent status --wait 30
  exit 0
fi
install -o root -g root -m 0600 agent.toml /etc/qhagent/
install -o root -g root -m 0644 ca.pem /etc/qhagent/
if [[ -f enroll.token ]]; then
  grep -q '^enroll_token_file' agent.toml || { echo "agent.toml: set server.enroll_token_file = \"/etc/qhagent/enroll.token\""; exit 1; }
  install -o root -g root -m 0600 enroll.token /etc/qhagent/enroll.token
  echo "enrollment: the agent sends its certificate request at start; key fingerprint in: journalctl -u qhagent"
else
  install -o root -g root -m 0600 agent.key /etc/qhagent/
  install -o root -g root -m 0644 agent.pem /etc/qhagent/
fi
/usr/bin/qhagent -c /etc/qhagent/agent.toml plugins
systemctl enable --now qhagent
