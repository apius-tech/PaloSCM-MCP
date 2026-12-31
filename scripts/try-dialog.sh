#!/usr/bin/env bash
# Shows how the installed Claude Code draws our approval dialog, using a plan with made-up data and
# no SCM account. Usage: [COLS=160] scripts/try-dialog.sh [default|fullscreen]. Run it when Claude Code changes its dialogs. Needs tmux and a Claude Code login.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
dir="$(mktemp -d)"
socket="try-dialog-$$"
trap 'tmux -L "$socket" kill-server 2>/dev/null || true; rm -rf "$dir"' EXIT
cat > "$dir/server.mjs" <<JS
import { McpServer } from "$PWD/node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js";
import { StdioServerTransport } from "$PWD/node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js";
import { Plans } from "$PWD/dist/write/plans.js";
const server = new McpServer({ name: "demo", version: "1" });
const plans = new Plans(server, {});
server.registerTool("demo", { description: "Shows a dialog", inputSchema: {} }, async () => {
  const { plan_id } = plans.add({
    title: 'Create decryption rule "banking" in HQ', warnings: ["No logs are sent (no log profile)"], impact: ["Firewalls: FW-A, FW-B", "Not live until a push"],
    changes: ['Description: "Exempt banking"', "Action: no-decrypt", "From zone: LAN", "Source: any", "Users: any", "To zone: INTERNET", "Destination: any", "Service: any",
      "URL category: financial-services, health-and-medicine", "Traffic: outgoing (SSL forward proxy)", "Log failed handshakes: yes", "Section: pre-rules"],
    run: async () => "nothing",
  });
  return { content: [{ type: "text", text: JSON.stringify(await plans.apply(plan_id)) }] };
});
await server.connect(new StdioServerTransport());
JS
echo '{"mcpServers":{"demo":{"command":"node","args":["'"$dir"'/server.mjs"]}}}' > "$dir/mcp.json"
echo '{"tui":"'"${1:-fullscreen}"'"}' > "$dir/settings.json"
cd "$dir"
tmux -L "$socket" new-session -d -s x -x "${COLS:-160}" -y 50 \
  "claude 'Call the demo tool.' --setting-sources project --settings settings.json --strict-mcp-config --mcp-config mcp.json --allowedTools mcp__demo__demo; sleep 20"
for _ in $(seq 1 20); do
  sleep 2
  if [[ "$(tmux -L "$socket" capture-pane -p -t x)" == *"requests your input"* ]]; then break; fi
done
sleep 1
tmux -L "$socket" capture-pane -p -t x | sed -n '/requests your input/,$p' | grep -v '^\s*$'
