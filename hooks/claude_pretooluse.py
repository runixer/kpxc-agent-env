#!/usr/bin/env python3
"""Claude Code PreToolUse hook: keep the agent away from kpxc-env internals.

The association key in ~/.config/kpxc-agent-env/ lets anyone talk to KeePassXC
as kpxc-env (bypassing redaction), and keepassxc-proxy is the raw channel. This
hook denies tool calls that mention either. It is string matching, i.e. a
guard against accidents and casual bypasses, not a sandbox.

Install in ~/.claude/settings.json:
  "hooks": {"PreToolUse": [{"matcher": "Bash|Read|Edit|Write|Grep|Glob",
      "hooks": [{"type": "command",
                 "command": "python3 /path/to/kpxc-agent-env/hooks/claude_pretooluse.py"}]}]}
"""

import json
import re
import sys

PATTERNS = [
    r"kpxc-agent-env/association",
    r"\.config/kpxc",
    r"association\.json",
    r"keepassxc-proxy",
    r"KeePassXC\.BrowserServer",  # the named pipe / socket
    r"kpxc_agent_env\.(protocol|store)",  # importing the client to skip redaction
    r"KPXC_PROXY",
]
RX = re.compile("|".join(PATTERNS), re.IGNORECASE)


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0
    tool_input = event.get("tool_input") or {}
    haystack = json.dumps(tool_input, ensure_ascii=False)
    m = RX.search(haystack)
    if not m:
        return 0
    json.dump(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    f"kpxc-env guard: {m.group(0)!r} is off limits to the agent. "
                    "Use `kpxc-env run/check/new` instead."
                ),
            }
        },
        sys.stdout,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
