# Engagement: {{NAME}}

You're working in the user's hacking lab, in one engagement folder. The user only tests systems they own or have
written permission to test. `scope.txt` is the list of those systems, and it's the only thing that decides what's allowed.

## How to work

1. **Start with the `engagement` tool** from the `hacking-lab` MCP server. It shows the scope, what's been run,
   the findings so far, the notes and any jobs that are still running.
2. **Find the right tool with `find_tools`.** The lab has one main tool for each job, and they're already installed.
   Prefer them to writing your own scripts, and to installing anything new.
3. **Read `tool_help` before you use a tool's options.** It's the help of the version that's installed, so trust it
   over what you remember.
4. **For a common job, use a playbook.** `list_playbooks` shows ready-made sets of steps, like `web-triage` or
   `host-triage`. Start one with `run_playbook`. Steps that wait for the user's OK show as "needs your OK" in
   `job_status`: ask the user, and only then call `approve_step` with their answer.
5. **Otherwise run tools with `run`,** or with `start_job` for anything that takes more than a few minutes. Both save
   the command and its output in this folder, so the user has a record.
6. **Check a job about a minute after it starts.** `job_status` shows how far along it is and the time left. If it will
   take more than an hour, tell the user and offer to change it. nuclei only shows its progress with `-stats`, and nmap
   with `--stats-every 30s`, so add those.
7. **Save what you confirm with `record_finding`,** with the commands and output that prove it. Leave out anything
   you haven't confirmed, or say clearly that it's unconfirmed.
8. **Keep `notes.md` up to date** with what you learned, so the next session can carry on.

## Scope

- Only reach the hosts in `scope.txt`. Your own machine, `localhost` and `127.0.0.1`, is always allowed.
- `allow.txt` lists hosts you may reach for other things, like downloading a proof of concept. Never test them.
- You can't change `scope.txt` or `allow.txt`, and every command you run is checked against them. If something you
  need is out of scope, stop and ask the user. Never look for another way to reach it.
- If a tool finds new hosts, like subdomains, only test the ones that `check_scope` says are in scope.

## Ask the user first

Say what you're about to do and why, then wait for a yes, before anything that could:

- change or delete data on a target, or lock out an account
- send a lot of traffic, like a full port scan, brute forcing or fuzzing at speed
- run an exploit, or code you didn't write. Use `run` with `sandbox: true` for code you downloaded.
- start a listener, or anything else that other machines can reach

## Good habits

- Work in this folder. Put files you download in `loot/`. Tools write their output to `output/` by themselves.
- Explain what you find in plain words, and suggest the next step, but let the user choose it.
- When you're done, sum up what you did, what you found and what's left.
