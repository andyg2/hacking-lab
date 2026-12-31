# Sample prompts

Paste one into Claude Code, and change the parts in <angle brackets>. Add your own here too.
Claude can only reach what's in scope.txt, so add your targets there first.

## Where are we?

    Show me this engagement: the scope, what's been run and what's been found. Then suggest the next steps.

## A basic check of a website

    Do a basic, low-impact check of <example.com> and its subdomains. Find subdomains passively, check which hosts are live and what they run, and run a gentle nuclei scan with a low rate limit against the live in-scope hosts only, leaving out intrusive templates. Run anything long as a job. Then sum up what you found and record confirmed findings.

## Use a playbook

    List the playbooks, and tell me which one fits <what you want to do>. Then run it, and ask me before any step that needs my OK.

## What's running?

    Check which hosts in scope are live, and what web servers, frameworks and versions they run. Only look at the common web ports. Put the results in a table.

## Practice on Juice Shop

    I've started Juice Shop on this machine with the juice-shop command. Map its pages and API, and tell me what looks worth testing first. Explain each step as if I'm learning.

## Which tool should I use?

    Which lab tool is best for <what you want to do>? Show me its help and an example command, but don't run it.

## Check the findings

    Go through findings.md. For each finding, check that the evidence still holds, and tell me which ones you couldn't confirm.

## Write the report

    Write a short report from findings.md and notes.md for the site's owner: a summary, then each finding with its severity, impact and how to fix it. Save it as report.md.

## Carry on

    Carry on where we left off. Read notes.md and check the jobs first.
