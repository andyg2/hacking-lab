# Security

## Report a problem privately

[Send a private report](https://github.com/haccer/hacking-lab/security/advisories/new) if you find:

- A way for `setup.sh` to harm the person who runs it, or let someone else into their VM.
- A download, package or repo used here that has been hijacked or has malware in it.
- A way out of the `sandbox` command, to files or a network it should hide.

Say what you found, how to reproduce it, and what someone could do with it. Please don't post it publicly until it's fixed.

Bugs in one of the tools go to the people who make that tool.

## What gets fixed

Only the newest version of this repo. To get it, run this in the `hacking-lab` folder:

```bash
git pull && bash setup.sh
```

## Good to know

This lab is full of hacking tools, and some antivirus programs flag them. That isn't a security problem by itself. Use the lab in a VM, and only test what you have permission to test.
