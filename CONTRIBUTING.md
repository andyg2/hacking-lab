# Contributing

Thanks for helping. You can report something that broke, suggest a tool, or send a fix.

## Something broke

[Open a bug report](https://github.com/haccer/hacking-lab/issues/new?template=bug.yml). First, run the setup again. It skips what's already up to date and retries what failed, which is often enough:

```bash
hacking-lab upgrade
```

If a tool installs fine but has a bug of its own, report it to the people who make that tool.

## Suggest a tool

[Suggest it here](https://github.com/haccer/hacking-lab/issues/new?template=tool.yml) before you write any code. The list is picked by hand, so not everything gets in. A good suggestion:

- **Does something the list doesn't.** One great tool for a job beats five that are nearly the same. Niche tools that do one thing well are welcome.
- **Is free to use**, without a trial.
- **Works on Ubuntu 26.04**, on both Intel and ARM64. Debian 13 too, if it can.
- **Still works today.** Old is fine. Broken isn't.

If you made the tool, that's fine too. Just say so.

## Send a fix

Small fixes can go straight to a pull request. For anything bigger, open an issue first so you don't spend time on something that won't fit.

1. Fork the repo and make your change.
2. Test it in an Ubuntu 26.04 VM. Take a snapshot first, so you can go back. If your change is about another system or WSL, test it there as well.

   ```bash
   bash -n setup.sh          # catches typos
   bash setup.sh             # the whole setup
   bash setup.sh --user      # or only the parts that don't need your password, which is faster
   bash setup.sh --status    # what worked and what failed
   ```

3. Open a pull request, and say what you tested and on which CPU.

### Adding or removing a tool

Change all of these together, so they match:

- **`README.md`** - the link and one plain sentence on what it does.
- **`setup.sh`** - the install line, the entry in `menu_entries`, and the step's name in `GROUPS`, which the progress screen uses.
- **The server setup** - if the tool needs a window or a browser, leave it out when `SERVER` is set, in `setup.sh` and in the progress screen.
- **`AGENTS.md`** - only if there's something an AI agent needs to know about it.

### How tools get installed

- **The way their makers say to.** Use their download when it's also the latest version and there's one for Intel and ARM64. If the last release is far behind the code, use their repo.
- **On every system.** Package names can differ between Ubuntu and Debian. In `setup.sh`, `first_of` picks the first name that exists, and `if_there` leaves out what a system doesn't have.
- **Always the newest version.** Don't pin version numbers.
- **Python, Ruby and npm packages wait two days** after they're published. The helpers in `setup.sh` already do this, so please use them.

### What the setup never does

- Start servers, containers or vulnerable apps on its own.
- Change the VM's own settings, like its display or network.
- Install anything from the [AI section](README.md#ai) unless the user picked it, or change someone's AI agent.
- Change menus, themes or apps in a tools-only setup.

## License

What you send in is shared under the same license as the rest of the repo, [Apache 2.0](LICENSE).

## Security problems

Please don't open a public issue for those. See [SECURITY.md](SECURITY.md).
