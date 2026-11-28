# Release checklist

Run through this before publishing a build.

## Binary hygiene

- [ ] Build with `-trimpath -buildvcs=false -ldflags "-s -w -H windowsgui"`.
- [ ] `rg -a "C:\\\\Users|<your-username>" ShareNet.exe` returns nothing.
- [ ] `rg -a "192\.168\.[0-9]+\.[0-9]+" ShareNet.exe` returns nothing except
      the localhost defaults (`127.0.0.1`) and the ICS subnet (`192.168.137.*`)
      that the hotspot API fixes by itself.
- [ ] No `.pdb`, no `*.log`, no certificate or config file in the archive.
- [ ] Version resource in `src/rsrc_windows_amd64.syso` matches the release.

## Repository hygiene

- [ ] `git log --format="%an <%ae>"` shows only the neutral identity.
- [ ] `git config --local user.name` / `user.email` are the neutral ones.
- [ ] No personal e-mail under the GitHub account settings or in commits.
- [ ] Release notes do not mention the machine, network or location that
      produced the build.

## What a repository cannot hide

GitHub itself records the account, the IP address of every push and the account
that created releases. A source repository can be clean of personal identifiers,
but that is not anonymity towards GitHub or towards anyone with access to its
logs. If that matters, publish from a dedicated account and network.
