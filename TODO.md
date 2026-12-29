# To-do

## Ideas

- [ ] CLI sessions: Azure, DigitalOcean, Fly.io, Vercel, Cloudflare, Heroku. Check first what each one prints and returns without a session
- [ ] Twilio and Telegram tokens: their format is too generic, they need the variable name as context
- [ ] Permission settings of Cursor, VS Code and Gemini CLI

## Other systems

Today it is built for Linux. Two rules for both systems: start by adding `macos-latest` and `windows-latest` to the CI, to see what
fails, and add a note to the report for each check that does not exist there. Silence reads as "all clear".

### macOS (closer: most checks already use the same files)

- [ ] The agent's environment and flags: there is no `/proc`. Check what `ps -E` shows for your own processes
- [ ] Paths in `~/Library/Application Support`: Claude Desktop, Firefox and the managed settings of Claude Code
- [ ] Programs that start by themselves: `~/Library/LaunchAgents`, instead of autostart and systemd
- [ ] Open ports: `lsof`, instead of `/proc/net`
- [ ] Unlocked keyring: Keychain, instead of Secret Service

### Windows (further: many checks need another way)

- [ ] Find out first if it already works in WSL, which is Linux
- [ ] The agent's environment: another process's variables are not in any file
- [ ] Paths in `%APPDATA%`: Claude Desktop, gh, gcloud and Firefox
- [ ] Docker is a named pipe, not a socket, and `sudo` becomes administrator rights
- [ ] Code that runs by itself: PowerShell profile, Startup folder and the `Run` keys of the registry. Also PowerShell's history
- [ ] `os.access` does not read Windows permissions, and tools such as `npx` are `.cmd` files, which are hard to run without a shell
