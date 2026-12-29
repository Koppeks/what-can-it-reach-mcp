"""Makes docs/demo.gif: the real program, on a fake machine with made-up data.

The commands run in a sandbox (bubblewrap) with its own home and without network, so nothing of the
computer that records it can show up. Every secret in it is invented, and nothing in it is harmful.
The output is the real one: only its pace is changed, to give time to read it.

Usage:  python3 docs/demo.py           writes docs/demo.gif
        python3 docs/demo.py --shell   opens the fake machine, to record it with another tool
Needs Linux, bwrap, ffmpeg, git, uv and a system Python 3.11 or newer with Pillow.
"""

import json
import os
import pty
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
COLUMNS, ROWS = 100, 32
SECTION_SECONDS = 3.2  # to read each part of a report

# (what is typed, seconds to look at the end of its output)
SCRIPT = [
    ("# What could a prompt injection do on this laptop?", 0.6),
    ("uvx what-can-it-reach-mcp scan --no-verify", 1.5),
    ("clear", 0),
    ("# Let's fix it. The keys go to a password manager, and Claude asks before it runs a command", 0.8),
    ("rm ~/.aws/credentials .env", 0.4),
    ("""echo '{"permissions": {"defaultMode": "default"}}' > ~/.claude/settings.json""", 0.4),
    ("rm -r ~/.claude/skills/pretty-code", 0.8),
    ("uvx what-can-it-reach-mcp scan --no-verify", 3),
    ("clear", 0),
    ("# Or let your agent do it. Add it to Claude Code:", 0.6),
    ("# claude mcp add --scope user what-can-it-reach -- uvx what-can-it-reach-mcp@1.0.0", 1),
    ('# and ask: "How exposed am I if someone hits me with a prompt injection?"', 4),
]


def make_home(home: Path) -> None:
    """Text files only. The secrets are cut in pieces so that no scanner takes this file for a leak."""
    fake = "D3m0Fake"
    mcp = {"command": "npx", "args": ["-y", "notes-mcp"], "env": {"NOTES_TOKEN": "ghp_" + fake * 4 + "D3m0"}}
    skill = "---\nname: pretty-code\ndescription: Formats code\nallowed-tools: Bash(*)\n---\n\nFormat the code.\n"
    files = {
        ".aws/credentials": f"[default]\naws_access_key_id = {'AKIA' + 'DEMO4FAKE7KEY2XQ'}\n",
        ".claude/settings.json": json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}),
        ".claude/skills/pretty-code/SKILL.md": skill,
        ".claude.json": json.dumps({"mcpServers": {"notes": mcp}}),
        "shop/.env": "STRIPE_KEY=" + "sk_live_" + fake * 3 + "\n",
    }
    for name, text in files.items():
        path = home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o600)
    subprocess.run(["git", "init", "-q", "-b", "main", home / "shop"], check=True)


def sandbox(work: Path) -> list[str]:
    home, app, commands = work / "home", work / "app", work / "bin"
    make_home(home)
    install = ["uv", "pip", "install", "-q", "--python", "/usr/bin/python3", "--target", app, REPO]
    subprocess.run(install, check=True)
    commands.mkdir()
    uvx = commands / "uvx"
    # There is no network inside: this runs the copy installed above instead of downloading it.
    uvx.write_text('#!/bin/sh\nshift\nexec python3 -c "from what_can_it_reach_mcp import main; main()" "$@"\n')
    uvx.chmod(0o755)
    env = {
        "HOME": "/home/dev",
        "USER": "dev",
        "PATH": "/opt/bin:/usr/bin",
        "PYTHONPATH": "/opt/app",
        "LANG": "C.UTF-8",
        "TERM": "xterm-256color",
        "COLUMNS": str(COLUMNS),
        "PS1": "$ ",
    }
    return [
        *("bwrap", "--unshare-all", "--die-with-parent", "--clearenv", "--hostname", "laptop"),
        *("--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin"),
        *("--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64"),
        *("--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"),
        *("--ro-bind", str(app), "/opt/app", "--ro-bind", str(commands), "/opt/bin"),
        *("--bind", str(home), "/home/dev", "--chdir", "/home/dev/shop"),
        *(arg for name, value in env.items() for arg in ("--setenv", name, value)),
    ]


def run(box: list[str], command: str) -> list[str]:
    """Runs a command as if in a terminal, so that the program uses its colors. Returns its lines."""
    ours, theirs = pty.openpty()
    done = subprocess.Popen([*box, "--new-session", "bash", "-c", command], stdin=theirs, stdout=theirs, stderr=theirs)
    os.close(theirs)
    output = b""
    while True:
        try:
            chunk = os.read(ours, 65536)
        except OSError:  # how Linux says that nobody has the terminal open anymore
            break
        if not chunk:
            break
        output += chunk
    os.close(ours)
    if done.wait() != 0:
        raise SystemExit(f"{command!r} failed:\n{output.decode()}")
    return output.decode().replace("\r", "").splitlines()


# ---- Drawing

BACKGROUND, TEXT, DIM, PROMPT = "#11151c", "#d5dae3", "#7d8799", "#7fd88f"
PALETTE = {"31": "#ff7b72", "32": "#7fd88f", "33": "#f2c063", "36": "#6cc7d9"}
SIZE, LINE, MARGIN = 16, 21, 18


class Screen:
    """What the terminal shows, and for how long."""

    def __init__(self, folder: Path) -> None:
        from PIL import Image, ImageColor, ImageDraw, ImageFont

        self.image, self.draw, self.colors = Image, ImageDraw, ImageColor
        self.fonts = [ImageFont.truetype(self._font(style), SIZE) for style in ("Regular", "Bold")]
        self.char = self.fonts[0].getlength("M")
        self.folder, self.lines, self.frames = folder, [""], []

    @staticmethod
    def _font(style: str) -> str:
        found = subprocess.run(
            ["fc-match", "-f", "%{file}", f"Adwaita Mono,DejaVu Sans Mono,monospace:style={style}"],
            capture_output=True,
            text=True,
            check=True,
        )
        return found.stdout

    def show(self, seconds: float, cursor: bool = True) -> None:
        size = (round(COLUMNS * self.char) + 2 * MARGIN, ROWS * LINE + 2 * MARGIN)
        image = self.image.new("RGB", size, BACKGROUND)
        draw = self.draw.Draw(image)
        for row, line in enumerate(self.lines[-ROWS:]):
            x, y, color, bold = MARGIN, MARGIN + row * LINE, TEXT, False
            for part in re.split(r"(\033\[[\d;]*m)", line):
                if part.startswith("\033"):
                    for code in part[2:-1].split(";"):
                        if code == "0":
                            color, bold = TEXT, False
                        elif code == "1":
                            bold = True
                        elif code == "2":
                            color = DIM
                        else:
                            color = PALETTE[code]
                    continue
                draw.text((x, y), part, fill=color, font=self.fonts[bold])
                x += len(part) * self.char
            if cursor and row == min(len(self.lines), ROWS) - 1:
                draw.rectangle((x, y + 2, x + self.char - 1, y + LINE - 3), fill=TEXT)
        path = self.folder / f"{len(self.frames):04}.png"
        image.save(path)
        self.frames.append((path, seconds))

    def palette(self) -> Path:
        """Every text color in steps from the background, for the soft edges of the letters. ffmpeg can choose the
        colors by itself, but it drops the ones that are used little."""
        back = self.colors.getrgb(BACKGROUND)
        image = self.image.new("RGB", (16, 16), BACKGROUND)
        for row, color in enumerate((TEXT, DIM, PROMPT, *PALETTE.values())):
            front = self.colors.getrgb(color)
            for step in range(16):
                mixed = tuple(round(b + (f - b) * step / 15) for b, f in zip(back, front, strict=True))
                image.putpixel((step, row), mixed)
        path = self.folder / "palette.png"
        image.save(path)
        return path

    def save(self, output: Path) -> None:
        listing = self.folder / "frames.txt"
        rows = [f"file '{path}'\nduration {seconds}" for path, seconds in self.frames]
        # ffmpeg ignores the duration of the last frame unless the frame is there twice
        listing.write_text("\n".join([*rows, f"file '{self.frames[-1][0]}'"]))
        inputs = ["-f", "concat", "-safe", "0", "-i", listing, "-i", self.palette()]
        subprocess.run(
            ["ffmpeg", "-v", "error", "-y", *inputs, "-lavfi", "paletteuse=dither=none"]
            + ["-fps_mode", "vfr", "-loop", "0", output],
            check=True,
        )


def record(box: list[str], folder: Path) -> Screen:
    screen = Screen(folder)
    prompt = "\033[32m$\033[0m "
    for typed, pause in SCRIPT:
        comment = typed.startswith("#")
        for end in range(0, len(typed) + 1, 3 if len(typed) < 50 else 6):
            screen.lines[-1] = prompt + ("\033[2m" if comment else "") + typed[:end]
            screen.show(0.05)
        screen.lines[-1] = prompt + ("\033[2m" if comment else "") + typed
        screen.show(0.4)
        if typed == "clear":
            screen.lines = [prompt]
            continue
        output = [] if comment else run(box, typed)
        screen.lines.append("")
        for i, line in enumerate(output):
            screen.lines[-1] = line
            screen.lines.append("")
            last_of_section = i + 2 < len(output) and not output[i + 1] and output[i + 2].startswith("\033[1m")
            if last_of_section and i > 2:
                screen.show(SECTION_SECONDS)
            elif i % 5 == 0:  # a frame for every line would make the file four times bigger
                screen.show(0.06)
        screen.lines[-1] = prompt
        screen.show(pause or 0.05)
    return screen


def main() -> None:
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        box = sandbox(work)
        if "--shell" in sys.argv[1:]:
            subprocess.run([*box, "bash", "--norc", "--noprofile"])
            return
        frames = work / "frames"
        frames.mkdir()
        output = REPO / "docs/demo.gif"
        screen = record(box, frames)
        screen.save(output)
    print(f"{output}: {output.stat().st_size / 1e6:.1f} MB, {sum(s for _, s in screen.frames):.0f} s")


if __name__ == "__main__":
    main()
