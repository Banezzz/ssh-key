#!/usr/bin/env python3
"""Checks for main.sh that do not change SSH by themselves.

Interactive cases open the option bar in a pseudo-terminal and quit.
The dry-run case needs a usable public key for root or the current sudo user.
"""

import os
import pty
import select
import struct
import subprocess
import termios
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "main.sh")


def run_script(args, timeout=30):
    return subprocess.run(
        ["sudo", "bash", SCRIPT, *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def read_key_for_dry_run():
    for path in ("/root/.ssh/authorized_keys", os.path.expanduser("~ubuntu/.ssh/authorized_keys")):
        try:
            text = subprocess.check_output(["sudo", "cat", path], text=True)
        except subprocess.CalledProcessError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                return line
    return ""


class ScriptSmokeTest(unittest.TestCase):
    def test_syntax(self):
        subprocess.check_call(["bash", "-n", SCRIPT])

    def test_version(self):
        out = subprocess.check_output(["bash", SCRIPT, "--version"], text=True).strip()
        self.assertRegex(out, r"^\d+\.\d+\.\d+$")

    def test_help_mentions_option_bar(self):
        result = run_script(["--help"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("选项栏", result.stderr + result.stdout)

    def test_audit_is_read_only(self):
        result = run_script(["--audit"])
        self.assertEqual(result.returncode, 0, result.stderr)
        text = result.stderr + result.stdout
        self.assertIn("安全评分", text)

    def test_dry_run_prints_plan(self):
        key = read_key_for_dry_run()
        if not key:
            self.skipTest("no public key available for dry-run")
        user = "root" if os.path.exists("/root/.ssh/authorized_keys") else os.environ.get("SUDO_USER", "root")
        result = run_script([
            "--dry-run", "--yes", "-u", user, "-k", key,
            "--no-firewall", "--no-fail2ban", "--no-auto-updates", "--no-sysctl", "--no-reboot",
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        text = result.stderr + result.stdout
        self.assertIn("执行计划", text)
        self.assertIn("未做任何修改", text)


class TerminalUiTest(unittest.TestCase):
    def open_menu(self, cols=90, lang="zh"):
        pid, fd = pty.fork()
        if pid == 0:
            os.environ["TERM"] = "xterm-256color"
            os.environ["COLUMNS"] = str(cols)
            os.environ["LINES"] = "36"
            os.environ["SSH_HARDEN_LANG"] = lang
            os.environ.pop("NO_COLOR", None)
            os.execvp("sudo", ["sudo", "-E", "bash", SCRIPT])
        fcntl_winsize(fd, 36, cols)
        buf = wait_for(fd, ["退出", "quit"])
        return pid, fd, buf

    def close_menu(self, pid, fd):
        try:
            os.write(fd, b"q")
        except OSError:
            pass
        time.sleep(0.1)
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass

    def test_narrow_terminal_uses_a_vertical_bar(self):
        pid, fd, buf = self.open_menu(cols=32)
        try:
            text = plain(buf)
            self.assertIn("总览", text)
            self.assertIn("上下移动", text)
            self.assertNotIn("总览  加固 体检", text)
        finally:
            self.close_menu(pid, fd)

    def test_overview_lists_failures_first(self):
        pid, fd, buf = self.open_menu(cols=90)
        try:
            text = plain(buf)
            fail_at = text.find("密码登录处于开启状态")
            warn_at = text.find("SSH 使用默认端口 22")
            self.assertNotEqual(fail_at, -1)
            self.assertNotEqual(warn_at, -1)
            self.assertLess(fail_at, warn_at)
        finally:
            self.close_menu(pid, fd)

    def test_number_key_opens_harden(self):
        pid, fd, buf = self.open_menu(cols=90)
        try:
            os.write(fd, b"2")
            text = plain(wait_for(fd, ["SSH 端口", "SSH port"]))
            self.assertIn("SSH 端口", text)
            self.assertIn("[1/6]", text)
        finally:
            self.close_menu(pid, fd)


def fcntl_winsize(fd, rows, cols):
    import fcntl
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def wait_for(fd, needles, timeout=15):
    buf = b""
    end = time.time() + timeout
    encoded = [n.encode() if isinstance(n, str) else n for n in needles]
    while time.time() < end:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if fd not in ready:
            continue
        try:
            chunk = os.read(fd, 16384)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if any(n in buf for n in encoded):
            time.sleep(0.3)
            while True:
                ready, _, _ = select.select([fd], [], [], 0.1)
                if fd not in ready:
                    break
                try:
                    chunk = os.read(fd, 16384)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
            break
    return buf


def plain(data):
    import re
    text = data.decode("utf-8", "replace")
    parts = re.split(r"\x1b\[H\x1b\[2J", text)
    frame = parts[-1]
    frame = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", frame)
    return frame.replace("\r", "")


if __name__ == "__main__":
    unittest.main()
