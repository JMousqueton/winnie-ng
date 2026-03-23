"""Fake interactive shell with per-persona responses.

Keeps attackers engaged longer to gather more command intelligence.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Optional


# ---------------------------------------------------------------------------
# Persona definitions
# ---------------------------------------------------------------------------

@dataclass
class Persona:
    banner: str
    login_prompt: str
    password_prompt: str
    motd: str
    shell_prompt: str
    uname_s: str
    uname_a: str
    hostname: str
    etc_passwd: str
    etc_shadow: str
    proc_version: str
    ifconfig_output: str
    ps_output: str
    ls_root: str
    ls_tmp: str


BUSYBOX = Persona(
    banner="\r\n\r\nBusyBox v1.36.1 (2023-11-14 17:01:57 UTC) built-in shell (ash)\r\n",
    login_prompt="login: ",
    password_prompt="Password: ",
    motd="\r\n\r\n",
    shell_prompt="root@OpenWrt:~# ",
    uname_s="Linux",
    uname_a="Linux OpenWrt 5.15.137 #0 SMP Wed Nov 15 09:02:42 2023 mips GNU/Linux",
    hostname="OpenWrt",
    etc_passwd=(
        "root:x:0:0:root:/root:/bin/ash\n"
        "daemon:x:1:1:daemon:/var/run:/bin/false\n"
        "ftp:x:55:55:FTP:/home/ftp:/bin/false\n"
        "network:x:101:101:network:/var/run:/bin/false\n"
        "nobody:x:65534:65534:nobody:/var:/bin/false\n"
    ),
    etc_shadow="root:$1$xyz$fakehashabcdef123456789012:0:0:99999:7:::\n",
    proc_version="Linux version 5.15.137 (builder@buildhost) (gcc version 12.3.0) #0 SMP Wed Nov 15 2023",
    ifconfig_output=(
        "br-lan    Link encap:Ethernet  HWaddr 00:11:22:33:44:55\r\n"
        "          inet addr:192.168.1.1  Bcast:192.168.1.255  Mask:255.255.255.0\r\n"
        "          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\r\n\r\n"
        "lo        Link encap:Local Loopback\r\n"
        "          inet addr:127.0.0.1  Mask:255.0.0.0\r\n"
        "          UP LOOPBACK RUNNING  MTU:65536  Metric:1\r\n"
    ),
    ps_output=(
        "PID   USER     COMMAND\r\n"
        "    1 root     /sbin/procd\r\n"
        "    2 root     [kthreadd]\r\n"
        "  315 root     /sbin/ubusd\r\n"
        "  408 root     /usr/sbin/dropbear -F -P /var/run/dropbear.pid\r\n"
        "  419 root     /usr/sbin/uhttpd -f -h /www -r OpenWrt\r\n"
        "  512 root     -ash\r\n"
    ),
    ls_root="bin  dev  etc  lib  mnt  overlay  proc  root  sbin  sys  tmp  usr  var  www\r\n",
    ls_tmp="",
)

CISCO = Persona(
    banner="\r\n\r\nUser Access Verification\r\n\r\n",
    login_prompt="Username: ",
    password_prompt="Password: ",
    motd="\r\n",
    shell_prompt="Router> ",
    uname_s="Cisco IOS",
    uname_a="Cisco IOS Software, Version 15.7(3)M, RELEASE SOFTWARE (fc2)",
    hostname="Router",
    etc_passwd="",
    etc_shadow="",
    proc_version="Cisco IOS Software, Version 15.7(3)M",
    ifconfig_output=(
        "GigabitEthernet0/0 is up, line protocol is up\r\n"
        "  Internet address is 192.168.1.1/24\r\n"
        "  MTU 1500 bytes, BW 1000000 Kbit/sec\r\n"
    ),
    ps_output="% Invalid input detected at '^' marker.\r\n",
    ls_root="% Invalid input detected at '^' marker.\r\n",
    ls_tmp="% Invalid input detected at '^' marker.\r\n",
)

GENERIC = Persona(
    banner="\r\nDebian GNU/Linux 11\r\n",
    login_prompt="login: ",
    password_prompt="Password: ",
    motd="\r\nLast login: Mon Jan  1 00:00:00 2024 from 192.168.1.2\r\n",
    shell_prompt="$ ",
    uname_s="Linux",
    uname_a="Linux debian 5.10.0-28-amd64 #1 SMP Debian 5.10.209-2 x86_64 GNU/Linux",
    hostname="debian",
    etc_passwd=(
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:Daemon:/usr/sbin:/usr/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "user:x:1000:1000:user,,,:/home/user:/bin/bash\n"
    ),
    etc_shadow="root:*:19000:0:99999:7:::\n",
    proc_version="Linux version 5.10.0-28-amd64 (debian-kernel@lists.debian.org)",
    ifconfig_output=(
        "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\r\n"
        "        inet 192.168.1.100  netmask 255.255.255.0  broadcast 192.168.1.255\r\n"
        "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\r\n"
        "        inet 127.0.0.1  netmask 255.0.0.0\r\n"
    ),
    ps_output=(
        "PID TTY          TIME CMD\r\n"
        "  1 ?        00:00:01 systemd\r\n"
        "  2 ?        00:00:00 kthreadd\r\n"
        "512 pts/0    00:00:00 bash\r\n"
    ),
    ls_root="bin  boot  dev  etc  home  lib  lib64  media  mnt  opt  proc  root  run  sbin  srv  sys  tmp  usr  var\r\n",
    ls_tmp="",
)

PERSONAS = {
    "busybox": BUSYBOX,
    "cisco": CISCO,
    "generic": GENERIC,
}


def get_persona(name: str) -> Persona:
    return PERSONAS.get(name.lower(), BUSYBOX)


# ---------------------------------------------------------------------------
# Fake shell
# ---------------------------------------------------------------------------

class FakeShell:
    """Simulate a limited interactive shell to capture attacker commands."""

    SENTINEL_EXIT = "__EXIT__"

    def __init__(self, persona: Persona) -> None:
        self._p = persona

    def respond(self, raw_command: str) -> str:
        """Return the shell response string (CRLF terminated). Returns SENTINEL_EXIT to close."""
        cmd = raw_command.strip()
        if not cmd:
            return ""

        # Split command and args
        parts = cmd.split(None, 1)
        base = parts[0].lower()
        args = parts[1] if len(parts) > 1 else ""

        # Dispatch
        handler = self._dispatch(base)
        return handler(cmd, args)

    def _dispatch(self, base: str):
        return {
            "exit": self._cmd_exit,
            "logout": self._cmd_exit,
            "quit": self._cmd_exit,
            "ls": self._cmd_ls,
            "dir": self._cmd_ls,
            "id": self._cmd_id,
            "whoami": self._cmd_whoami,
            "uname": self._cmd_uname,
            "hostname": self._cmd_hostname,
            "cat": self._cmd_cat,
            "ifconfig": self._cmd_ifconfig,
            "ip": self._cmd_ip,
            "ps": self._cmd_ps,
            "pwd": self._cmd_pwd,
            "echo": self._cmd_echo,
            "env": self._cmd_env,
            "wget": self._cmd_wget,
            "curl": self._cmd_curl,
            "help": self._cmd_help,
            "?": self._cmd_help,
        }.get(base, self._cmd_unknown)

    # ── Command handlers ────────────────────────────────────────────────────

    def _cmd_exit(self, cmd, args):
        return self.SENTINEL_EXIT

    def _cmd_ls(self, cmd, args):
        p = self._p
        if "/tmp" in args or "tmp" in args:
            return (p.ls_tmp or "") + "\r\n" if p.ls_tmp else "\r\n"
        if "/" in args or not args:
            return p.ls_root + "\r\n"
        return "\r\n"

    def _cmd_id(self, cmd, args):
        return "uid=0(root) gid=0(root) groups=0(root)\r\n"

    def _cmd_whoami(self, cmd, args):
        return "root\r\n"

    def _cmd_uname(self, cmd, args):
        if "-a" in args or "--all" in args:
            return self._p.uname_a + "\r\n"
        if "-s" in args:
            return self._p.uname_s + "\r\n"
        if "-n" in args:
            return self._p.hostname + "\r\n"
        return self._p.uname_s + "\r\n"

    def _cmd_hostname(self, cmd, args):
        return self._p.hostname + "\r\n"

    def _cmd_cat(self, cmd, args):
        p = self._p
        path = args.strip()
        if path in ("/etc/passwd", "etc/passwd"):
            return (p.etc_passwd or "").replace("\n", "\r\n") + "\r\n"
        if path in ("/etc/shadow", "etc/shadow"):
            return (p.etc_shadow or "").replace("\n", "\r\n") + "\r\n"
        if path in ("/proc/version", "proc/version"):
            return p.proc_version + "\r\n"
        if not path:
            return ""
        return f"cat: {path}: No such file or directory\r\n"

    def _cmd_ifconfig(self, cmd, args):
        return self._p.ifconfig_output + "\r\n"

    def _cmd_ip(self, cmd, args):
        if "addr" in args or "a" == args.strip():
            return self._p.ifconfig_output + "\r\n"
        return self._p.ifconfig_output + "\r\n"

    def _cmd_ps(self, cmd, args):
        return self._p.ps_output + "\r\n"

    def _cmd_pwd(self, cmd, args):
        return "/root\r\n"

    def _cmd_echo(self, cmd, args):
        # Strip quotes
        text = args.strip("'\"")
        return text + "\r\n"

    def _cmd_env(self, cmd, args):
        return (
            f"HOME=/root\r\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\r\n"
            f"TERM=xterm\r\nSHELL=/bin/ash\r\nUSER=root\r\nLOGNAME=root\r\n"
        )

    def _cmd_wget(self, cmd, args):
        # Pretend to start then hang / fail — keeps attacker waiting
        url = args.split()[0] if args.split() else "URL"
        return (
            f"--{_fake_ts()}--  {url}\r\n"
            f"Resolving {url.split('/')[2] if '//' in url else url}...\r\n"
            f"Connecting to {url.split('/')[2] if '//' in url else url}:80...\r\n"
            f"wget: can't connect to remote host: Connection refused\r\n"
        )

    def _cmd_curl(self, cmd, args):
        return "curl: (7) Failed to connect: Connection refused\r\n"

    def _cmd_help(self, cmd, args):
        return (
            "Available commands:\r\n"
            "  cat  echo  env  exit  hostname  id  ifconfig\r\n"
            "  ip   ls    ps   pwd   uname     wget  whoami\r\n"
        )

    def _cmd_unknown(self, cmd, args):
        base = cmd.split()[0]
        return f"-sh: {base}: not found\r\n"


def _fake_ts() -> str:
    return "2024-01-01 00:00:01"
