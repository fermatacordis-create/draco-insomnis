"""Behaviour rules (docs/adr/0013, D6), pure: an event in, the alerts it raises out. Each rule has its test.

The only response is an alert. Command lines are cut and their secrets masked before anything is kept.
"""
from __future__ import annotations

import os
import re
from typing import Dict, Iterable, List, Optional

CMDLINE_MAX = 300
SHELLS = {"sh", "bash", "dash", "zsh", "ash", "ksh", "busybox"}
INTERPRETERS = SHELLS | {"python", "python3", "perl", "ruby", "nc", "ncat", "netcat", "socat", "php"}
WEB_PARENTS = ("php-fpm", "php", "php-cgi", "lsphp", "apache2", "httpd", "nginx", "frankenphp", "caddy", "uwsgi", "gunicorn")
DOWNLOADERS = {"curl", "wget", "fetch", "busybox"}
#: BusyBox is one file with hundreds of commands: these are the ones that bring something from outside.
BUSYBOX_DOWNLOADERS = {"wget", "ftpget", "tftp", "nc"}
#: Parents whose children are unrelated to each other: every «docker exec» and every container
#: healthcheck is a child of the container's shim (2-dic, MiniPC: a healthcheck's curl beside a docker exec).
UNRELATED_PARENTS = ("containerd-shim", "runc", "dockerd", "containerd", "systemd", "init", "cron", "crond")
TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/")
PIPE_TO_SHELL = re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|da|z)?sh\b")
#: What PHP and web apps start through «sh -c» on their own: mail(), image and PDF tools, Laravel's scheduler
#: and queue, Composer. More can be added in the settings («behaviour_allow», regular expressions).
WEB_BENIGN = re.compile(
    r"^\S*sh\s+-c\s+['\"]?'?(\S*/)?(sendmail|msmtp|ssmtp|exim4?|postfix|convert|magick|identify|gs|ghostscript|ffmpeg|ffprobe|"
    r"pdftotext|pdfinfo|optipng|jpegoptim|pngquant|cwebp|gifsicle|wkhtmltopdf|composer|git)\b"
    r"|^\S*sh\s+-c\s+['\"]?'?(\S*/)?php[\d.]*'?\s+'?(\S*/)?artisan\b")
SEVERITY = {"web_shell_spawn": "high", "download_pipe_shell": "high", "tmp_exec": "high", "persistence_after_upload": "high",
            "new_ssh_key": "high", "persistence_new": "medium", "new_listener": "medium", "preload": "high", "new_root_user": "high"}

_SECRETS = [
    (re.compile(r"(?i)\b(password|passwd|pwd|pass|token|secret|api[_-]?key|apikey|auth|key)(\s*[=:]\s*|\s+)(\S+)"), r"\1\2***"),
    (re.compile(r"(?i)(--?(password|token|secret|key|pass)[=\s])(\S+)"), r"\1***"),
    (re.compile(r"(?i)(\s-p)(\S{3,})"), r"\1***"),  # mysql -pSECRET
    (re.compile(r"(?i)(://[^/\s:@]+:)[^@\s]+@"), r"\1***@"),  # https://user:pass@host
    (re.compile(r"(?i)(authorization:\s*(bearer|basic)\s+)\S+"), r"\1***"),
    (re.compile(r"\b[A-Za-z0-9+/_-]{32,}={0,2}"), "***"),  # long tokens, keys, base64 payloads
]


def mask(cmdline: str) -> str:
    """Cut to CMDLINE_MAX and mask what looks like a secret: passwords, tokens, keys, URL credentials."""
    s = (cmdline or "").replace("\x00", " ").strip()
    for rx, rep in _SECRETS:
        s = rx.sub(rep, s)
    return s[:CMDLINE_MAX] + ("…" if len(s) > CMDLINE_MAX else "")


def name_of(exe: str) -> str:
    base = os.path.basename(exe or "")
    base = re.sub(r"[\d.]+$", "", base) or base  # python3.12 -> python, php8.3 -> php
    return base


def busybox_applet(exe: str, cmdline: str) -> str:
    """The command BusyBox runs, chosen as BusyBox itself does: by the name it is called with, or by the next
    word when that name is «busybox». «busybox» when it cannot be told; "" for any other program."""
    if not name_of(exe).startswith("busybox"):
        return ""
    for word in (cmdline or "").replace("\x00", " ").split():
        base = os.path.basename(word).lstrip("-")  # «-sh» is a login shell
        if not base.startswith("busybox"):
            return base
    return "busybox"


def runs_shell(exe: str, cmdline: str) -> bool:
    return (busybox_applet(exe, cmdline) or name_of(exe)) in SHELLS


def runs_download(exe: str, cmdline: str) -> bool:
    applet = busybox_applet(exe, cmdline)
    return applet in BUSYBOX_DOWNLOADERS or (applet or name_of(exe)) in DOWNLOADERS


def is_web(exe: str, user: str, web_users: Iterable[str]) -> bool:
    n = name_of(exe)
    return any(n == w or n.startswith(w) for w in WEB_PARENTS) or user in set(web_users)


def allowed(cmdline: str, allow: Iterable = ()) -> bool:
    """True for a command a web app starts on its own (WEB_BENIGN), or one the settings allow."""
    c = (cmdline or "").replace("\x00", " ").strip()
    return bool(WEB_BENIGN.search(c)) or any(rx.search(c) for rx in allow)


def dedupe_key(alert: Dict) -> str:
    """Alerts with the same key are one alert seen again (a counter), not a new one."""
    d = alert["details"]
    return "|".join(str(x) for x in (alert["rule"], d.get("exe") or d.get("path") or d.get("port"), d.get("parent", ""), d.get("cmdline", "")))[:500]


def on_exec(ev: Dict, recent: List[Dict], web_users: Iterable[str] = ("www-data", "nginx", "apache", "http"), allow: Iterable = ()) -> List[Dict]:
    """ev: pid, exe, cmdline, user, parent_exe, parent_cmdline, parent_user, ppid, at. recent: execs of the last
    seconds (for siblings). Returns alerts: rule, severity, title, details."""
    out: List[Dict] = []
    n = name_of(ev.get("exe", ""))
    cmd = ev.get("cmdline", "")
    parent = ev.get("parent_exe", "")

    def alert(rule: str, title: str, **extra) -> None:
        d = {"pid": ev.get("pid"), "exe": ev.get("exe"), "cmdline": mask(cmd), "user": ev.get("user"),
             "parent": parent, "parentCmdline": mask(ev.get("parent_cmdline", ""))}
        d.update(extra)
        out.append({"rule": rule, "severity": SEVERITY[rule], "title": title, "details": d})

    # 1. The web server (or its user) starts a shell or an interpreter: the classic web shell.
    if n in INTERPRETERS and n != "php" and is_web(parent, ev.get("parent_user", ""), web_users) and not allowed(cmd, allow):
        alert("web_shell_spawn", "The web server started %s" % n)
    # 2. A download piped into a shell: «curl … | sh», in one command line or as two siblings.
    if n in SHELLS and PIPE_TO_SHELL.search(cmd):
        alert("download_pipe_shell", "A download run straight through a shell")
    elif runs_shell(ev.get("exe", ""), cmd) and not any(name_of(parent).startswith(u) for u in UNRELATED_PARENTS):
        for r in recent:
            if r.get("ppid") == ev.get("ppid") and runs_download(r.get("exe", ""), r.get("cmdline", "")) and 0 <= ev.get("at", 0) - r.get("at", 0) <= 3:
                alert("download_pipe_shell", "%s started right after %s, from the same parent" % (n, name_of(r["exe"])),
                      sibling=mask(r.get("cmdline", "")))
                break
    # 3. A program run from a temporary folder.
    exe = ev.get("exe", "")
    if exe.startswith(TEMP):
        alert("tmp_exec", "A program ran from a temporary folder")
    return out


def on_persistence(change: Dict, last_upload_at: Optional[int], window: int = 600) -> List[Dict]:
    """change: kind (cron, systemd, ssh_key, preload, root_user), path, what (new, changed), at."""
    kind, at = change["kind"], change.get("at", 0)
    if change.get("what") not in ("new", "changed"):
        return []
    d = {"path": change["path"], "kind": kind, "what": change["what"]}
    if kind == "ssh_key":
        return [{"rule": "new_ssh_key", "severity": SEVERITY["new_ssh_key"], "title": "An SSH key was added or changed", "details": d}]
    if kind == "preload":
        return [{"rule": "preload", "severity": SEVERITY["preload"], "title": "/etc/ld.so.preload changed: every program loads it", "details": d}]
    if kind == "root_user":
        return [{"rule": "new_root_user", "severity": SEVERITY["new_root_user"], "title": "A new account with uid 0", "details": d}]
    if last_upload_at is not None and 0 <= at - last_upload_at <= window:
        d["afterUploadSeconds"] = at - last_upload_at
        return [{"rule": "persistence_after_upload", "severity": SEVERITY["persistence_after_upload"],
                 "title": "A new %s right after a web upload" % kind, "details": d}]
    return [{"rule": "persistence_new", "severity": SEVERITY["persistence_new"], "title": "A new or changed %s" % kind, "details": d}]


def on_listener(port: int, proto: str, process: str) -> List[Dict]:
    return [{"rule": "new_listener", "severity": SEVERITY["new_listener"], "title": "A new listening port: %s/%d" % (proto, port),
             "details": {"port": port, "proto": proto, "process": process}}]
