#!/usr/bin/env python3
"""pastebin.freedomincluded.org "Save to git": commit one paste into a repo on GitHub as the forge user.

Runs beside wastebin (no wastebin change), mounted by nginx at /_git/ behind the same "may post" check as the Paste
button. The visitor signs in to the forge with OAuth (authorization code + state + PKCE); the forge, not this service,
decides whether that account may write to the repo. Write-only for "Save to git": it creates one new file, never
overwrites, and never shows repo contents. Without push access, or on a protected branch, it commits to a new branch
(in a fork if needed) and opens a pull request. "Save to Plektra" is different: the first save opens a GitHub issue on
frdminc/plektra-djbclark, and later saves add a comment to that same issue (a closed issue is left closed and a new one is
opened). Forge tokens live only in this process's memory, in a server-side session behind a signed, HttpOnly, Secure,
SameSite=Lax cookie with a short lifetime; they are never written to disk. An optional on-disk cache may hold only the
Plektra issue number. Python standard library only.

Environment (the unit reads /etc/pastebin-git/env): SESSION_SECRET (>= 32 chars), GITHUB_CLIENT_ID/_SECRET,
optional GITHUB_SCOPE (default public_repo), LISTEN (127.0.0.1:4182),
BASE_URL (https://pastebin.freedomincluded.org), WASTEBIN_URL (http://127.0.0.1:8091).
"""
import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime
from zoneinfo import ZoneInfo
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PREFIX = "/_git"
COOKIE = "_pastebin_git"
MAX_PASTE = 10 * 1024 * 1024
UA = "pastebin.freedomincluded.org-save-to-git/1"

PLEKTRA = {"forge": "github", "owner": "frdminc", "repo": "plektra-djbclark"}
PLEKTRA_ISSUE_TITLE = "Pastebin pastes"
PLEKTRA_MARKER = "<!-- pastebin-xvm -->"
PLEKTRA_TZ = ZoneInfo("America/New_York")
GITHUB_BODY_LIMIT = 65536

# ---------------------------------------------------------------- validation

KEY_RE = re.compile(r"^[A-Za-z0-9+-]{1,32}(?:\.[A-Za-z0-9+_-]{1,32})?$")   # wastebin key: id[.ext]
OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9_])?$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
SEGMENT_RE = re.compile(r"^[A-Za-z0-9._@+-]{1,255}$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9._/+-]{1,200}$")


class Invalid(ValueError):
    pass


def valid_key(key):
    if not isinstance(key, str) or not KEY_RE.match(key):
        raise Invalid("not a paste id")
    return key


def valid_owner(v):
    v = (v or "").strip()
    if not OWNER_RE.match(v) or ".." in v:
        raise Invalid("owner: letters, digits, '.', '_' or '-' only")
    return v


def valid_repo(v):
    v = (v or "").strip()
    if v.lower().endswith(".git"):
        v = v[:-4]
    if not REPO_RE.match(v) or v in (".", "..") or ".." in v:
        raise Invalid("repository: letters, digits, '.', '_' or '-' only")
    return v


def valid_branch(v):
    v = (v or "").strip()
    if v == "":
        return ""   # the repo's default branch
    bad = (not BRANCH_RE.match(v) or ".." in v or "//" in v or v.startswith(("/", "-", ".")) or v.endswith(("/", ".", ".lock"))
           or "/." in v or v == "@" or "@{" in v)
    if bad:
        raise Invalid("branch: not a valid branch name")
    return v


def valid_segment(v, what):
    if not SEGMENT_RE.match(v) or v in (".", "..") or v.lower() == ".git" or v.startswith("-"):
        raise Invalid(f"{what}: letters, digits, '.', '_', '@', '+' or '-' only, no '..'")
    return v


def valid_folder(v):
    v = (v or "").strip()
    if v.startswith("/") or "\\" in v:
        raise Invalid("folder: a path inside the repo, without a leading '/'")
    v = v.rstrip("/")
    if v == "":
        return ""
    parts = v.split("/")
    if len(parts) > 20:
        raise Invalid("folder: too deep")
    for p in parts:
        valid_segment(p, "folder")
    return v


def valid_filename(v):
    v = (v or "").strip()
    if "/" in v:
        raise Invalid("file name: no '/' (use the folder field)")
    return valid_segment(v, "file name")


def valid_message(v, default):
    v = (v or "").replace("\r\n", "\n").strip()
    v = "".join(c for c in v if c == "\n" or c == "\t" or (ord(c) >= 32 and ord(c) != 127))
    return (v or default)[:2000]


def join_path(folder, name):
    return f"{folder}/{name}" if folder else name


def default_filename(key):
    pid, _, ext = key.partition(".")
    return f"{pid}.{ext or 'txt'}"


def suggest_names(name, n=5):
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    return [f"{stem}-{i}{'.' + ext if ext else ''}" for i in range(2, 2 + n)]


def plektra_target(key):
    """Where "Save to Plektra" writes: the djbclark/plektra-djbclark GitHub issue, keyed by a validated paste id."""
    valid_key(key)
    return dict(PLEKTRA)

# GitHub fence identifiers for common wastebin extensions; unknown safe extensions are used as-is.
# "txt"/"text" get no language tag (plain text).
_LANG_OF_EXT = {
    "py": "python", "rs": "rust", "js": "javascript", "mjs": "javascript", "cjs": "javascript",
    "ts": "typescript", "tsx": "tsx", "jsx": "jsx", "rb": "ruby", "go": "go", "java": "java",
    "kt": "kotlin", "kts": "kotlin", "cs": "csharp", "c": "c", "h": "c", "cc": "cpp", "cpp": "cpp",
    "cxx": "cpp", "hpp": "cpp", "hh": "cpp", "m": "objectivec", "mm": "objectivec", "swift": "swift",
    "php": "php", "sh": "bash", "bash": "bash", "zsh": "bash", "ps1": "powershell", "lua": "lua",
    "r": "r", "jl": "julia", "scala": "scala", "hs": "haskell", "ex": "elixir", "exs": "elixir",
    "erl": "erlang", "clj": "clojure", "cljs": "clojure", "lisp": "lisp", "el": "elisp",
    "md": "markdown", "rst": "rst", "tex": "latex", "html": "html", "htm": "html", "xml": "xml",
    "css": "css", "scss": "scss", "less": "less", "json": "json", "yml": "yaml", "yaml": "yaml",
    "toml": "toml", "ini": "ini", "cfg": "ini", "sql": "sql", "graphql": "graphql",
    "dockerfile": "dockerfile", "makefile": "makefile", "mk": "makefile", "cmake": "cmake",
    "diff": "diff", "patch": "diff", "vim": "vim", "csv": "csv", "tsv": "csv",
    "just": "just", "justfile": "just",
}

def language_of(key):
    """Markdown fence language for a paste id (id or id.ext). Empty means no highlighting."""
    _, _, ext = (key or "").partition(".")
    ext = ext.strip().lower()
    if not ext or ext in ("txt", "text") or not re.match(r"^[A-Za-z0-9_+#.-]{1,32}$", ext):
        return ""
    return _LANG_OF_EXT.get(ext, ext)


def paste_title(page_text):
    """The paste's own title from wastebin's <span class=\"nav-title\">, not the expiry or site title."""
    m = re.search(r'<span class="nav-title">([^<]*)</span>', page_text or "")
    if not m:
        return ""
    return html.unescape(m.group(1)).strip()


def fenced_block(text, lang=""):
    """A CommonMark fenced block whose marker is longer than any backtick run in text."""
    longest = cur = 0
    for ch in text:
        if ch == "`":
            cur += 1
            if cur > longest:
                longest = cur
        else:
            cur = 0
    ticks = "`" * max(3, longest + 1)
    body = text if text.endswith("\n") else text + "\n"
    return f"{ticks}{lang or ''}\n{body}{ticks}"


def comment_body(info, who, when, limit=GITHUB_BODY_LIMIT):
    """Issue-comment markdown: title, language, paste link, fenced content, who and when.

    If the body would exceed GitHub's limit, the content is truncated and a link to the raw paste is added.
    Returns (body, truncated).
    """
    title = (info.get("title") or "").replace("\r", " ").replace("\n", " ").strip()[:200] or info.get("key") or "untitled"
    lang = info.get("language") or ""
    source = info.get("source") or ""
    raw = info.get("raw") or source
    header = (f"**{title}**\n\n"
              f"- Language: {lang or 'none'}\n"
              f"- Paste: {source}\n"
              f"- Saved by {who} on {when}\n\n")
    content = info.get("content") or b""
    text = content.decode("utf-8", "replace") if isinstance(content, (bytes, bytearray)) else str(content)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    notice = (f"\n\nThis paste was longer than GitHub's {limit}-character comment limit and was truncated. "
              f"Full text: {raw}\n")
    full = header + fenced_block(text, lang)
    if len(full) <= limit:
        return full, False
    # Leave room for the header, fence markers, and the truncation notice.
    cut = max(0, min(len(text), limit - len(header) - len(notice) - len(lang) - 16))
    while True:
        body = header + fenced_block(text[:cut], lang) + notice
        if len(body) <= limit or cut == 0:
            return body[:limit] if len(body) > limit else body, True
        cut = max(0, cut - (len(body) - limit))


class IssueCache:
    """Optional on-disk cache of the Plektra issue number only (never tokens). The live lookup is authoritative."""

    def __init__(self, directory=""):
        self.path = os.path.join(directory, "plektra-issue.json") if directory else ""

    def get(self, owner, repo):
        if not self.path:
            return None
        try:
            with open(self.path, encoding="utf-8") as f:
                j = json.load(f)
        except (OSError, ValueError):
            return None
        if not isinstance(j, dict):
            return None
        n = j.get("number")
        if j.get("owner") == owner and j.get("repo") == repo and isinstance(n, int) and n > 0:
            return n
        return None

    def set(self, owner, repo, number):
        if not self.path:
            return
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"owner": owner, "repo": repo, "number": int(number)}, f)
            os.replace(tmp, self.path)
        except (OSError, TypeError, ValueError):
            pass


# ---------------------------------------------------------------- forges

def forge_config(env=os.environ):
    f = {
        "github": {
            "title": "GitHub", "web": "https://github.com", "api": "https://api.github.com",
            "authorize": "https://github.com/login/oauth/authorize", "token": "https://github.com/login/oauth/access_token",
            "client_id": env.get("GITHUB_CLIENT_ID", ""), "client_secret": env.get("GITHUB_CLIENT_SECRET", ""),
            "scope": env.get("GITHUB_SCOPE", "public_repo"),
        },
    }
    for v in f.values():
        v["configured"] = bool(v["client_id"] and v["client_secret"])
    return f


def http_json(method, url, token=None, body=None, form=None, timeout=30):
    """Returns (status, parsed JSON or {}). Never raises for HTTP errors."""
    headers = {"Accept": "application/json", "User-Agent": UA}
    data = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw, status = r.read(), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return 599, {"message": f"network error: {e.__class__.__name__}"}
    try:
        return status, (json.loads(raw) if raw else {})
    except ValueError:
        return status, {}


def q(s):
    return urllib.parse.quote(s, safe="")


def qp(path):
    return urllib.parse.quote(path, safe="/")


class SaveError(Exception):
    def __init__(self, msg, suggestions=None):
        super().__init__(msg)
        self.suggestions = suggestions or []


class Forge:
    """The few REST calls needed; GitHub and Forgejo share the shapes except where noted."""

    def __init__(self, kind, conf, token, http=http_json):
        self.kind, self.c, self.token, self.http = kind, conf, token, http

    def call(self, method, path, body=None):
        return self.http(method, self.c["api"] + path, token=self.token, body=body)

    def me(self):
        s, j = self.call("GET", "/user")
        if s != 200 or not j.get("login"):
            raise SaveError(f"{self.c['title']} did not accept the sign-in (HTTP {s}); sign in again.")
        return j["login"]

    def repo(self, o, r):
        s, j = self.call("GET", f"/repos/{q(o)}/{q(r)}")
        if s == 200:
            return j
        if s in (401, 403, 404):
            raise SaveError(f"{o}/{r} was not found on {self.c['title']}, or this account cannot see it.")
        raise SaveError(f"{self.c['title']} answered HTTP {s} for {o}/{r}: {msg(j)}")

    def branch_sha(self, o, r, b):
        s, j = self.call("GET", f"/repos/{q(o)}/{q(r)}/branches/{q(b)}")
        if s == 404:
            raise SaveError(f"There is no branch '{b}' in {o}/{r}.")
        if s != 200:
            raise SaveError(f"Could not read branch '{b}' of {o}/{r} (HTTP {s}): {msg(j)}")
        c = j.get("commit") or {}
        return c.get("sha") or c.get("id")

    def exists(self, o, r, path, ref):
        s, j = self.call("GET", f"/repos/{q(o)}/{q(r)}/contents/{qp(path)}?ref={q(ref)}")
        if s == 200:
            return True
        if s == 404:
            return False
        raise SaveError(f"Could not check whether {path} exists (HTTP {s}): {msg(j)}")

    def create_file(self, o, r, path, content_b64, message, branch, new_branch=None):
        """Returns (status, json). Create only: GitHub PUT without sha and Forgejo POST both refuse an existing file."""
        body = {"message": message, "content": content_b64, "branch": branch}
        if self.kind == "github":
            if new_branch:
                body["branch"] = new_branch   # GitHub needs the branch to exist (create_branch first)
            return self.call("PUT", f"/repos/{q(o)}/{q(r)}/contents/{qp(path)}", body)
        if new_branch:
            body["new_branch"] = new_branch
        return self.call("POST", f"/repos/{q(o)}/{q(r)}/contents/{qp(path)}", body)

    def create_branch(self, o, r, name, sha):
        s, j = self.call("POST", f"/repos/{q(o)}/{q(r)}/git/refs", {"ref": f"refs/heads/{name}", "sha": sha})
        return s, j

    def fork(self, o, r, me):
        s, j = self.call("POST", f"/repos/{q(o)}/{q(r)}/forks", {})
        if s in (200, 201, 202) and j.get("full_name"):
            return j["owner"]["login"], j["name"]
        # Already forked (Forgejo 409, or GitHub returned the existing fork above): look for it.
        s2, j2 = self.call("GET", f"/repos/{q(me)}/{q(r)}")
        parent = (j2.get("parent") or {}).get("full_name", "") if s2 == 200 else ""
        if s2 == 200 and parent.lower() == f"{o}/{r}".lower():
            return me, r
        raise SaveError(f"Could not fork {o}/{r} to {me} (HTTP {s}): {msg(j)}")

    def wait_branch(self, o, r, b, tries=15):
        for _ in range(tries):
            s, j = self.call("GET", f"/repos/{q(o)}/{q(r)}/branches/{q(b)}")
            if s == 200:
                c = j.get("commit") or {}
                return c.get("sha") or c.get("id")
            time.sleep(2)
        raise SaveError(f"The fork {o}/{r} was not ready in time; try again in a minute.")

    def open_pr(self, o, r, head, base, title, body):
        s, j = self.call("POST", f"/repos/{q(o)}/{q(r)}/pulls", {"title": title, "head": head, "base": base, "body": body})
        if s in (200, 201) and j.get("html_url"):
            return j["html_url"]
        raise SaveError(f"The file was committed to {head}, but opening the pull request failed (HTTP {s}): {msg(j)}")

    def get_issue(self, o, r, number):
        s, j = self.call("GET", f"/repos/{q(o)}/{q(r)}/issues/{int(number)}")
        if s == 404:
            return None
        if s != 200:
            raise SaveError(f"Could not read issue #{number} of {o}/{r} (HTTP {s}): {msg(j)}")
        return j

    def find_open_marked_issue(self, o, r, marker=PLEKTRA_MARKER, pages=5):
        """Oldest open issue whose body contains the stable marker, ignoring pull requests."""
        for page in range(1, pages + 1):
            path = f"/repos/{q(o)}/{q(r)}/issues?state=open&per_page=100&page={page}&sort=created&direction=asc"
            s, j = self.call("GET", path)
            if s != 200 or not isinstance(j, list):
                raise SaveError(f"Could not list issues of {o}/{r} (HTTP {s}): {msg(j) if isinstance(j, dict) else 'unexpected reply'}")
            for issue in j:
                if issue.get("pull_request"):
                    continue
                if marker in (issue.get("body") or ""):
                    return issue
            if len(j) < 100:
                break
        return None

    def create_issue(self, o, r, title, body):
        s, j = self.call("POST", f"/repos/{q(o)}/{q(r)}/issues", {"title": title, "body": body})
        if s in (200, 201) and j.get("number") and j.get("html_url"):
            return j
        if s in (403, 410, 422):
            raise SaveError(f"This GitHub account cannot open an issue on {o}/{r} (HTTP {s}): {msg(j)}")
        raise SaveError(f"Could not open an issue on {o}/{r} (HTTP {s}): {msg(j)}")

    def create_comment(self, o, r, number, body):
        s, j = self.call("POST", f"/repos/{q(o)}/{q(r)}/issues/{int(number)}/comments", {"body": body})
        if s in (200, 201) and j.get("html_url"):
            return j["html_url"]
        raise SaveError(f"Could not comment on issue #{number} of {o}/{r} (HTTP {s}): {msg(j)}")


def msg(j):
    m = j.get("message") if isinstance(j, dict) else None
    return str(m)[:300] if m else "no details"


def commit_url(j):
    return (j.get("commit") or {}).get("html_url") or (j.get("content") or {}).get("html_url") or ""


def save(forge, req, content, rand=secrets.token_hex):
    """req: owner, repo, branch ('' = default), path, message, key. Returns dict(kind='commit'|'pr', url, ...)."""
    o, r, path, message = req["owner"], req["repo"], req["path"], req["message"]
    me = forge.me()
    info = forge.repo(o, r)
    base = req["branch"] or info.get("default_branch") or "main"
    forge.branch_sha(o, r, base)
    if forge.exists(o, r, path, base):
        folder, _, name = path.rpartition("/")
        raise SaveError(f"{path} already exists on {base}; nothing was overwritten. Pick another file name.",
                        [join_path(folder, n) for n in suggest_names(name)])
    b64 = base64.b64encode(content).decode()
    push = bool((info.get("permissions") or {}).get("push"))
    if push:
        s, j = forge.create_file(o, r, path, b64, message, base)
        if s in (200, 201):
            return {"kind": "commit", "url": commit_url(j), "repo": f"{o}/{r}", "branch": base, "path": path}
        if s == 422 and "sha" in msg(j).lower():
            raise SaveError(f"{path} already exists on {base}; nothing was overwritten.")
        if s not in (403, 404, 409, 422):
            raise SaveError(f"{forge.c['title']} refused the commit (HTTP {s}): {msg(j)}")
        # Protected branch (or a ruleset): commit to a new branch in the same repo and open a pull request.
        ho, hr = o, r
    else:
        ho, hr = forge.fork(o, r, me)
    new = f"pastebin/{req['key'].split('.')[0]}-{rand(3)}"
    if forge.kind == "github":
        if (ho, hr) != (o, r):
            forge.wait_branch(ho, hr, info.get("default_branch") or base)   # GitHub creates forks asynchronously
        sha = forge.branch_sha(o, r, base)   # upstream tip; a fork shares objects with its parent
        s, j = forge.create_branch(ho, hr, new, sha)
        if s not in (200, 201) and (ho, hr) != (o, r):
            forge.call("POST", f"/repos/{q(ho)}/{q(hr)}/merge-upstream", {"branch": base})
            s, j = forge.create_branch(ho, hr, new, forge.wait_branch(ho, hr, base))
        if s not in (200, 201):
            raise SaveError(f"Could not create branch {new} in {ho}/{hr} (HTTP {s}): {msg(j)}")
        s, j = forge.create_file(ho, hr, path, b64, message, base, new_branch=new)
    else:
        if (ho, hr) != (o, r):
            forge.wait_branch(ho, hr, base)
        s, j = forge.create_file(ho, hr, path, b64, message, base, new_branch=new)
    if s not in (200, 201):
        raise SaveError(f"Could not commit to {ho}/{hr} branch {new} (HTTP {s}): {msg(j)}")
    head = new if (ho, hr) == (o, r) else f"{ho}:{new}"
    title = message.splitlines()[0][:200]
    body = f"Saved from {req.get('source', 'a pastebin.freedomincluded.org paste')} by {me} with pastebin.freedomincluded.org Save to git."
    url = forge.open_pr(o, r, head, base, title, body)
    return {"kind": "pr", "url": url, "commit": commit_url(j), "repo": f"{o}/{r}", "head": f"{ho}/{hr}:{new}",
            "branch": base, "path": path}


def issue_opener_body():
    return (f"{PLEKTRA_MARKER}\n"
            "Pastes saved from [pastebin.freedomincluded.org](https://pastebin.freedomincluded.org/) "
            "are collected here as comments.\n")


def resolve_issue(forge, o, r, cache=None):
    """Find the open collection issue, or open a new one.

    The cache, if present, is only a hint: the issue is always re-checked. A closed collection
    issue is left closed and a new one is opened (maintainers may have closed it on purpose).
    Returns (issue, reason) where reason is 'cached', 'found', 'created', or 'replaced_closed'.
    """
    closed = False
    n = cache.get(o, r) if cache else None
    if n:
        issue = forge.get_issue(o, r, n)
        if issue and issue.get("state") == "open" and PLEKTRA_MARKER in (issue.get("body") or "") and not issue.get("pull_request"):
            return issue, "cached"
        if issue and issue.get("state") == "closed" and PLEKTRA_MARKER in (issue.get("body") or ""):
            closed = True
    issue = forge.find_open_marked_issue(o, r)
    if issue:
        if cache:
            cache.set(o, r, issue["number"])
        return issue, "found"
    issue = forge.create_issue(o, r, PLEKTRA_ISSUE_TITLE, issue_opener_body())
    if cache:
        cache.set(o, r, issue["number"])
    return issue, "replaced_closed" if closed else "created"


def format_saved_when(ts):
    dt = datetime.fromtimestamp(ts, PLEKTRA_TZ)
    return f"{dt.strftime('%Y-%m-%d %H:%M:%S %Z')} (America/New_York)"


def save_plektra(forge, req, info, cache=None, clock=time.time):
    """Add a paste as a comment on the djbclark/plektra-djbclark collection issue, opening the issue if needed."""
    o, r = req["owner"], req["repo"]
    me = forge.me()
    issue, why = resolve_issue(forge, o, r, cache)
    when = format_saved_when(clock())
    body, _truncated = comment_body(info, me, when)
    url = forge.create_comment(o, r, issue["number"], body)
    return {"kind": "issue", "url": url, "issue": issue.get("html_url") or url, "number": issue["number"],
            "repo": f"{o}/{r}", "created": why in ("created", "replaced_closed"),
            "replaced_closed": why == "replaced_closed"}


# ---------------------------------------------------------------- paste source

def fetch_paste_info(key, wastebin, opener=None, source_base=""):
    """Returns a dict (content, title, language, source, raw, key), or raises SaveError.

    The paste page is read first: wastebin shows a confirmation for a burn-after-reading paste and a password form for
    an encrypted one, neither with data-paste-id, and only then is /raw/ read, so a burn paste is never used up and an
    encrypted one is never asked for.
    """
    opener = opener or (lambda url: _get(url))
    s, page = opener(f"{wastebin}/{q(key)}")
    if s == 404:
        raise SaveError("This paste does not exist (it may have expired).")
    if s != 200:
        raise SaveError(f"Could not read the paste (HTTP {s}).")
    text = page.decode("utf-8", "replace")
    k = re.escape(html.escape(key, quote=True))
    if not re.search(r'data-paste-id="' + k + '"', text):
        raise SaveError("Password-protected and burn-after-reading pastes cannot be saved to git.")
    if not re.search(r'href="/raw/' + k + '"', text):
        raise SaveError("This paste is no longer available.")
    s, body = opener(f"{wastebin}/raw/{q(key)}")
    if s != 200:
        raise SaveError(f"Could not read the paste text (HTTP {s}).")
    if len(body) > MAX_PASTE:
        raise SaveError("This paste is too large to save to git here.")
    base = (source_base or "").rstrip("/")
    return {"key": key, "content": body, "title": paste_title(text), "language": language_of(key),
            "source": f"{base}/{key}" if base else "", "raw": f"{base}/raw/{key}" if base else ""}


def fetch_paste(key, wastebin, opener=None):
    """Returns the paste's bytes, or raises SaveError. See fetch_paste_info."""
    return fetch_paste_info(key, wastebin, opener)["content"]


def _get(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read(MAX_PASTE + 1)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, OSError):
        return 599, b""


# ---------------------------------------------------------------- sessions (memory only)

class Sessions:
    def __init__(self, secret, idle=3600, maximum=8 * 3600, limit=5000, clock=time.time):
        if len(secret) < 32:
            raise SystemExit("SESSION_SECRET must be at least 32 characters")
        self.key = hashlib.sha256(secret.encode()).digest()
        self.idle, self.max, self.limit, self.clock = idle, maximum, limit, clock
        self.d = {}
        self.lock = threading.Lock()

    def _mac(self, sid):
        return hmac.new(self.key, sid.encode(), hashlib.sha256).hexdigest()[:32]

    def cookie_value(self, s):
        return f"{s['sid']}.{self._mac(s['sid'])}"

    def get(self, value):
        if not value or "." not in value:
            return None
        sid, mac = value.rsplit(".", 1)
        if not hmac.compare_digest(mac, self._mac(sid)):
            return None
        now = self.clock()
        with self.lock:
            s = self.d.get(sid)
            if not s:
                return None
            if now - s["seen"] > self.idle or now - s["created"] > self.max:
                del self.d[sid]
                return None
            s["seen"] = now
            return s

    def new(self, carry=None):
        now = self.clock()
        s = {"sid": secrets.token_urlsafe(32), "created": now, "seen": now, "csrf": secrets.token_urlsafe(32),
             "tokens": {}, "pending": {}}
        if carry:
            s["tokens"], s["pending"] = carry["tokens"], carry["pending"]
        with self.lock:
            if len(self.d) >= self.limit:
                self._prune(now)
            if len(self.d) >= self.limit:   # still full: drop the oldest
                for sid in sorted(self.d, key=lambda k: self.d[k]["seen"])[: self.limit // 10 or 1]:
                    del self.d[sid]
            self.d[s["sid"]] = s
        return s

    def rotate(self, s):
        """New id after a sign-in (no fixation); the old id stops working."""
        with self.lock:
            self.d.pop(s["sid"], None)
        return self.new(carry=s)

    def drop(self, s):
        with self.lock:
            self.d.pop(s["sid"], None)

    def _prune(self, now):
        for sid in [k for k, v in self.d.items() if now - v["seen"] > self.idle or now - v["created"] > self.max]:
            del self.d[sid]


def check_csrf(session, given):
    return bool(session) and isinstance(given, str) and hmac.compare_digest(session["csrf"], given)


def pkce_pair():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def begin_oauth(session, forge_name, conf, base_url, save_req, clock=time.time):
    state = secrets.token_urlsafe(24)
    verifier, challenge = pkce_pair()
    # At most 5 sign-ins in flight per session, each valid for 10 minutes.
    pend = session["pending"]
    for k in sorted(pend, key=lambda k: pend[k]["t"])[:-4]:
        del pend[k]
    pend[state] = {"forge": forge_name, "verifier": verifier, "t": clock(), "req": save_req}
    params = {"client_id": conf["client_id"], "redirect_uri": f"{base_url}{PREFIX}/callback/{forge_name}",
              "response_type": "code", "state": state, "code_challenge": challenge, "code_challenge_method": "S256"}
    if conf["scope"]:
        params["scope"] = conf["scope"]
    return conf["authorize"] + "?" + urllib.parse.urlencode(params)


def take_state(session, forge_name, state, clock=time.time):
    if not session or not isinstance(state, str):
        return None
    p = session["pending"].pop(state, None)
    if not p or p["forge"] != forge_name or clock() - p["t"] > 600:
        return None
    return p


def exchange_code(conf, base_url, forge_name, code, verifier, http=http_json):
    s, j = http("POST", conf["token"], form={
        "client_id": conf["client_id"], "client_secret": conf["client_secret"], "code": code,
        "redirect_uri": f"{base_url}{PREFIX}/callback/{forge_name}", "grant_type": "authorization_code",
        "code_verifier": verifier})
    return token_record(s, j)


def token_record(s, j, clock=time.time):
    if s != 200 or not j.get("access_token"):
        raise SaveError(f"The sign-in could not be completed ({j.get('error_description') or j.get('error') or f'HTTP {s}'}).")
    rec = {"access": j["access_token"], "refresh": j.get("refresh_token") or None, "exp": None}
    if j.get("expires_in"):
        rec["exp"] = clock() + int(j["expires_in"])
    return rec


def fresh_token(rec, conf, http=http_json, clock=time.time):
    """Access token, refreshed in memory (GitHub expiring tokens, ~8 h) if it is about to expire."""
    if rec["exp"] and rec["exp"] - clock() < 120:
        if not rec["refresh"]:
            return None
        s, j = http("POST", conf["token"], form={"client_id": conf["client_id"], "client_secret": conf["client_secret"],
                                                  "grant_type": "refresh_token", "refresh_token": rec["refresh"]})
        try:
            rec.update(token_record(s, j, clock))
        except SaveError:
            return None
    return rec["access"]


# ---------------------------------------------------------------- HTML

CSS = """body{font:15px/1.45 system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem;color:#222;background:#fafafa}
@media (prefers-color-scheme:dark){body{color:#ddd;background:#1b1b1b}input,select,textarea{color:#ddd;background:#2a2a2a}}
label{display:block;margin:.6rem 0 .2rem;font-weight:600}input,select,textarea{width:100%;box-sizing:border-box;padding:.45rem;
border:1px solid #888;border-radius:.3rem;font:inherit}button{margin-top:1rem;padding:.55rem 1.1rem;border:1px solid currentColor;
border-radius:.35rem;background:transparent;color:inherit;font:inherit;cursor:pointer}.err{border-left:4px solid #c33;padding:.4rem .8rem}
.ok{border-left:4px solid #3a3;padding:.4rem .8rem}code{word-break:break-all}.dim{opacity:.7;font-size:.9em}.row{display:flex;gap:.6rem}
.row>div{flex:1}"""


def e(s):
    return html.escape(str(s), quote=True)


def page(title, body):
    return (f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" "
            f"content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\"><title>{e(title)}</title>"
            f"<style>{CSS}</style></head><body><h1>{e(title)}</h1>{body}</body></html>")


def signed_in_line(session, forges):
    who = [f"{e(forges[k]['title'])}" for k in forges if session and k in session["tokens"]]
    if not who:
        return ""
    return (f"<form method=\"post\" action=\"{PREFIX}/logout\" class=\"dim\">Signed in to {', '.join(who)} for saving. "
            f"<input type=\"hidden\" name=\"csrf\" value=\"{e(session['csrf'])}\">"
            f"<button type=\"submit\">Forget forge sign-ins</button></form>")


def save_form(key, session, forges, values=None, error=None, suggestions=()):
    v = {"forge": "github",
         "owner": "", "repo": "", "branch": "", "folder": "", "name": default_filename(key),
         "message": f"Add paste {key} from pastebin.freedomincluded.org"}
    v.update(values or {})
    opts = "".join(
        f"<option value=\"{k}\"{' selected' if v['forge'] == k else ''}{'' if c['configured'] else ' disabled'}>"
        f"{e(c['title'])}{'' if c['configured'] else ' (not configured yet)'}</option>" for k, c in forges.items())
    err = f"<p class=\"err\">{e(error)}</p>" if error else ""
    if suggestions:
        err += "<p class=\"dim\">Free names: " + ", ".join(f"<code>{e(s)}</code>" for s in suggestions) + "</p>"
    body = f"""{err}<p>Commit paste <a href="/{e(key)}"><code>{e(key)}</code></a> as one new file in a repository you can write to
(or as a pull request if you cannot). You sign in to the forge; it checks your access. Nothing is overwritten.</p>
<form method="post" action="{PREFIX}/save/{e(key)}"><input type="hidden" name="csrf" value="{e(session['csrf'])}">
<label for="forge">Forge</label><select id="forge" name="forge">{opts}</select>
<div class="row"><div><label for="owner">Owner (user or organization)</label><input id="owner" name="owner" required value="{e(v['owner'])}"></div>
<div><label for="repo">Repository</label><input id="repo" name="repo" required value="{e(v['repo'])}"></div></div>
<label for="branch">Branch</label><input id="branch" name="branch" placeholder="default branch" value="{e(v['branch'])}">
<div class="row"><div><label for="folder">Folder</label><input id="folder" name="folder" placeholder="repo root" value="{e(v['folder'])}"></div>
<div><label for="name">File name</label><input id="name" name="name" required value="{e(v['name'])}"></div></div>
<label for="message">Commit message</label><textarea id="message" name="message" rows="3">{e(v['message'])}</textarea>
<button type="submit">Save to git</button></form>
<p class="dim">Password-protected and burn-after-reading pastes cannot be saved. <a href="{PREFIX}/plektra/{e(key)}">Save to Plektra instead</a>.</p>
{signed_in_line(session, forges)}"""
    return page("Save to git", body)


def plektra_form(key, session, forges, error=None):
    t = plektra_target(key)
    gh = forges["github"]
    url = f"https://github.com/{t['owner']}/{t['repo']}"
    err = f"<p class=\"err\">{e(error)}</p>" if error else ""
    if not gh["configured"]:
        return page("Save to Plektra", f"{err}<p class=\"err\">GitHub is not configured yet on this pastebin, so Save to Plektra "
                    f"is not available. <a href=\"/{e(key)}\">Back to the paste</a>.</p>")
    body = f"""{err}<p>Add paste <a href="/{e(key)}"><code>{e(key)}</code></a> to the
<code>{e(PLEKTRA_ISSUE_TITLE)}</code> issue on <a href="{e(url)}">{e(t['owner'])}/{e(t['repo'])}</a>
on GitHub, signed in as your GitHub account. The first save opens that issue; every later save adds a comment
to it. Each comment includes the paste title, the language, a link to the paste, and the text in a fenced code
block, plus who saved it and when. If the previous collection issue was closed, a new one is opened.</p>
<form method="post" action="{PREFIX}/plektra/{e(key)}"><input type="hidden" name="csrf" value="{e(session['csrf'])}">
<button type="submit">Save to Plektra</button></form>
<p class="dim">Password-protected and burn-after-reading pastes cannot be saved. <a href="{PREFIX}/save/{e(key)}">Save to another repository</a>.</p>{signed_in_line(session, forges)}"""
    return page("Save to Plektra", body)


def result_page(res, key):
    if res["kind"] == "commit":
        body = (f"<p class=\"ok\">Committed <code>{e(res['path'])}</code> to {e(res['repo'])} ({e(res['branch'])}).</p>"
                f"<p><a href=\"{e(res['url'])}\">View the commit</a></p>")
    elif res["kind"] == "issue":
        if res.get("created"):
            msg = f"Opened issue #{e(res['number'])} on {e(res['repo'])} and added this paste as a comment."
        else:
            msg = f"Added this paste as a comment on issue #{e(res['number'])} of {e(res['repo'])}."
        extra = ("<p>The previous collection issue was closed, so a new one was opened.</p>"
                 if res.get("replaced_closed") else "")
        body = (f"<p class=\"ok\">{msg}</p>{extra}"
                f"<p><a href=\"{e(res['url'])}\">View on GitHub</a></p>")
    else:
        body = (f"<p class=\"ok\">You cannot push to {e(res['branch'])} of {e(res['repo'])} directly, so <code>{e(res['path'])}</code> "
                f"was committed to <code>{e(res['head'])}</code> and a pull request was opened.</p>"
                f"<p><a href=\"{e(res['url'])}\">View the pull request</a></p>")
    return page("Saved", body + f"<p><a href=\"/{e(key)}\">Back to the paste</a></p>")


# ---------------------------------------------------------------- HTTP

CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
       "form-action 'self' https://github.com")


class App:
    def __init__(self, env=os.environ, http=http_json, opener=None):
        self.base = env.get("BASE_URL", "https://pastebin.freedomincluded.org").rstrip("/")
        self.wastebin = env.get("WASTEBIN_URL", "http://127.0.0.1:8091").rstrip("/")
        self.forges = forge_config(env)
        self.sessions = Sessions(env.get("SESSION_SECRET", ""), int(env.get("SESSION_IDLE_SECONDS", "3600")),
                                 int(env.get("SESSION_MAX_SECONDS", str(8 * 3600))))
        self.secure = self.base.startswith("https://")
        self.http, self.opener = http, opener
        # Optional cache of the Plektra issue number only (systemd sets STATE_DIRECTORY). Tokens never go here.
        self.issue_cache = IssueCache(env.get("PLEKTRA_STATE_DIR") or env.get("STATE_DIRECTORY") or "")
        # Test seeding (a token for every new session) only works on a plain-http loopback BASE_URL, never in production.
        self.seed = {}
        
    def cookie(self, s):
        attrs = f"; Path={PREFIX}/; HttpOnly; SameSite=Lax; Max-Age={self.sessions.max}"
        return f"{COOKIE}={self.sessions.cookie_value(s)}{attrs}{'; Secure' if self.secure else ''}"

    def session(self, headers, create=True):
        val = None
        for part in (headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                val = v
        s = self.sessions.get(val)
        if s or not create:
            return s, False
        s = self.sessions.new()
        s["tokens"].update({k: dict(v) for k, v in self.seed.items()})
        return s, True

    def same_origin(self, headers):
        """Second check after the CSRF token. A browser's Sec-Fetch-Site is authoritative: only "same-origin" passes (it
        is sent even where Origin is "null"). Without it (older browsers, scripts) an Origin, if sent, must be this site;
        a missing Origin is accepted because the CSRF token already ties the post to this site's form and session."""
        site = headers.get("Sec-Fetch-Site")
        if site:
            return site == "same-origin"
        origin = headers.get("Origin")
        return origin is None or origin == self.base

    def handle(self, method, path, query, headers, form):
        """Returns (status, headers list, body str)."""
        sub = path[len(PREFIX):] if path.startswith(PREFIX + "/") else None
        if sub is None:
            return 404, [], page("Not found", "")
        if sub == "/health" and method in ("GET", "HEAD"):
            return 200, [("Content-Type", "text/plain")], "ok " + " ".join(
                f"{k}={'configured' if c['configured'] else 'unconfigured'}" for k, c in self.forges.items()) + "\n"
        s, new = self.session(headers)
        hdrs = [("Set-Cookie", self.cookie(s))] if new else []
        try:
            m = re.match(r"^/(save|plektra)/([^/]+)$", sub)
            if m:
                kind, key = m.group(1), urllib.parse.unquote(m.group(2))
                valid_key(key)
                if method in ("GET", "HEAD"):
                    return 200, hdrs, (save_form(key, s, self.forges) if kind == "save" else plektra_form(key, s, self.forges))
                if method == "POST":
                    why = ("no session (expired, or the service restarted)" if new else
                           "bad CSRF token" if not check_csrf(s, form.get("csrf")) else
                           "cross-site post" if not self.same_origin(headers) else None)
                    if why:
                        sys.stderr.write(f"refused POST {PREFIX}/{kind}/: {why}; Origin={headers.get('Origin')!r} "
                                         f"Sec-Fetch-Site={headers.get('Sec-Fetch-Site')!r}\n")
                        text = ("This form expired (sign-ins here last at most an hour idle, and a restart forgets them)."
                                if new or why == "bad CSRF token" else "This form did not come from this site.")
                        return 403, hdrs, page("Save to git", f"<p class=\"err\">{text} <a href=\"{PREFIX}/{kind}/{e(key)}\">"
                                                "Start again</a>.</p>")
                    return self.post_save(kind, key, s, form, hdrs)
            m = re.match(r"^/callback/(github)$", sub)
            if m and method == "GET":
                return self.callback(m.group(1), s, query, hdrs)
            if sub == "/logout" and method == "POST":
                if not new and check_csrf(s, form.get("csrf")) and self.same_origin(headers):
                    self.sessions.drop(s)
                    hdrs = [("Set-Cookie", f"{COOKIE}=; Path={PREFIX}/; Max-Age=0; HttpOnly; SameSite=Lax"
                                           f"{'; Secure' if self.secure else ''}")]
                return 200, hdrs, page("Signed out", "<p>The forge sign-ins for this browser were forgotten here. "
                                       "<a href=\"/\">Back to the pastebin</a>.</p>")
        except Invalid as ex:
            return 400, hdrs, page("Save to git", f"<p class=\"err\">{e(ex)}</p>")
        return 404, hdrs, page("Not found", "")

    def parse_request(self, kind, key, form):
        if kind == "plektra":
            t = plektra_target(key)
            return {"forge": "github", "owner": t["owner"], "repo": t["repo"], "key": key,
                    "source": f"{self.base}/{key}", "kind": kind}
        forge = form.get("forge")
        if forge not in self.forges:
            raise Invalid("forge: pick GitHub")
        return {"forge": forge, "owner": valid_owner(form.get("owner")), "repo": valid_repo(form.get("repo")),
                "branch": valid_branch(form.get("branch")),
                "path": join_path(valid_folder(form.get("folder")), valid_filename(form.get("name"))), "key": key,
                "message": valid_message(form.get("message"), f"Add paste {key} from pastebin.freedomincluded.org"),
                "source": f"{self.base}/{key}", "kind": kind}

    def form_again(self, req, s, error, suggestions=()):
        key = req["key"]
        if req["kind"] == "plektra":
            return plektra_form(key, s, self.forges, error=error)
        folder, _, name = req["path"].rpartition("/")
        vals = {k: req[k] for k in ("forge", "owner", "repo", "branch", "message")}
        vals.update(folder=folder, name=name)
        return save_form(key, s, self.forges, vals, error, [x.rpartition("/")[2] for x in suggestions])

    def post_save(self, kind, key, s, form, hdrs):
        try:
            req = self.parse_request(kind, key, form)
        except Invalid as ex:
            vals = {k: form.get(k, "") for k in ("forge", "owner", "repo", "branch", "folder", "name", "message")}
            body = save_form(key, s, self.forges, vals, str(ex)) if kind == "save" else plektra_form(key, s, self.forges, str(ex))
            return 400, hdrs, body
        conf = self.forges[req["forge"]]
        if not conf["configured"]:
            return 409, hdrs, self.form_again(req, s, f"{conf['title']} is not configured yet on this pastebin.")
        try:
            fetch_paste(key, self.wastebin, self.opener)   # refuse early, before any forge sign-in
        except SaveError as ex:
            return 409, hdrs, self.form_again(req, s, str(ex))
        rec = s["tokens"].get(req["forge"])
        if rec and not fresh_token(rec, conf, self.http):
            s["tokens"].pop(req["forge"], None)
            rec = None
        if not rec:
            url = begin_oauth(s, req["forge"], conf, self.base, req)
            return 303, hdrs + [("Location", url)], ""
        return self.do_save(req, s, hdrs)

    def do_save(self, req, s, hdrs):
        conf = self.forges[req["forge"]]
        rec = s["tokens"].get(req["forge"])
        token = fresh_token(rec, conf, self.http) if rec else None
        if not token:
            s["tokens"].pop(req["forge"], None)
            return 303, hdrs + [("Location", begin_oauth(s, req["forge"], conf, self.base, req))], ""
        try:
            if req["kind"] == "plektra":
                info = fetch_paste_info(req["key"], self.wastebin, self.opener, source_base=self.base)
                res = save_plektra(Forge(req["forge"], conf, token, self.http), req, info, cache=self.issue_cache)
            else:
                content = fetch_paste(req["key"], self.wastebin, self.opener)
                res = save(Forge(req["forge"], conf, token, self.http), req, content)
        except SaveError as ex:
            return 409, hdrs, self.form_again(req, s, str(ex), ex.suggestions)
        return 200, hdrs, result_page(res, req["key"])

    def callback(self, forge, s, query, hdrs):
        conf = self.forges[forge]
        p = take_state(s, forge, (query.get("state") or [None])[0])
        if not p:
            return 400, hdrs, page("Sign-in failed", "<p class=\"err\">This sign-in link is not valid any more (it expired, was "
                                   "used, or was started in another browser). Go back to the paste and press Save again.</p>")
        if query.get("error"):
            return 400, hdrs, self.form_again(p["req"], s, f"{conf['title']} sign-in was cancelled.")
        code = (query.get("code") or [""])[0]
        try:
            rec = exchange_code(conf, self.base, forge, code, p["verifier"], self.http)
        except SaveError as ex:
            return 400, hdrs, self.form_again(p["req"], s, str(ex))
        s = self.sessions.rotate(s)
        s["tokens"][forge] = rec
        return self.do_save(p["req"], s, [("Set-Cookie", self.cookie(s))])


class Handler(BaseHTTPRequestHandler):
    server_version = "pastebin-git"
    sys_version = ""
    app = None

    def log_message(self, fmt, *args):   # path only: a callback's query holds the OAuth code
        sys.stderr.write(f"{self.command} {self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}\n")

    def _run(self):
        u = urllib.parse.urlsplit(self.path)
        form = {}
        if self.command == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            if n > 64 * 1024:
                self.send_error(413)
                return
            raw = self.rfile.read(n).decode("utf-8", "replace")
            form = {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}
        status, hdrs, body = self.app.handle(self.command, u.path, urllib.parse.parse_qs(u.query), self.headers, form)
        data = body.encode()
        self.send_response(status)
        ctype = dict(hdrs).get("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Type", ctype)
        for k, v in hdrs:
            if k != "Content-Type":
                self.send_header(k, v)
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_HEAD = _run


def main():
    host, _, port = os.environ.get("LISTEN", "127.0.0.1:4182").rpartition(":")
    Handler.app = App()
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    srv.daemon_threads = True
    print(f"pastebin-git on {host}:{port}; " + ", ".join(
        f"{c['title']} {'configured' if c['configured'] else 'not configured yet'}" for c in Handler.app.forges.values()),
        file=sys.stderr, flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
