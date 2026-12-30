#!/usr/bin/env python3
"""Build theme overrides from the installed Postorius and HyperKitty templates.

Postorius 1.3.13 and HyperKitty 1.3.12 do not expose their header or footer as
template blocks. Keep their installed templates intact apart from inserting the
club header and stylesheet and replacing the web footer.
"""
import hashlib
import re
import shutil
import sys
from pathlib import Path


def replace_once(text, pattern, replacement, app):
    result, count = re.subn(pattern, lambda m: replacement(m) if callable(replacement) else replacement, text, flags=re.S)
    if count != 1:
        raise SystemExit(f"{app}: expected one match for {pattern!r}, found {count}; update the Maynard Chess theme")
    return result


def find_base(package, app):
    matches = sorted(Path(package).glob(f"lib/python*/site-packages/{app}/templates/{app}/base.html"))
    if len(matches) != 1:
        raise SystemExit(f"{app}: could not find the installed base template in {package}")
    return matches[0]


def main():
    postorius, hyperkitty, fragments, output, version = sys.argv[1:]
    out = Path(output)
    shutil.copytree(fragments, out, dirs_exist_ok=True)
    for path in [out, *out.rglob("*")]:
        path.chmod(0o755 if path.is_dir() else 0o644)
    head = out / "maynardchess/head.html"
    head.write_text(head.read_text().replace("__MC_CSS_VERSION__", version))

    admin = out / "admin/base_site.html"
    admin_css = Path(__file__).resolve().parent / "static/maynardchess/admin.css"
    admin_version = hashlib.sha256(admin_css.read_bytes()).hexdigest()[:12]
    admin.write_text(admin.read_text().replace("__MC_ADMIN_CSS_VERSION__", admin_version))

    apps = [
        ("postorius", postorius, r'<header\s+class="navbar\b[^"]*">'),
        ("hyperkitty", hyperkitty, r'<nav\b[^>]*\bid="navbar-main"[^>]*>'),
    ]
    for app, package, navbar in apps:
        text = find_base(package, app).read_text()
        text = replace_once(text, r"</head>", '{% include "maynardchess/head.html" %}\n</head>', app)
        text = replace_once(text, r'<link\b[^>]*rel="shortcut icon"[^>]*>', "", app)
        text = replace_once(text, r"<body>", f'<body class="mc-club mc-{app}">', app)
        text = replace_once(
            text,
            navbar,
            lambda m: '{% include "maynardchess/header.html" with mc_app="' + app + '" %}\n' + m.group(0),
            app,
        )
        text = replace_once(text, r'<div class="container-xxl" role="main">', '<div class="container-xxl" role="main" id="mc-main">', app)
        text = replace_once(text, r'<footer\s+class="footer">.*?</footer>', '{% include "maynardchess/footer.html" %}', app)
        target = out / app / "base.html"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)


if __name__ == "__main__":
    main()
