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


def build_summary(postorius, out):
    """Put the original anonymous subscription form first on the list summary."""
    summary = (find_base(postorius, "postorius").parent / "lists/summary.html").read_text()
    if "{% load socialaccount %}" not in summary:
        # Django requires {% extends %} to be the first template tag, so load after it.
        extends_tag = '{% extends "postorius/base.html" %}'
        if extends_tag not in summary:
            raise SystemExit("summary.html: expected extends tag not found")
        summary = summary.replace(extends_tag, extends_tag + "\n{% load socialaccount %}", 1)
    forms = list(re.finditer(
        r'<form action="\{% url \'list_anonymous_subscribe\' list\.list_id %\}".*?</form>',
        summary,
        flags=re.S,
    ))
    if len(forms) != 1:
        raise SystemExit("postorius summary: expected one anonymous subscription form")
    anon_form = forms[0].group(0)

    top = '''    {% if not user.is_authenticated and anon_subscribe %}
      <section class="mc-join" id="join" aria-labelledby="mc-join-heading">
        <h2 id="mc-join-heading">{% trans 'Join the Maynard Chess mailing list' %}</h2>
        {% get_providers as mc_social_providers %}
        {% for provider in mc_social_providers %}
        {% if provider.id == 'google' %}
        <p class="mc-join-social">
          <a class="btn btn-primary mc-join-google" href="{% provider_login_url 'google' process='login' next=request.get_full_path %}">{% trans 'Join with Google' %}</a>
        </p>
        {% endif %}
        {% endfor %}
        {% for provider in mc_social_providers %}
        {% if provider.id == 'microsoft' %}
        <p class="mc-join-social">
          <a class="btn btn-primary mc-join-microsoft" href="{% provider_login_url 'microsoft' process='login' next=request.get_full_path %}">{% trans 'Join with Microsoft' %}</a>
        </p>
        {% endif %}
        {% endfor %}
        {% for provider in mc_social_providers %}
        {% if provider.id == 'yahoo' %}
        <p class="mc-join-social">
          <a class="btn btn-primary mc-join-yahoo" href="{% provider_login_url 'yahoo' process='login' next=request.get_full_path %}">{% trans 'Join with Yahoo' %}</a>
        </p>
        {% endif %}
        {% endfor %}
        {% if mc_social_providers %}
        <p class="mc-join-or">{% trans 'Or join with your email address:' %}</p>
        {% endif %}
        <p>{% trans 'No account needed. Enter your email address, then confirm using the email we send you.' %}</p>
        ''' + anon_form + '''
        <p class="mc-join-secondary">
          {% trans 'To manage or cancel a subscription on the web,' %}
          <a href="{% url LOGIN_URL %}?next={{ next|default:request.path|urlencode }}">{% trans 'sign in' %}</a>.
          {% trans 'You need an account to use the subscription management pages.' %}
        </p>
      </section>
    {% endif %}

'''

    lower = '''    {% else %}
      {% if not anon_subscribe %}
      __MC_ORIGINAL__
      {% endif %}
    {% endif %}

'''
    # Match only the anonymous subscription section, retaining upstream content
    # as a fallback if anonymous subscriptions are disabled.
    pattern = (
        r"    \{% else %\}\n      <div>\n"
        r"        <h2>\{% trans 'Subscription / Unsubscription' %\}</h2>"
        r".*?(?=    \{# List metrics #\})"
    )

    def replace_lower(match):
        original = match.group(0)
        if not original.startswith("    {% else %}\n") or not original.rstrip().endswith("{% endif %}"):
            raise SystemExit("postorius summary: unexpected anonymous subscription section")
        inner = original[len("    {% else %}\n"):original.rstrip().rfind("{% endif %}")]
        return lower.replace("      __MC_ORIGINAL__\n", inner)

    summary = replace_once(summary, pattern, replace_lower, "postorius summary")
    summary = replace_once(
        summary,
        r"\{% block content %\}\n",
        lambda m: m.group(0) + "\n" + top,
        "postorius summary",
    )
    target = out / "postorius/lists/summary.html"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(summary)


def build_reflow(hyperkitty, out):
    """Mark message bodies; the static script reflows them for display only."""
    base = find_base(hyperkitty, "hyperkitty")
    patterns = [
        ("messages/message.html", r'<div class="email-body [^"]*">'),
        ("ajax/temp_message.html", r'<div class="email-body">'),
    ]
    for relative, pattern in patterns:
        text = (base.parent / relative).read_text()

        def mark(match):
            opening = match.group(0)
            preserve = "{% if email.display_fixed %} data-mc-preserve{% endif %}"
            return opening[:-1] + ' data-mc-format="{{ email|mc_reflow_format }}"' + preserve + ">"

        text = replace_once(text, pattern, mark, "hyperkitty " + relative)
        text = "{% load maynardchess_reflow %}" + "\n" + text
        target = out / "hyperkitty" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    script = Path(__file__).resolve().parent / "static/maynardchess/reflow.js"
    version = hashlib.sha256(script.read_bytes()).hexdigest()[:12]
    snippet = (
        '{% load static %}<script defer src="{% static '
        + "'maynardchess/reflow.js'" + ' %}?v='
        + version + '">' + "</" + "script>" + "\n</head>"
    )
    target = out / "hyperkitty/base.html"
    target.write_text(replace_once(target.read_text(), r"</head>", snippet, "hyperkitty reflow"))
    shutil.copyfile(Path(__file__).resolve().parent / "maynardchess_reflow.py",
                    out / "maynardchess_reflow.py")


def build_attachments(hyperkitty, out):
    """Render image attachments inline, add thumbnails/icons, and open renderable files in new tabs."""
    target = out / "hyperkitty/messages/message.html"
    if target.exists():
        text = target.read_text()
    else:
        text = (find_base(hyperkitty, "hyperkitty").parent / "messages/message.html").read_text()

    if "{% load maynardchess_attachments %}" not in text:
        text = "{% load maynardchess_attachments %}\n" + text

    unfolded_pattern = (
        r"    \{% if unfolded and email\.attachments\.count %\}\n"
        r"    <div class=\"attachments\">.*?    </div>\n"
        r"    \{% endif %\}"
    )
    unfolded_replacement = '''    {% if unfolded and email.attachments.count %}
    {% with email|mc_inline_images as mc_inline_imgs %}
    {% if mc_inline_imgs %}
    <div class="mc-inline-attachments" aria-label="{% trans 'Inline images' %}">
        {% for attachment in mc_inline_imgs %}
        <figure class="mc-inline-figure">
            <a class="mc-inline-link" href="{% url 'hk_message_attachment' mlist_fqdn=mlist.name message_id_hash=email.message_id_hash counter=attachment.counter filename=attachment.name %}" target="_blank" rel="noopener noreferrer" title="{{ attachment.name|escape }}">
                <img class="mc-inline-img" src="{% url 'hk_message_attachment' mlist_fqdn=mlist.name message_id_hash=email.message_id_hash counter=attachment.counter filename=attachment.name %}" alt="{{ attachment.name|escape }}" loading="lazy" decoding="async">
            </a>
            <figcaption class="mc-inline-caption">
                <a href="{% url 'hk_message_attachment' mlist_fqdn=mlist.name message_id_hash=email.message_id_hash counter=attachment.counter filename=attachment.name %}" target="_blank" rel="noopener noreferrer">{{ attachment.name }}</a>
                <span class="mc-att-meta">({{ attachment.size|filesizeformat }})</span>
            </figcaption>
        </figure>
        {% endfor %}
    </div>
    {% endif %}
    {% endwith %}
    <div class="attachments">
        <p class="attachments">{% trans "Attachments:" %}</p>
        <ul class="attachments-list list-unstyled mc-att-list">
        {% for attachment in email.attachments.all %}
            <li class="mc-att-item">
                <a class="mc-att-preview" href="{% url 'hk_message_attachment' mlist_fqdn=mlist.name message_id_hash=email.message_id_hash counter=attachment.counter filename=attachment.name %}"{% if attachment|mc_att_is_inline %} target="_blank" rel="noopener noreferrer"{% endif %} tabindex="-1" aria-hidden="true">
                    {% if attachment|mc_att_is_image %}
                    <img class="mc-att-thumb" src="{% url 'hk_message_attachment' mlist_fqdn=mlist.name message_id_hash=email.message_id_hash counter=attachment.counter filename=attachment.name %}" alt="" loading="lazy" decoding="async">
                    {% else %}
                    <span class="mc-att-icon"><i class="fa {{ attachment|mc_att_icon_class }}"></i><span class="mc-att-badge">{{ attachment|mc_att_badge }}</span></span>
                    {% endif %}
                </a>
                <div class="mc-att-details">
                    <a class="mc-att-name" href="{% url 'hk_message_attachment' mlist_fqdn=mlist.name message_id_hash=email.message_id_hash counter=attachment.counter filename=attachment.name %}"{% if attachment|mc_att_is_inline %} target="_blank" rel="noopener noreferrer"{% endif %}>{{ attachment.name }}</a>
                    <span class="mc-att-meta">({{ attachment.content_type }} &mdash; {{ attachment.size|filesizeformat }})</span>
                    {% if attachment|mc_att_is_inline %}
                    <a class="mc-att-dl" href="{% url 'hk_message_attachment' mlist_fqdn=mlist.name message_id_hash=email.message_id_hash counter=attachment.counter filename=attachment.name %}?download=1" download="{{ attachment.name|escape }}" title="{% trans 'Download' %}"><i class="fa fa-download" aria-hidden="true"></i><span class="visually-hidden">{% trans "Download" %}</span></a>
                    {% endif %}
                </div>
            </li>
        {% endfor %}
        </ul>
    </div>
    {% endif %}'''

    text = replace_once(text, unfolded_pattern, lambda _m: unfolded_replacement, "hyperkitty unfolded attachments")

    folded_pattern = (
        r"            <ul class=\"attachments-list list-unstyled dropdown-menu\">\n"
        r"            \{% for attachment in email\.attachments\.all %\}\n"
        r"                <li>.*?</li>\n"
        r"            \{% endfor %\}\n"
        r"            </ul>"
    )
    folded_replacement = '''            <ul class="attachments-list list-unstyled dropdown-menu mc-att-dropdown">
            {% for attachment in email.attachments.all %}
                <li class="mc-att-dropdown-item">
                    <a class="dropdown-item mc-att-dropdown-link" href="{% url 'hk_message_attachment' mlist_fqdn=mlist.name message_id_hash=email.message_id_hash counter=attachment.counter filename=attachment.name %}"{% if attachment|mc_att_is_inline %} target="_blank" rel="noopener noreferrer"{% endif %} title="{{ attachment.content_type|escape }}, {{ attachment.size|filesizeformat }}">
                        {% if attachment|mc_att_is_image %}
                        <img class="mc-att-thumb mc-att-thumb-sm" src="{% url 'hk_message_attachment' mlist_fqdn=mlist.name message_id_hash=email.message_id_hash counter=attachment.counter filename=attachment.name %}" alt="" loading="lazy" decoding="async">
                        {% else %}
                        <span class="mc-att-icon mc-att-icon-sm" aria-hidden="true"><i class="fa {{ attachment|mc_att_icon_class }}"></i></span>
                        {% endif %}
                        <span class="mc-att-dropdown-name">{{ attachment.name }}</span>
                    </a>
                </li>
            {% endfor %}
            </ul>'''

    text = replace_once(text, folded_pattern, lambda _m: folded_replacement, "hyperkitty folded attachments")

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    shutil.copyfile(
        Path(__file__).resolve().parent / "maynardchess_attachments.py",
        out / "maynardchess_attachments.py",
    )
    shutil.copyfile(
        Path(__file__).resolve().parent / "maynardchess_latest_export.py",
        out / "maynardchess_latest_export.py",
    )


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

    build_summary(postorius, out)
    build_reflow(hyperkitty, out)
    build_attachments(hyperkitty, out)


if __name__ == "__main__":
    main()
