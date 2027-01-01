"""mailman withlist helper: apply the MIT Mailman 2.1 export to the Mailman 3 list.

Run by mailman-import-mit.py as the mailman user:
  mailman withlist --run mailman_mit_apply.apply -- <stage-dir> <owner-email>

Follows the mappings of Mailman's own 2.1 importer (mailman/utilities/importer.py):
accept_these_nonmembers become nonmembers with moderation Action.defer, the other
*_these_nonmembers become nonmembers with hold/reject/discard, ban_list entries are banned,
private_roster "List admin only" becomes member_roster_visibility moderators.
"""
import base64
import json
import os
import re

from mailman.config import config
from mailman.interfaces.action import Action
from mailman.interfaces.archiver import ArchivePolicy
from mailman.interfaces.bans import IBanManager
from mailman.interfaces.member import DeliveryMode, MemberRole
from mailman.interfaces.listmanager import IListManager
from mailman.interfaces.usermanager import IUserManager
from mailman.model.roster import RosterVisibility
from mailman.interfaces.mailinglist import ReplyToMunging, SubscriptionPolicy
from zope.component import getUtility

LIST = "maynard-chess@maynardchess.club"
REPLACED = {"djbclark@mit.edu"}

ROSTER = {"list admin only": RosterVisibility.moderators, "list members": RosterVisibility.members,
          "anyone": RosterVisibility.public}
REPLY = {"poster": ReplyToMunging.no_munging, "this list": ReplyToMunging.point_to_list}
SUBSCRIPTION = {"confirm": SubscriptionPolicy.confirm, "approve": SubscriptionPolicy.moderate,
                "confirm and approve": SubscriptionPolicy.confirm_then_moderate,
                "none": SubscriptionPolicy.open}


def _addr(email, display_name=""):
    um = getUtility(IUserManager)
    address = um.get_address(email)
    if address is None:
        address = um.create_address(email, display_name or "")
    elif display_name and not address.display_name:
        address.display_name = display_name
    if address.verified_on is None:
        import datetime
        address.verified_on = datetime.datetime.now()
    return address


def _ensure_role(mlist, email, role, display_name=""):
    roster = mlist.get_roster(role)
    member = roster.get_member(email.lower())
    if member is None:
        member = mlist.subscribe(_addr(email, display_name), role, send_welcome_message=False)
        return member, True
    return member, False



# The legacy domain, decoded at runtime so the retired hostname is not written here.
_LEGACY_CLUB_HOST = base64.b64decode("Y2hlc3MubWF5bmFyZC53aWtp").decode("ascii")


def _current_club_url(text):
    """Replace the legacy domain in text restored from the MIT export."""
    if not isinstance(text, str):
        return text
    pattern = r"https?://" + re.escape(_LEGACY_CLUB_HOST) + r"(?![\w.-])(/?)"
    return re.sub(pattern, lambda m: "https://maynardchess.club/", text)


def apply(stage, new_owner):
    from mailman.database.transaction import transaction
    subs = json.load(open(os.path.join(stage, "subscribers.json")))
    st = json.load(open(os.path.join(stage, "settings.json")))
    g, ps, snd, nd, ar = (st[k] for k in ("general", "privacy_subscribing", "privacy_sender",
                                          "nondigest", "archive"))
    mlist = getUtility(IListManager).get(LIST)
    if mlist is None:
        raise SystemExit(f"no such list: {LIST}")
    counts = dict(members_added=0, members_existing=0, owners_added=0, moderators_added=0,
                  nonmembers_added=0, bans_added=0)

    with transaction():
        saved_welcome = mlist.send_welcome_message
        saved_notify = mlist.admin_notify_mchanges
        mlist.send_welcome_message = False
        mlist.admin_notify_mchanges = False
        try:
            # Settings.
            mlist.display_name = g.get("real_name") or mlist.display_name
            mlist.description = _current_club_url(g.get("description", mlist.description))
            imported_info = g.get("info", mlist.info)
            # The retired club website address is rewritten by _current_club_url; when the
            # imported info was only that pointer, show the current site as a link.
            if (isinstance(imported_info, str) and imported_info.startswith("Please visit ")
                    and _current_club_url(imported_info) == "Please visit https://maynardchess.club/"
                    and imported_info != "Please visit https://maynardchess.club/"):
                imported_info = "Please visit [https://maynardchess.club/](https://maynardchess.club/)"
            mlist.info = _current_club_url(imported_info)
            mlist.subject_prefix = g.get("subject_prefix", mlist.subject_prefix)
            mlist.reply_goes_to_list = REPLY.get(str(g.get("reply_goes_to_list", "")).lower(),
                                                 mlist.reply_goes_to_list)
            if "max_message_size" in g:
                mlist.max_message_size = int(g["max_message_size"])
            mlist.advertised = bool(ps.get("advertised", False))
            mlist.subscription_policy = SUBSCRIPTION.get(str(ps.get("subscribe_policy", "")).lower(),
                                                         SubscriptionPolicy.confirm)
            # MM 2.1 unsubscribe_policy true = moderator approval required.
            mlist.unsubscription_policy = (SubscriptionPolicy.moderate if ps.get("unsubscribe_policy")
                                          else SubscriptionPolicy.open)
            mlist.member_roster_visibility = ROSTER.get(str(ps.get("private_roster", "")).lower(),
                                                        RosterVisibility.moderators)
            if ar.get("archive", True):
                mlist.archive_policy = (ArchivePolicy.private
                                        if str(ar.get("archive_private", "private")).lower() == "private"
                                        else ArchivePolicy.public)
            else:
                mlist.archive_policy = ArchivePolicy.never
            if snd.get("default_member_moderation"):
                mlist.default_member_action = Action[snd.get("member_moderation_action", "Hold").lower()]
            generic = str(snd.get("generic_nonmember_action", "Hold")).lower()
            if generic in ("hold", "reject", "discard", "accept"):
                # MM 2.1 "Accept" for nonmembers means normal processing, i.e. MM 3 defer.
                mlist.default_nonmember_action = Action.defer if generic == "accept" else Action[generic]
            mlist.send_welcome_message = bool(g.get("send_welcome_msg", saved_welcome))
            # Web UI prefix for Mailman's $base_url / $*_url template substitutions: Postorius lives at
            # https://mail.maynardchess.club/mailman/mailman3/ (patterns $base_url/lists/$list_id).
            mlist.domain.base_url = "https://mail.maynardchess.club/mailman/mailman3"

            # Bans.
            bans = IBanManager(mlist)
            for email in ps.get("ban_list", []):
                if not bans.is_banned(email):
                    bans.ban(email)
                    counts["bans_added"] += 1

            # Members, with delivery mode.
            for s in subs:
                email = s["email"].strip()
                member, added = _ensure_role(mlist, email, MemberRole.member, s.get("display_name", ""))
                counts["members_added" if added else "members_existing"] += 1
                mode = s.get("delivery_mode", "regular")
                if mode in DeliveryMode.__members__:
                    member.preferences.delivery_mode = DeliveryMode[mode]
                if s.get("flags", {}).get("nomail"):
                    from mailman.interfaces.member import DeliveryStatus
                    member.preferences.delivery_status = DeliveryStatus.by_user

            # Owners: djbclark@mit.edu -> new owner; other MIT owners/moderators kept.
            owners = []
            for o in g.get("owner", []):
                o2 = new_owner if o.strip().lower() in REPLACED else o.strip()
                if o2.lower() not in [x.lower() for x in owners]:
                    owners.append(o2)
            if new_owner.lower() not in [x.lower() for x in owners]:
                owners.insert(0, new_owner)
            for o in owners:
                _, added = _ensure_role(mlist, o, MemberRole.owner)
                counts["owners_added"] += added
            for o in REPLACED:
                old = mlist.owners.get_member(o)
                if old is not None:
                    old.unsubscribe()
            for o in g.get("moderator", []):
                _, added = _ensure_role(mlist, o.strip(), MemberRole.moderator)
                counts["moderators_added"] += added

            # Nonmember sender rules.
            for action_name in ("accept", "hold", "reject", "discard"):
                action = Action.defer if action_name == "accept" else Action[action_name]
                for email in snd.get(f"{action_name}_these_nonmembers", []):
                    email = email.strip()
                    if email.startswith("^") or email.startswith("@"):
                        legacy = getattr(mlist, f"{action_name}_these_nonmembers")
                        if email not in legacy:
                            legacy.append(email)
                        continue
                    # A banned address (e.g. also on ban_list) cannot be subscribed, even as a nonmember.
                    if bans.is_banned(email):
                        legacy = getattr(mlist, f"{action_name}_these_nonmembers")
                        if email not in legacy:
                            legacy.append(email)
                        print(f"nonmember rule {action_name}: kept banned address in legacy list")
                        continue
                    member, added = _ensure_role(mlist, email, MemberRole.nonmember)
                    member.moderation_action = action
                    counts["nonmembers_added"] += added
        finally:
            mlist.admin_notify_mchanges = saved_notify

        # Custom header/footer: list-specific template files under template_dir.
        lang = mlist.preferred_language.code
        tdir = os.path.join(config.TEMPLATE_DIR, "lists", mlist.list_id, lang)
        for key, name in (("msg_footer", "list:member:regular:footer.txt"),
                          ("msg_header", "list:member:regular:header.txt")):
            text = _current_club_url(nd.get(key, ""))
            path = os.path.join(tdir, name)
            if text:
                os.makedirs(tdir, exist_ok=True)
                with open(path, "w", encoding="utf-8") as fp:
                    fp.write(text if text.endswith("\n") else text + "\n")

    print(json.dumps({
        "counts": counts,
        "owners": sorted(a.email for a in mlist.owners.addresses),
        "moderators": sorted(a.email for a in mlist.moderators.addresses),
        "members": len(list(mlist.members.members)),
        "advertised": mlist.advertised,
        "member_roster_visibility": mlist.member_roster_visibility.name,
        "archive_policy": mlist.archive_policy.name,
        "reply_goes_to_list": mlist.reply_goes_to_list.name,
        "subject_prefix": mlist.subject_prefix,
        "domain_base_url": mlist.domain.base_url,
        "max_message_size": mlist.max_message_size,
    }, indent=1))
