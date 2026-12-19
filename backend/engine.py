"""Adapter for pinned upstream utilities and conservative Community Edition text.

The private upstream checkout remains intact. The public alpha does not distribute
its broker data bundle or use jurisdiction-specific legal assertions in drafts.
"""

import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
from fuck_data_brokers import laws, registry, replies, templates  # noqa: E402,F401

UPSTREAM_REVISION = "26930d3a5a6e4f106cdb40789b8dee218d26d287"


def bundled_brokers():
    """No third-party broker records are cleared for bundled redistribution."""
    return {}


def places():
    # Place remains profile context, but does not select a statutory claim.
    return [{"key": key, "name": name} for key, (name, _) in laws.PLACES.items()]


def _salutation(broker):
    return f"To the privacy contact at {broker['name']},"


def _details(profile):
    lines = [f"Name: {profile['name']}", f"Email: {profile['email']}"]
    for key in ("email2", "city", "region", "country"):
        if profile.get(key):
            lines.append(f"{key.capitalize()}: {profile[key]}")
    return "\n".join(lines)


def draft(profile, broker, ref):
    subject = f"Privacy request from {profile['name']} [{ref}]"
    body = "\n\n".join(
        (
            _salutation(broker),
            f"I am {profile['name']}. I am writing about my own personal information.",
            "Please review whether you hold a record matching the details below. "
            "If you do, please tell me the available ways to request deletion or opt out "
            "of sale or sharing. Please process this request where applicable, or explain "
            "what further step you need from me. Please do not affect anyone who shares my name.",
            "Details provided only to locate my record:\n" + _details(profile),
            "Please reply with the action taken or a reason you cannot complete the request. "
            "Please use these details only to process this request.",
            f"Reference {ref}.\n{profile['name']}",
        )
    )
    return subject, body


def follow_up(profile, broker, request):
    sent = datetime.fromisoformat(request["sent_at"]).date().isoformat()
    return (
        "Re: " + request["subject"],
        "\n\n".join(
            (
                _salutation(broker),
                f"I wrote on {sent} about my own privacy request, reference {request['ref']}.",
                "Please tell me its status, what action you took, or what further step you need from me.",
                profile["name"],
            )
        ),
    )


def classify(text):
    return replies.classify(text[: replies.READ_LIMIT])


def answer(profile, broker, request, kind):
    if kind not in templates.ANSWERS:
        raise ValueError("Unknown reply kind")
    return (
        "Re: " + request["subject"],
        "\n\n".join(
            (
                _salutation(broker),
                f"This concerns my own privacy request, reference {request['ref']}.",
                "I reviewed your response. Please explain the available way to complete my request "
                "and which additional information, if any, is necessary. I can review a working "
                "privacy form or verification method before providing more information.",
                profile["name"],
            )
        ),
    )


def form_draft(profile, broker, ref):
    url = broker.get("rights_url") or broker.get("delete_url") or broker.get("website")
    return (
        f"Manual privacy form [{ref}]",
        f"Review the official contact page yourself: {url}\n\n"
        "Confirm the recipient and disclose only details the form requires. "
        "This application will not submit the form for you.\n\n"
        "Proposed identifying details (review before entering):\n" + _details(profile),
    )
