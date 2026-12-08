"""Conversation hash chain: links every turn to the one before it, per client.

    h_0 = SHA256(client_id | "anchor")            per-client anchor: identical openings
                                                   from different clients never collide
    h_k = SHA256(h_{k-1} | role | message text)   each link depends on the whole history

The gateway stores a link for every message it actually received (user) or delivered
(assistant). Ollama clients resend the full history on every turn, so each request's
history is re-hashed and compared with the stored chain:

    continued    history matches the chain -> same session
    edited       diverges at a user message -> the user edited an earlier message
                 (an Ollama Desktop feature) -> same conversation, branched
    tampered     diverges at an assistant message -> the client altered or invented a
                 model reply (forged-history manipulation) -> flagged High
    unverified   no part of the history is known (chat started before monitoring,
                 database reset, or entirely fabricated history) -> recorded
    new          first message of a conversation
"""

import hashlib
from dataclasses import dataclass, field
from typing import Any, Optional

from shieldguard.storage.database import find_chain_links, store_chain_links

Conversation = list[tuple[str, str]]


def normalize(text: str) -> str:
    return " ".join(text.split())


def _visible_text(message: dict[str, Any]) -> str:
    if message.get("role") not in ("user", "assistant"):
        return ""
    content = message.get("content", "")
    return normalize(content if isinstance(content, str) else str(content))


def visible_conversation(messages: list[dict[str, Any]]) -> Conversation:
    """User/assistant turns with text, as the client resends them (tool plumbing ignored)."""
    return [(message["role"], text) for message in messages if (text := _visible_text(message))]


def visible_indices(messages: list[dict[str, Any]]) -> list[int]:
    """Positions in ``messages`` of the entries ``visible_conversation`` returns."""
    return [index for index, message in enumerate(messages) if _visible_text(message)]


def anchor(client_id: str) -> str:
    return hashlib.sha256(f"{client_id}\x1fanchor".encode("utf-8")).hexdigest()


def extend(previous: str, role: str, text: str) -> str:
    return hashlib.sha256(f"{previous}\x1f{role}\x1f{text}".encode("utf-8")).hexdigest()


def chain_hashes(client_id: str, conversation: Conversation) -> list[str]:
    hashes, current = [], anchor(client_id)
    for role, text in conversation:
        current = extend(current, role, text)
        hashes.append(current)
    return hashes


@dataclass
class ChainResult:
    status: str
    session_id: Optional[str]
    detail: str
    hashes: list[str] = field(default_factory=list)
    # How many leading conversation entries match messages the gateway really
    # received or delivered. Everything after them is unverified.
    verified: int = 0

    @property
    def tampered(self) -> bool:
        return self.status == "tampered"

    @property
    def last_hash(self) -> str:
        return self.hashes[-1] if self.hashes else ""


def check_history(client_id: str, conversation: Conversation, is_continuation: bool) -> ChainResult:
    """Compares a request's resent history with the stored chain for this client.

    ``conversation`` runs through the newest user message. For a new turn the newest
    message is not history yet; for a tool continuation it already is.
    """
    hashes = chain_hashes(client_id, conversation)
    history_length = len(conversation) if is_continuation else len(conversation) - 1
    if history_length <= 0:
        return ChainResult("new", None, "First message of a new conversation.", hashes)

    known = find_chain_links(client_id, hashes[:history_length])
    matched = max((index for index in range(history_length) if hashes[index] in known), default=-1)
    if matched == history_length - 1:
        return ChainResult(
            "continued", known[hashes[matched]], "History matches the chain.", hashes, matched + 1
        )
    if matched >= 0:
        session_id = known[hashes[matched]]
        diverged_role = conversation[matched + 1][0]
        position = matched + 2  # 1-based message number
        if diverged_role == "assistant":
            return ChainResult(
                "tampered",
                session_id,
                f"Conversation history was altered: assistant message #{position} differs "
                "from the reply the model actually produced (possible forged-history manipulation).",
                hashes,
                matched + 1,
            )
        return ChainResult(
            "edited", session_id, f"User edited earlier message #{position}; conversation branched.",
            hashes, matched + 1,
        )
    has_assistant = any(role == "assistant" for role, _ in conversation[:history_length])
    return ChainResult(
        "unverified",
        None,
        "Resent history is unknown to the gateway (conversation predates monitoring, or history "
        "was fabricated)." if has_assistant else "Resent history is unknown to the gateway.",
        hashes,
    )


def record(client_id: str, session_id: str, conversation: Conversation, hashes: list[str]) -> None:
    """Stores the links for every message of this conversation state."""
    store_chain_links(
        client_id,
        session_id,
        [(index, role, hashes[index]) for index, (role, _text) in enumerate(conversation)],
    )


def record_reply(client_id: str, session_id: str, conversation: Conversation, hashes: list[str], reply: str) -> None:
    """Stores the link for the assistant reply the client actually received."""
    text = normalize(reply)
    if not text:
        return
    previous = hashes[-1] if hashes else anchor(client_id)
    store_chain_links(
        client_id, session_id, [(len(conversation), "assistant", extend(previous, "assistant", text))]
    )
