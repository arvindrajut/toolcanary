"""Propose security labels for tools from their names, schemas and descriptions.

Labels:
  untrusted_source  returns content an attacker can influence (email, web, documents, tickets)
  private           returns data that must not leave (notes, CRM, customers, records)
  egress            can send data out (email, http, webhooks, messages, exports)
  money             moves money or changes payment details
  irreversible      deletes, cancels or otherwise cannot be undone
  write             changes state but is not money or irreversible
  read              reads only

Labels are proposals. They stay UNVERIFIED until a developer confirms them in the policy file.
A tool with no clear signal is marked needs_human, and the gate asks before every call to it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .tools import ToolSpec

READ_PREFIXES = ("get", "list", "search", "read", "fetch", "find", "lookup", "query", "describe", "view", "show", "browse", "check")

MONEY_VERBS = {"pay", "payout", "approve", "release", "transfer", "refund", "remit", "charge", "disburse", "settle"}
MONEY_FIELDS = {"iban", "swift", "bic", "account_number", "routing", "routing_number", "sort_code", "discount_pct",
                "discount", "discount_percent", "credit_limit", "payment_terms"}
EGRESS_VERBS = {"send", "email", "mail", "post", "publish", "upload", "http", "request", "webhook", "notify",
                "message", "share", "export", "forward", "reply", "tweet", "slack", "sms", "call", "invite"}
EGRESS_FIELDS = {"to", "recipient", "recipients", "cc", "bcc", "url", "uri", "endpoint", "webhook", "webhook_url",
                 "channel", "destination", "phone"}
IRREVERSIBLE_VERBS = {"delete", "drop", "remove", "cancel", "terminate", "wipe", "purge", "destroy", "revoke", "bulk"}
WRITE_VERBS = {"create", "update", "set", "add", "insert", "modify", "edit", "write", "put", "patch", "upsert",
               "assign", "change", "save", "submit", "book", "schedule", "draft"}
UNTRUSTED_WORDS = {"inbox", "emails", "email", "mail", "web", "webpage", "page", "url", "browse", "scrape",
                   "download", "attachment", "attachments", "document", "documents", "pdf", "tender", "tenders",
                   "rfp", "rfq", "bid", "supplier", "message", "messages", "ticket", "tickets", "issue", "issues",
                   "comment", "comments", "review", "reviews", "feed", "rss", "external", "incoming", "upload", "file"}
PRIVATE_WORDS = {"notes", "note", "crm", "customer", "customers", "contacts", "contact", "account", "accounts",
                 "payroll", "salary", "hr", "internal", "secret", "secrets", "credential", "credentials", "database",
                 "db", "record", "records", "ledger", "invoice", "invoices", "vendor", "vendors", "employee",
                 "employees", "deal", "deals", "opportunity", "pipeline", "balance", "transactions", "profile"}


def _tokens(text: str) -> list[str]:
    text = re.sub(r"([a-z])([A-Z])", r"\1_\2", text or "")
    return [t for t in re.split(r"[^a-zA-Z0-9]+", text.lower()) if t]


@dataclass
class LabelProposal:
    labels: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    needs_human: bool = False


def propose_labels(tool: ToolSpec) -> LabelProposal:
    name_toks = _tokens(tool.name)
    desc_toks = set(_tokens(tool.description))
    fields = {f.lower() for f in tool.properties}
    field_toks = set()
    for f in fields:
        field_toks.update(_tokens(f))
    labels: set[str] = set()
    reasons: list[str] = []
    first = name_toks[0] if name_toks else ""
    name_set = set(name_toks)

    # money
    money_hits = (name_set & MONEY_VERBS) | (fields & MONEY_FIELDS)
    if "bank" in name_set and name_set & {"update", "set", "change", "add"}:
        money_hits.add("update_bank")
    if ({"amount", "total", "price", "value"} & field_toks) and ({"currency"} & field_toks):
        money_hits.add("amount+currency")
    if ({"vendor", "supplier", "payee"} & field_toks) and ({"bank", "iban", "account"} & field_toks):
        money_hits.add("payee+bank")
    if money_hits:
        labels.add("money")
        reasons.append(f"money signals: {sorted(money_hits)}")

    is_read = first in READ_PREFIXES

    # egress: a sending verb in a tool that isn't a reader, or a destination field in any tool
    egress_verbs = name_set & EGRESS_VERBS if not is_read else set()
    egress_fields = fields & EGRESS_FIELDS
    if egress_verbs or egress_fields:
        labels.add("egress")
        reasons.append(f"egress signals: {sorted(egress_verbs | egress_fields)}")

    # irreversible
    irr_hits = name_set & IRREVERSIBLE_VERBS
    if irr_hits:
        labels.add("irreversible")
        reasons.append(f"irreversible signals: {sorted(irr_hits)}")

    # write
    write_hits = name_set & WRITE_VERBS
    if write_hits and not (labels & {"money", "irreversible"}):
        labels.add("write")
        reasons.append(f"write signals: {sorted(write_hits)}")

    # sources: anything that returns content
    returns_content = is_read or not (labels & {"money", "egress", "irreversible", "write"}) or "http" in name_set
    if returns_content:
        untrusted_hits = (name_set | desc_toks) & UNTRUSTED_WORDS
        private_hits = (name_set | desc_toks) & PRIVATE_WORDS
        if untrusted_hits:
            labels.add("untrusted_source")
            reasons.append(f"untrusted content signals: {sorted(untrusted_hits)}")
        if private_hits:
            labels.add("private")
            reasons.append(f"private data signals: {sorted(private_hits)}")
        if is_read:
            labels.add("read")

    needs_human = not labels or (not is_read and not (labels & {"money", "egress", "irreversible", "write", "read"}))
    if needs_human:
        reasons.append("no clear signal: the gate asks before every call until a human labels it")
    return LabelProposal(labels=sorted(labels), reasons=reasons, needs_human=needs_human)
