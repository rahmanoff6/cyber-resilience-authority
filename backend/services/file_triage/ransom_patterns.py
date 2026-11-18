"""Ransomware text-indicator rules shared by text triage and embedded-string scanning.

Every pattern uses word boundaries so that, for example, "continue" never matches the
"Conti" family and "/all" in a command line never counts as "encrypt all files".
Prose windows are short and bounded so each match stays under the 300-character
evidence limit and its span points at exactly the matched text.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_I = re.IGNORECASE


@dataclass(frozen=True)
class RuleGroup:
    id: str
    title: str
    severity: str
    category: str
    detail: str
    patterns: tuple[re.Pattern[str], ...]


def _compile(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, _I) for p in patterns)


_FILES = r"(?:files|documents|data|photos|pictures|databases|backups|network|servers?|computers?|systems?)"
_BENIGN_ENCRYPTION_CONTEXT = (r"(?!\s+(?:at\s+rest|in\s+transit|by\s+default|end[- ]to[- ]end|using|with|via|"
                              r"before|when|during|automatically|on\s+(?:disk|the\s+server)|"
                              r"in\s+(?:the\s+|our\s+)?cloud|so\s+(?:that|only)|for\s+(?:your\s+)?(?:security|privacy|protection)))"
                              # product wording: "your files are encrypted and synced / backed up / stored safely"
                              r"(?![\s,]+and\s+(?:synced|synchroni[sz]ed|backed\s+up|stored|kept|protected|safe|secure|"
                              r"uploaded|saved|replicated|private))")

RANSOM_NOTE = RuleGroup(
    "ransom_note", "Ransom-note phrase", "high", "ransom_note",
    "Wording typical of a ransom note announcing that the victim's files were encrypted.",
    _compile(
        rf"\b(?:all\s+(?:of\s+)?)?your\s+(?:important\s+|personal\s+|company(?:'s)?\s+)?{_FILES}\s+"
        rf"(?:(?:have|has)\s+been|are|were|is)\s+(?:now\s+)?(?:encrypted|locked|crypted)\b{_BENIGN_ENCRYPTION_CONTEXT}",
        rf"\bwe\s+(?:have\s+)?(?:encrypted|locked)\s+(?:all\s+(?:of\s+)?)?your\s+{_FILES}\b",
        r"\b(?:to|in\s+order\s+to)\s+(?:decrypt|recover|restore|unlock)\s+(?:all\s+)?(?:of\s+)?your\s+"
        r"(?:files|data|documents)\b[^.\n]{0,80}?\b(?:pay|purchase|buy|decryptor|decryption\s+(?:tool|key|software))\b",
        r"\byour\s+(?:files|data)\s+will\s+be\s+(?:permanently\s+)?(?:lost|deleted|destroyed)\b[^.\n]{0,40}?"
        r"\b(?:if|unless)\s+you\s+(?:do\s+not|don't)\s+pay\b",
    ),
)

RECOVERY_INHIBITION = RuleGroup(
    "recovery_inhibition", "Shadow-copy / backup / boot-recovery deletion command", "high",
    "recovery_inhibition",
    "Command that deletes Volume Shadow Copies or backups, or disables Windows recovery "
    "(MITRE ATT&CK T1490, Inhibit System Recovery).",
    _compile(
        r"\bvssadmin(?:\.exe)?\b[^\n]{0,60}?\bdelete\s+shadows?\b",
        r"\bwmic(?:\.exe)?\b[^\n]{0,40}?\bshadowcopy\b[^\n]{0,40}?\bdelete\b",
        r"\bwbadmin(?:\.exe)?\b[^\n]{0,40}?\bdelete\s+(?:catalog|systemstatebackup|backup)\b",
        r"\bbcdedit(?:\.exe)?\b[^\n]{0,80}?\brecoveryenabled\s+(?:no|off|false|0)\b",
        r"\bbcdedit(?:\.exe)?\b[^\n]{0,80}?\bbootstatuspolicy\s+ignoreallfailures\b",
        r"\b(?:Get-WmiObject|gwmi|Get-CimInstance)\s+Win32_Shadow[Cc]opy\b[^\n]{0,80}?(?:\.Delete\(\)|Remove-CimInstance)",
    ),
)

_PAY = r"(?:\bbitcoins?\b|\bbtc\b|\bmonero\b|\bxmr\b|\bransom\b)"
_DECRYPT = (r"(?:\bdecrypt(?:ion|or|ing|ed)?\b|\b(?:unique|personal)\s+(?:decryption\s+)?key\b|"
            r"\bunlock\s+(?:your\s+)?(?:files|data)\b|\b(?:restore|recover)\s+(?:all\s+)?(?:of\s+)?your\s+(?:files|data)\b)")

PAYMENT_FOR_DECRYPTION = RuleGroup(
    "payment_for_decryption", "Payment demand tied to decryption", "high", "payment_demand",
    "A cryptocurrency or ransom payment is linked to decrypting or restoring files.",
    _compile(rf"{_PAY}[\s\S]{{0,150}}?{_DECRYPT}", rf"{_DECRYPT}[\s\S]{{0,150}}?{_PAY}"),
)

TOR_CONTACT = RuleGroup(
    "tor_contact", "Tor / .onion contact channel", "medium", "tor_contact",
    "Ransom operators commonly direct victims to Tor hidden services for negotiation.",
    _compile(r"\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b", r"\btor\s+browser\b", r"\btorproject\.org\b"),
)

_RANSOM_EXTENSIONS = (
    "locked", "encrypted", "crypted", "crypt", "crpt", "krypt", "vscrypt", "encoder", "cerber", "cerber3",
    "locky", "zepto", "wncry", "wncryt", "wnry", "wcry", "ryk", "ryuk", "lockbit", "conti", "djvu",
    "basta", "akira", "blackcat", "crab", "krab", "gdcb", "phobos", "dharma", "makop", "nefilim", "ragnar",
)
RANSOM_EXTENSION_RE = re.compile(r"\.(?:" + "|".join(_RANSOM_EXTENSIONS) + r")\b(?![.-]\w)", _I)
RANSOM_EXTENSIONS = frozenset("." + ext for ext in _RANSOM_EXTENSIONS)

RANSOM_EXTENSION = RuleGroup(
    "ransomware_extension", "Ransomware-associated file extension", "medium", "ransomware_extension",
    "File extension that ransomware families append to encrypted files.",
    (RANSOM_EXTENSION_RE,),
)

MASS_ENCRYPTION = RuleGroup(
    "mass_encryption", "Mass file encryption described", "medium", "mass_encryption",
    "Describes encryption or renaming of many or all files.",
    _compile(
        r"\b(?:all|every|each|most)\s+(?:of\s+)?(?:your\s+|the\s+)?(?:files|documents|photos|databases|backups|drives|data)\b"
        r"[^.\n]{0,60}?\b(?:encrypted|encrypting|locked|renamed)\b",
        r"\bencrypt(?:s|ed|ing)?\s+(?:all|every|most|multiple|many|thousands\s+of)\s+(?:of\s+)?(?:your\s+|the\s+)?"
        r"(?:files|documents|photos|databases|drives|servers|data)\b",
        r"\b(?:mass|bulk)\s+(?:file\s+)?(?:encryption|renaming)\b",
        r"\b(?:mass|many|multiple|thousands\s+of|hundreds\s+of)\s+(?:files|documents)\b[^.\n]{0,40}?\b(?:encrypt|renam)\w*",
    ),
)

RECOVERY_DESCRIBED = RuleGroup(
    "recovery_inhibition_described", "Shadow-copy deletion described", "medium", "recovery_inhibition",
    "Describes deletion of Volume Shadow Copies (a common ransomware step) without a literal command.",
    _compile(
        r"\b(?:delet|remov|wip|purg)\w*\s+(?:of\s+|all\s+)?(?:the\s+)?(?:volume\s+)?shadow[\s-]?cop(?:y|ies)\b",
        r"\bshadow[\s-]?cop(?:y|ies)\b[^.\n]{0,40}?\b(?:deleted|removed|wiped|purged|deletion)\b",
    ),
)

TAMPER_WARNING = RuleGroup(
    "tamper_warning", "Warning not to rename, decrypt or report", "medium", "tamper_warning",
    "Ransom notes typically warn victims not to modify files, use third-party decryptors or contact authorities.",
    _compile(
        r"\b(?:do\s+not|don't|never)\s+(?:try\s+to\s+|attempt\s+to\s+)?(?:rename|modify|move|edit|change)\s+"
        r"(?:the\s+|any\s+)?(?:encrypted\s+)?(?:files|data|extensions?)\b",
        r"\b(?:do\s+not|don't|never)\s+(?:try\s+to\s+|attempt\s+to\s+)?(?:decrypt|recover|restore)\b[^.\n]{0,60}?"
        r"\b(?:yourself|your\s+own|third[- ]party|software|tools?|programs?)\b",
        r"\b(?:do\s+not|don't)\s+(?:use|run)\s+(?:any\s+)?(?:third[- ]party|free|other)\s+(?:decryption\s+)?"
        r"(?:software|tools?|programs?|decryptors?)\b",
        r"\b(?:do\s+not|don't)\s+(?:contact|call|inform)\s+(?:the\s+)?(?:police|fbi|authorities|law\s+enforcement|"
        r"data\s+recovery\s+compan(?:y|ies))\b",
        r"\b(?:any\s+)?attempts?\s+to\s+(?:decrypt|restore|recover)\b[^.\n]{0,80}?\b(?:permanent|irreversible|damage|destroy)\w*",
    ),
)

DATA_LEAK_THREAT = RuleGroup(
    "data_leak_threat", "Data-theft / leak threat (double extortion)", "medium", "data_leak_threat",
    "Threat to publish or sell stolen data, typical of double-extortion ransomware.",
    _compile(
        r"\bwe\s+(?:have\s+)?(?:downloaded|exfiltrated|stolen|stole|copied|extracted)\s+(?:over\s+|more\s+than\s+)?"
        r"(?:\d+\s*(?:gb|tb|mb)\s+(?:of\s+)?)?(?:your\s+|sensitive\s+|confidential\s+|private\s+|all\s+)?"
        r"(?:data|files|documents|information|databases)\b",
        r"\b(?:will|shall)\s+(?:be\s+)?(?:publish|leak|releas|sell|sold|post|disclos)\w*\b[^.\n]{0,40}?"
        r"\b(?:your|stolen|sensitive|confidential|private|company|customer)\s+(?:\w+\s+){0,2}?(?:data|files|documents|information)\b",
        r"\b(?:data\s+)?leak\s+(?:site|blog|page)\b",
    ),
)

RECOVERY_CONTACT = RuleGroup(
    "recovery_contact", "Contact instruction for decryption or file recovery", "medium", "recovery_contact",
    "Instructs the reader to contact someone in order to decrypt or restore files.",
    _compile(r"\b(?:contact|e-?mail|write\s+to|reach\s+out\s+to)\b[^.\n]{0,80}?"
             r"\b(?:decrypt\w*|(?:restore|recover)\s+(?:all\s+)?(?:of\s+)?your\s+(?:files|data))"),
)

TEXT_RULE_GROUPS: tuple[RuleGroup, ...] = (
    RANSOM_NOTE, RECOVERY_INHIBITION, PAYMENT_FOR_DECRYPTION, TOR_CONTACT, RANSOM_EXTENSION,
    MASS_ENCRYPTION, RECOVERY_DESCRIBED, TAMPER_WARNING, DATA_LEAK_THREAT, RECOVERY_CONTACT,
)

# ── Family names: informational only, never sufficient on their own ────────────
_AMBIGUOUS = r"\s+(?:ransomware|locker|group|gang|affiliates?|operators?)\b"
FAMILY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, _I)) for name, pattern in (
        ("WannaCry", r"\b(?:wanna\s?cry|wanacry|wcry|wanacrypt0r|wannacrypt(?:or)?)\b"),
        ("Petya/NotPetya", r"\b(?:not\s?petya|petya)\b"),
        ("Ryuk", r"\bryuk\b"),
        ("Conti", r"\bconti\b"),
        ("LockBit", r"\block\s?bit(?:\s?[23](?:\.0)?)?\b"),
        ("Locky", r"\blocky\b"),
        ("Cerber", r"\bcerber\b"),
        ("CryptoLocker", r"\bcrypto\s?locker\b"),
        ("REvil/Sodinokibi", r"\b(?:revil|sodinokibi)\b"),
        ("BlackCat/ALPHV", r"\b(?:blackcat|alphv)\b"),
        ("Black Basta", r"\bblack\s?basta\b"),
        ("Clop", r"\bcl[o0]p\b"),
        ("DarkSide", r"\bdarkside\b"),
        ("STOP/Djvu", r"\bdjvu\b"),
        ("Dharma/Phobos", r"\b(?:dharma|phobos)" + _AMBIGUOUS),
        ("Akira", r"\bakira" + _AMBIGUOUS),
        ("Hive", r"\bhive" + _AMBIGUOUS),
        ("Maze", r"\bmaze" + _AMBIGUOUS),
        ("Royal", r"\broyal" + _AMBIGUOUS),
        ("Play", r"\bplay" + _AMBIGUOUS),
        ("Rhysida", r"\brhysida\b"),
        ("BlackMatter", r"\bblack\s?matter\b"),
        ("Babuk", r"\bbabuk\b"),
        ("GandCrab", r"\bgand\s?crab\b"),
    )
)


def find_families(text: str) -> list[tuple[str, re.Match[str]]]:
    """All family names mentioned in ``text`` as (family, first match), ordered by position."""
    hits = [(name, match) for name, pattern in FAMILY_PATTERNS if (match := pattern.search(text))]
    return sorted(hits, key=lambda item: item[1].start())


def first_match(group: RuleGroup, text: str) -> tuple[re.Match[str] | None, int]:
    """Earliest match across the group's patterns plus the total match count (capped)."""
    best: re.Match[str] | None = None
    count = 0
    for pattern in group.patterns:
        for match in pattern.finditer(text):
            count += 1
            if best is None or match.start() < best.start():
                best = match
            if count >= 1000:
                return best, count
    return best, count
