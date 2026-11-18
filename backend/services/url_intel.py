"""Reference data and string algorithms for URL analysis.

Kept separate from the analysis flow so the brand catalogue, watchlists and the
homograph/typosquatting primitives can be reviewed, tested and extended on their own.
"""
from __future__ import annotations

import unicodedata
from functools import lru_cache

from publicsuffixlist import PublicSuffixList

# The bundled Public Suffix List (ICANN + private sections) is used offline; no network access.
_PSL_ALL = PublicSuffixList()
_PSL_ICANN = PublicSuffixList(only_icann=True)


@lru_cache(maxsize=4096)
def split_host(host: str) -> tuple[str, str, str]:
    """Return (subdomain_part, registrable_domain, public_suffix) for an ASCII hostname."""
    host = host.lower().strip(".")
    suffix = _PSL_ALL.publicsuffix(host) or host.rsplit(".", 1)[-1]
    registrable = _PSL_ALL.privatesuffix(host) or host
    sub = host[: -len(registrable)].rstrip(".") if host.endswith(registrable) and host != registrable else ""
    return sub, registrable, suffix


def is_private_suffix(host: str) -> bool:
    """True when the effective suffix comes from the PSL *private* section (e.g. github.io, web.app)."""
    host = host.lower().strip(".")
    return (_PSL_ALL.publicsuffix(host) or "") != (_PSL_ICANN.publicsuffix(host) or "")


# ── Brand catalogue ───────────────────────────────────────────────────────────
# brand token -> official registrable domains. ``CC_BRANDS`` lists brands that legitimately
# operate the same label under many ICANN country-code suffixes (google.de, amazon.co.uk ...).
# Registrable domains on shared platforms (PSL private section, e.g. <org>.github.io) are listed
# explicitly only when the organisation account is the brand's own.
BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com", "paypal-community.com"},
    "google": {"google.com", "googleusercontent.com", "gstatic.com", "googleapis.com", "youtube.com",
               "gmail.com", "goo.gl", "g.co", "withgoogle.com", "blogger.com", "googlemail.com",
               "google.github.io"},
    "gmail": {"gmail.com", "google.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com",
                  "office365.com", "sharepoint.com", "onedrive.com", "azure.com", "windows.net",
                  "bing.com", "skype.com", "xbox.com", "msn.com", "microsoft365.com", "azureedge.net",
                  "microsoft.github.io"},
    "office365": {"office365.com", "office.com", "microsoft.com"},
    "outlook": {"outlook.com", "live.com", "office.com", "microsoft.com"},
    "onedrive": {"onedrive.com", "live.com", "microsoft.com", "sharepoint.com"},
    "apple": {"apple.com", "icloud.com", "me.com", "mzstatic.com", "apple.news"},
    "icloud": {"icloud.com", "apple.com"},
    "amazon": {"amazon.com", "amazonaws.com", "amazon.dev", "a2z.com", "media-amazon.com", "amazonpay.com",
               "amazon.jobs", "amazon.science"},
    "facebook": {"facebook.com", "fb.com", "fbcdn.net", "facebook.net", "meta.com", "fb.me", "facebook.github.io"},
    "instagram": {"instagram.com", "cdninstagram.com", "facebook.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "netflix": {"netflix.com", "nflxext.com", "nflximg.net", "nflxvideo.net", "netflix.github.io"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com", "db.tt"},
    "linkedin": {"linkedin.com", "licdn.com", "lnkd.in"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com", "adobelogin.com", "typekit.net", "adobe.io"},
    "chase": {"chase.com", "jpmorganchase.com", "jpmorgan.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "wellsfargo": {"wellsfargo.com", "wf.com"},
    "citibank": {"citibank.com", "citi.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "metamask": {"metamask.io"},
    "steam": {"steampowered.com", "steamcommunity.com", "steamstatic.com"},
    "telegram": {"telegram.org", "t.me", "telegram.me"},
    "github": {"github.com", "github.io", "githubusercontent.com", "github.blog", "github.dev"},
    "sberbank": {"sberbank.ru", "sber.ru", "sberbank.com"},
    "gosuslugi": {"gosuslugi.ru"},
    "kaspi": {"kaspi.kz"},
    "payme": {"payme.uz"},
}
CC_BRANDS = {"google", "amazon", "apple", "microsoft", "dhl", "paypal", "hsbc"}

# Tokens that phishing kits commonly glue to a brand ("paypalsecure", "secure-appleid").
GENERIC_TOKENS = {
    "login", "logon", "signin", "sign", "secure", "security", "account", "accounts", "verify",
    "verification", "support", "help", "online", "service", "services", "update", "billing",
    "auth", "id", "wallet", "app", "web", "mail", "pay", "payment", "client", "customer",
    "portal", "access", "confirm", "recovery", "unlock", "my", "official", "team", "center",
}

URL_SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "v.gd", "bl.ink", "short.io",
    "clck.ru", "qr.ae", "lnkd.in", "trib.al", "soo.gd", "u.to", "shorturl.asia", "tiny.one",
}

# Heuristic watchlist: TLDs that are over-represented in public abuse reporting relative to
# their size. Membership is a weak signal on its own; legitimate sites exist on all of them.
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan", "work", "party", "zip", "mov",
    "icu", "cyou", "buzz", "rest", "monster", "cfd", "sbs", "bond", "lol", "quest", "support",
    "country", "kim", "men", "gdn", "review", "download", "racing", "win", "bid", "stream",
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".jar", ".apk",
    ".hta", ".lnk", ".iso", ".img", ".dll", ".com", ".pif", ".wsf", ".msix", ".appx",
}
DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".png", ".zip", ".rar"}

CREDENTIAL_TERMS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification", "password", "passwd",
    "webscr", "wallet", "auth", "banking", "confirm", "unlock", "recover", "credential", "2fa", "otp",
)
REDIRECT_PARAMS = {"url", "u", "redirect", "redirect_uri", "redirect_url", "redir", "next", "return",
                   "returnurl", "return_to", "continue", "dest", "destination", "target", "goto", "link", "r"}

# ── Homograph primitives ──────────────────────────────────────────────────────
# Subset of Unicode TR39 confusables mapped onto Latin lowercase letters.
CONFUSABLES = str.maketrans({
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "һ": "h", "і": "i", "ї": "i", "ј": "j", "к": "k",
    "ӏ": "l", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x",
    "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ү": "y", "ь": "b", "ɡ": "g", "п": "n",
    # Greek
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "ω": "w", "η": "n", "μ": "u",
    # Latin look-alikes
    "ı": "i", "ł": "l", "ɑ": "a", "ƅ": "b", "ɩ": "i", "ӧ": "o", "ʀ": "r", "ɢ": "g",
})
# Digit/letter substitutions frequently used in typosquats (paypa1, g00gle, micr0soft).
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})


def skeleton(label: str) -> str:
    """Map a (possibly Unicode) label to a Latin 'skeleton' for look-alike comparison."""
    decomposed = unicodedata.normalize("NFKD", label.lower())
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return stripped.translate(CONFUSABLES)


def leet_normalize(token: str) -> str:
    return token.translate(LEET).replace("rn", "m").replace("vv", "w")


# Character-name prefixes that belong to one writing system. Kana marks such as the prolonged
# sound mark "ー" (KATAKANA-HIRAGANA PROLONGED SOUND MARK) and the iteration mark "々"
# (IDEOGRAPHIC ITERATION MARK) are folded into their script so that ordinary Japanese is
# not reported as mixed.
_SCRIPT_PREFIXES = (("CJK ", "HAN"), ("IDEOGRAPHIC ", "HAN"), ("HIRAGANA", "KANA"), ("KATAKANA", "KANA"),
                    ("HALFWIDTH KATAKANA", "KANA"), ("HANGUL", "HANGUL"), ("HALFWIDTH HANGUL", "HANGUL"),
                    ("BOPOMOFO", "BOPOMOFO"))
# Script combinations that are normal inside one label (Unicode TR39 "highly restrictive" sets
# without Latin): Japanese Han + Kana, Korean Han + Hangul, Chinese Han + Bopomofo. Latin mixed
# with any other script stays suspicious, because that is how most homographs are built.
CJK_SCRIPT_SETS = (frozenset({"HAN", "KANA"}), frozenset({"HAN", "HANGUL"}), frozenset({"HAN", "BOPOMOFO"}))


def _script_of(ch: str) -> str:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "UNKNOWN"
    for prefix, script in _SCRIPT_PREFIXES:
        if name.startswith(prefix):
            return script
    return name.split(" ")[0]


def scripts_in(label: str) -> set[str]:
    return {_script_of(ch) for ch in label if ch.isalpha()}


def is_mixed_script(scripts: set[str]) -> bool:
    """True when a label mixes writing systems in a way that ordinary text does not."""
    if len(scripts) <= 1:
        return False
    return not any(scripts <= allowed for allowed in CJK_SCRIPT_SETS)


def osa_distance(a: str, b: str, limit: int = 3) -> int:
    """Optimal-string-alignment (restricted Damerau-Levenshtein) distance, early-exit at ``limit``."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] | None = None
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def is_official(brand: str, registrable: str) -> bool:
    if registrable in BRANDS.get(brand, set()):
        return True
    if brand in CC_BRANDS and "." in registrable:
        label, suffix = registrable.split(".", 1)
        # google.de, amazon.co.uk: the suffix must be an ICANN public suffix ending in a two-letter
        # country code. Private-section suffixes that also end in two letters (github.io, ngrok.io,
        # com.de, blogspot.de) are shared platforms where anyone can pick the label.
        icann_suffix = _PSL_ICANN.publicsuffix(registrable) or ""
        return label == brand and icann_suffix == suffix and len(suffix.rsplit(".", 1)[-1]) == 2
    return False


def official_for_any_brand(registrable: str) -> str | None:
    for brand in BRANDS:
        if is_official(brand, registrable):
            return brand
    return None


def brand_in_token(token: str) -> str | None:
    """Exact brand token, or brand glued to a generic phishing word ('paypalsecure', 'myapple')."""
    if token in BRANDS:
        return token
    for brand in BRANDS:
        if len(brand) < 4 or brand not in token:
            continue
        if token.startswith(brand) and token[len(brand):] in GENERIC_TOKENS:
            return brand
        if token.endswith(brand) and token[: -len(brand)] in GENERIC_TOKENS:
            return brand
    return None


# Ordinary words that are one edit away from a catalogued brand and common in legitimate domain
# names. They are excluded from edit-distance matching only; character substitutions such as
# "icl0ud" are still detected. Add a word here only together with a test.
TYPOSQUAT_EXCLUSIONS = frozenset({
    "cloud",    # icloud minus "i": my-cloud.net, cloud.com
    "finance",  # binance with b -> f: finance-news.com, finance.ua
})


def lookalike_brand(token: str) -> tuple[str, str] | None:
    """Detect a typosquat of a brand: returns (brand, technique) or None."""
    if len(token) < 4 or token in BRANDS:
        return None
    normalized = leet_normalize(token)
    if normalized != token and normalized in BRANDS:
        return normalized, "character substitution"
    if normalized in TYPOSQUAT_EXCLUSIONS:
        return None
    # Short brands collide with ordinary words at distance 1 (steam/stream, apple/apply), so
    # edit-distance matching starts at 6 characters; shorter brands rely on substitution only.
    for brand in BRANDS:
        if len(brand) < 6:
            continue
        allowed = 1 if len(brand) < 9 else 2
        distance = osa_distance(normalized, brand, limit=allowed)
        if 0 < distance <= allowed:
            return brand, f"edit distance {distance}"
    return None
