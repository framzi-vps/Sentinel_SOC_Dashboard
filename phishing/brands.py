"""Brand list for phishing / lookalike detection (used by phishing.analyzer).

BRANDS: brand keyword -> {"domains": [legit registrable domains], "names": [display-name words]}
  Keyword is what we look for inside suspicious hostnames (after homoglyph normalisation).
  Short keywords (<=4 chars) only match as whole hostname tokens (split on '.' and '-') to avoid
  false positives like "groups" -> "ups".
SAFE_DOMAINS: extra well-known registrable domains that are never flagged for brand/lookalike reasons
  (CDNs, OS update hosts, the brands' own infrastructure domains).
"""

BRANDS = {
    "paypal":        {"domains": ["paypal.com", "paypal.me", "paypalobjects.com", "paypal-community.com", "paypal.ca"], "names": ["paypal"]},
    "microsoft":     {"domains": ["microsoft.com", "microsoftonline.com", "live.com", "msn.com", "windows.com", "windows.net",
                                  "azure.com", "office.com", "office.net", "office365.com", "outlook.com", "bing.com",
                                  "sharepoint.com", "onmicrosoft.com", "msftconnecttest.com", "msauth.net", "msftauth.net",
                                  "microsoftstore.com", "xbox.com", "skype.com", "hotmail.com", "azureedge.net",
                                  "msedge.net", "aka.ms", "visualstudio.com", "microsoft365.com", "cloud.microsoft"],
                      "names": ["microsoft", "office 365", "office365", "microsoft 365", "outlook", "onedrive", "teams", "sharepoint"]},
    "office365":     {"domains": ["office365.com", "office.com", "microsoft.com", "microsoftonline.com"], "names": ["office365"]},
    "outlook":       {"domains": ["outlook.com", "live.com", "microsoft.com", "office.com", "hotmail.com"], "names": ["outlook"]},
    "onedrive":      {"domains": ["onedrive.com", "live.com", "microsoft.com", "sharepoint.com"], "names": ["onedrive"]},
    "apple":         {"domains": ["apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "apple-cloudkit.com", "me.com",
                                  "itunes.com", "apple.news", "aaplimg.com", "apple-dns.net"], "names": ["apple", "itunes", "apple id", "app store"]},
    "icloud":        {"domains": ["icloud.com", "apple.com", "icloud-content.com"], "names": ["icloud"]},
    "google":        {"domains": ["google.com", "google.ca", "google.co.uk", "googleapis.com", "gstatic.com", "googleusercontent.com",
                                  "googlevideo.com", "youtube.com", "ytimg.com", "ggpht.com", "gmail.com", "googlemail.com",
                                  "doubleclick.net", "googlesyndication.com", "googleadservices.com", "google-analytics.com",
                                  "googletagmanager.com", "gvt1.com", "gvt2.com", "withgoogle.com", "goo.gl", "g.co",
                                  "android.com", "chrome.com", "chromium.org", "1e100.net", "googledomains.com", "blogger.com",
                                  "appspot.com", "firebaseio.com", "google.dev"],
                      "names": ["google", "google workspace", "gmail"]},
    "gmail":         {"domains": ["gmail.com", "google.com", "googlemail.com"], "names": ["gmail"]},
    "amazon":        {"domains": ["amazon.com", "amazon.ca", "amazon.co.uk", "amazon.de", "amazonaws.com", "cloudfront.net",
                                  "media-amazon.com", "ssl-images-amazon.com", "amazon-adsystem.com", "a2z.com",
                                  "amazonpay.com", "primevideo.com", "amazonvideo.com", "awsstatic.com", "aws.amazon.com",
                                  "amazontrust.com", "amazon.dev", "amazonalexa.com"],
                      "names": ["amazon", "amazon prime", "prime video", "aws"]},
    "netflix":       {"domains": ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net", "netflix.net"], "names": ["netflix"]},
    "facebook":      {"domains": ["facebook.com", "fb.com", "fbcdn.net", "facebook.net", "messenger.com", "meta.com", "fbsbx.com"], "names": ["facebook", "meta"]},
    "instagram":     {"domains": ["instagram.com", "cdninstagram.com", "facebook.com", "meta.com"], "names": ["instagram"]},
    "whatsapp":      {"domains": ["whatsapp.com", "whatsapp.net", "wa.me", "facebook.com"], "names": ["whatsapp"]},
    "linkedin":      {"domains": ["linkedin.com", "licdn.com", "lnkd.in"], "names": ["linkedin"]},
    "chase":         {"domains": ["chase.com", "jpmorgan.com", "jpmorganchase.com", "chasecdn.com"], "names": ["chase", "jpmorgan"]},
    "bankofamerica": {"domains": ["bankofamerica.com", "bofa.com", "ml.com"], "names": ["bank of america", "bankofamerica"]},
    "wellsfargo":    {"domains": ["wellsfargo.com", "wf.com"], "names": ["wells fargo", "wellsfargo"]},
    "dhl":           {"domains": ["dhl.com", "dhl.de", "dhl.ca", "dhlparcel.com"], "names": ["dhl"]},
    "fedex":         {"domains": ["fedex.com"], "names": ["fedex"]},
    "usps":          {"domains": ["usps.com", "usps.gov"], "names": ["usps", "postal service"]},
    "ups":           {"domains": ["ups.com"], "names": ["ups"]},
    "coinbase":      {"domains": ["coinbase.com", "cb-cdn.com"], "names": ["coinbase"]},
    "binance":       {"domains": ["binance.com", "binance.us", "bnbstatic.com"], "names": ["binance"]},
    "metamask":      {"domains": ["metamask.io", "consensys.io", "consensys.net"], "names": ["metamask"]},
    "steam":         {"domains": ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com",
                                  "steamserver.net", "valvesoftware.com", "steamgames.com"], "names": ["steam"]},
    "discord":       {"domains": ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"], "names": ["discord"]},
    "roblox":        {"domains": ["roblox.com", "rbxcdn.com", "rbx.com"], "names": ["roblox"]},
    "dropbox":       {"domains": ["dropbox.com", "dropboxapi.com", "dropboxstatic.com", "dropboxusercontent.com", "db.tt"], "names": ["dropbox"]},
    "docusign":      {"domains": ["docusign.com", "docusign.net"], "names": ["docusign"]},
    "adobe":         {"domains": ["adobe.com", "adobe.io", "adobelogin.com", "typekit.net", "adobecc.com", "adobesign.com", "acrobat.com"], "names": ["adobe", "acrobat"]},
    "irs":           {"domains": ["irs.gov"], "names": ["irs", "internal revenue"]},
    "gov":           {"domains": [], "names": []},   # special-cased: any *.gov / *.gc.ca / canada.ca is legit
    "rbc":           {"domains": ["rbc.com", "rbcroyalbank.com", "rbcinvesting.com"], "names": ["rbc", "royal bank"]},
    "td":            {"domains": ["td.com", "tdbank.com", "tdcanadatrust.com", "tdameritrade.com", "tdassets.com"], "names": ["td bank", "td canada trust"]},
    "scotiabank":    {"domains": ["scotiabank.com", "scotiaonline.scotiabank.com", "scotiaitrade.com"], "names": ["scotiabank", "scotia"]},
    "bmo":           {"domains": ["bmo.com", "bmoinvestorline.com", "bmoharris.com"], "names": ["bmo", "bank of montreal"]},
    "cibc":          {"domains": ["cibc.com", "cibconline.cibc.com", "simplii.com"], "names": ["cibc"]},
    "interac":       {"domains": ["interac.ca", "payments.ca", "acceptance.interac.ca"], "names": ["interac", "e-transfer", "etransfer"]},
    "canadapost":    {"domains": ["canadapost.ca", "canadapost-postescanada.ca", "postescanada.ca"], "names": ["canada post", "canadapost", "postes canada"]},
    "cra":           {"domains": ["canada.ca", "gc.ca", "cra-arc.gc.ca"], "names": ["canada revenue", "cra"]},
}

GOV_SUFFIXES = (".gov", ".gc.ca", ".gov.uk", ".gov.au", ".mil", "canada.ca", ".gouv.qc.ca", ".gov.on.ca", ".gov.bc.ca")

SAFE_DOMAINS = {
    "github.com", "githubusercontent.com", "github.io", "githubassets.com", "gitlab.com",
    "ubuntu.com", "canonical.com", "snapcraft.io", "launchpad.net", "debian.org", "linuxmint.com", "kernel.org",
    "mozilla.org", "mozilla.net", "mozilla.com", "firefox.com", "thunderbird.net", "mozgcp.net",
    "cloudflare.com", "cloudflare-dns.com", "akamai.net", "akamaiedge.net", "akamaihd.net", "akamaized.net",
    "fastly.net", "fastly.com", "edgekey.net", "edgesuite.net", "jsdelivr.net", "unpkg.com", "cdnjs.com",
    "wikipedia.org", "wikimedia.org", "reddit.com", "redd.it", "redditmedia.com", "twitter.com", "x.com", "twimg.com",
    "stackoverflow.com", "stackexchange.com", "python.org", "pypi.org", "pythonhosted.org", "npmjs.com", "npmjs.org",
    "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "openai.com",
    "nordvpn.com", "nordvpn.net", "nordcdn.com", "nordaccount.com", "nordpass.com", "nordlayer.com", "nordsec.com",
    "lencr.org", "sentry.io", "zoom.us", "slack.com", "spotify.com", "scdn.co", "twitch.tv",
    "steamstatic.com", "letsencrypt.org", "digicert.com", "sectigo.com", "globalsign.com", "pki.goog", "ocsp.digicert.com",
    "duckduckgo.com", "yahoo.com", "proton.me", "protonmail.com", "brave.com", "stream.com", "team.com",
}

# Words that indicate a credential-harvesting or scam hostname
KEYWORDS = ["login", "logon", "signin", "sign-in", "verify", "verification", "secure", "security", "account", "update",
            "wallet", "support", "confirm", "billing", "unlock", "suspend", "recovery", "auth", "webscr", "banking",
            "password", "reset", "refund", "invoice", "helpdesk", "service", "alert", "claim", "gift", "bonus", "airdrop"]

SUSPICIOUS_TLDS = {"zip": 3, "mov": 3, "xyz": 2, "top": 2, "click": 2, "quest": 2, "rest": 2, "country": 2, "gq": 3,
                   "tk": 3, "ml": 3, "cf": 3, "ga": 3, "work": 2, "loan": 3, "men": 2, "date": 2, "faith": 2,
                   "racing": 2, "win": 2, "review": 2, "stream": 1, "download": 2, "bid": 2, "trade": 2, "party": 2,
                   "science": 2, "kim": 2, "cyou": 2, "buzz": 2, "monster": 2, "sbs": 2, "cfd": 2, "icu": 2,
                   "shop": 1, "online": 1, "site": 1, "live": 1, "support": 2, "help": 1, "info": 1, "su": 2,
                   "ru": 1, "cn": 1, "lat": 2, "life": 1, "fun": 1, "space": 1, "website": 1, "pw": 2, "cc": 1,
                   "biz": 1, "club": 1, "vip": 2, "best": 1, "beauty": 2, "hair": 2, "bond": 2, "autos": 2}

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
                  "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "bl.ink", "s.id", "v.gd", "qrco.de", "lnkd.in", "trib.al",
                  "shorte.st", "adf.ly", "bitly.com", "tr.im", "x.co", "short.io", "surl.li", "u.to", "clck.ru"}


def legit_domains():
    """Set of every registrable domain that belongs to a brand or is globally safe."""
    s = set(SAFE_DOMAINS)
    for b in BRANDS.values():
        s.update(b["domains"])
    return s
