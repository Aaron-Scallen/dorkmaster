#!/usr/bin/env python3
"""
DorkMaster — Google Dorking Assistant for OSINT Investigations
Generates advanced Google search queries using search operators.
No API keys required. 100% offline query generation.
"""

import webbrowser
import urllib.parse
import os
import sys
from datetime import datetime

# ─── ANSI Colors ───────────────────────────────────────────────────────────────
class C:
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    CYAN    = "\033[36m"
    GREEN   = "\033[32m"
    YELLOW  = "\033[33m"
    RED     = "\033[31m"
    MAGENTA = "\033[35m"
    BLUE    = "\033[34m"
    WHITE   = "\033[97m"
    RESET   = "\033[0m"

def banner():
    print(f"""
{C.CYAN}{C.BOLD}╔══════════════════════════════════════════════════════════════╗
║   ____             _    __  __           _                    ║
║  |  _ \\  ___  _ __| | _|  \\/  | __ _ ___| |_ ___ _ __       ║
║  | | | |/ _ \\| '__| |/ / |\\/| |/ _` / __| __/ _ \\ '__|      ║
║  | |_| | (_) | |  |   <| |  | | (_| \\__ \\ ||  __/ |         ║
║  |____/ \\___/|_|  |_|\\_\\_|  |_|\\__,_|___/\\__\\___|_|         ║
║                                                              ║
║  Google Dorking Assistant for OSINT Investigations            ║
╚══════════════════════════════════════════════════════════════╝{C.RESET}
""")

# ─── Operator Reference ───────────────────────────────────────────────────────
OPERATORS = {
    "site":     "Restrict results to a specific domain (e.g. site:example.com)",
    "inurl":    "Find pages with a word in the URL (e.g. inurl:admin)",
    "intitle":  "Find pages with a word in the title (e.g. intitle:login)",
    "intext":   "Find pages with a word in the body text",
    "filetype": "Find specific file types (e.g. filetype:pdf)",
    "ext":      "Find files by extension (e.g. ext:sql)",
    "cache":    "View Google's cached version of a page",
    "related":  "Find sites related to a given URL",
    "link":     "Find pages linking to a URL",
    "info":     "Get info Google has about a URL",
    "before":   "Results before a date (YYYY-MM-DD)",
    "after":    "Results after a date (YYYY-MM-DD)",
    "\"...\"":  "Exact-match phrase search",
    "-":        "Exclude a term (e.g. -pinterest)",
    "OR":       "Match either term",
    "*":        "Wildcard / fill-in-the-blank",
}

# ─── Template Library ──────────────────────────────────────────────────────────
TEMPLATES = {
    "Document Discovery": [
        {
            "name": "Exposed PDFs on a domain",
            "query": 'site:{domain} filetype:pdf',
            "vars": ["domain"],
            "desc": "Find all indexed PDF files on a target domain.",
        },
        {
            "name": "Spreadsheets on a domain",
            "query": 'site:{domain} (filetype:xlsx OR filetype:csv OR filetype:xls)',
            "vars": ["domain"],
            "desc": "Find exposed spreadsheet files.",
        },
        {
            "name": "Presentations on a domain",
            "query": 'site:{domain} (filetype:pptx OR filetype:ppt)',
            "vars": ["domain"],
            "desc": "Find indexed slide decks.",
        },
        {
            "name": "Word documents on a domain",
            "query": 'site:{domain} (filetype:doc OR filetype:docx)',
            "vars": ["domain"],
            "desc": "Find exposed Word documents.",
        },
        {
            "name": "Search for a keyword in documents",
            "query": 'site:{domain} filetype:{filetype} "{keyword}"',
            "vars": ["domain", "filetype", "keyword"],
            "desc": "Find documents containing a specific keyword.",
        },
    ],
    "Directory Listings": [
        {
            "name": "Open directory indexes",
            "query": 'site:{domain} intitle:"index of /"',
            "vars": ["domain"],
            "desc": "Find web servers with open directory browsing.",
        },
        {
            "name": "Parent directory listings",
            "query": 'site:{domain} intitle:"index of" "parent directory"',
            "vars": ["domain"],
            "desc": "Find directory listings showing parent folders.",
        },
        {
            "name": "Open FTP servers (general)",
            "query": 'intitle:"index of" inurl:ftp "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find FTP directory listings related to a keyword.",
        },
    ],
    "Login & Admin Pages": [
        {
            "name": "Admin login pages",
            "query": 'site:{domain} (inurl:admin OR inurl:login OR inurl:signin)',
            "vars": ["domain"],
            "desc": "Find admin and login portals on a domain.",
        },
        {
            "name": "Control panels",
            "query": 'site:{domain} (intitle:"control panel" OR intitle:"dashboard" OR intitle:"admin")',
            "vars": ["domain"],
            "desc": "Find control panels and dashboards.",
        },
        {
            "name": "WordPress admin pages",
            "query": 'site:{domain} inurl:wp-admin OR inurl:wp-login',
            "vars": ["domain"],
            "desc": "Find WordPress login/admin pages.",
        },
    ],
    "People & Email Discovery": [
        {
            "name": "Email addresses on a domain",
            "query": 'site:{domain} intext:"@{domain}"',
            "vars": ["domain"],
            "desc": "Find email addresses published on a domain.",
        },
        {
            "name": "Staff / team pages",
            "query": 'site:{domain} (intitle:"our team" OR intitle:"staff" OR intitle:"about us" OR intitle:"people")',
            "vars": ["domain"],
            "desc": "Find team/staff listing pages.",
        },
        {
            "name": "Person search across platforms",
            "query": '"{full_name}" (site:linkedin.com OR site:twitter.com OR site:facebook.com OR site:github.com)',
            "vars": ["full_name"],
            "desc": "Search for a person's profiles across major platforms.",
        },
        {
            "name": "Person + keyword search",
            "query": '"{full_name}" "{keyword}"',
            "vars": ["full_name", "keyword"],
            "desc": "Search for a person in connection with a specific topic.",
        },
        {
            "name": "Resume / CV search",
            "query": '"{full_name}" (filetype:pdf OR filetype:doc) (resume OR CV OR "curriculum vitae")',
            "vars": ["full_name"],
            "desc": "Find publicly indexed resumes or CVs for a person.",
        },
    ],
    "Technology Fingerprinting": [
        {
            "name": "Identify CMS / tech stack",
            "query": 'site:{domain} (inurl:wp-content OR inurl:joomla OR inurl:drupal OR "powered by")',
            "vars": ["domain"],
            "desc": "Detect what CMS or framework a site uses.",
        },
        {
            "name": "API documentation",
            "query": 'site:{domain} (inurl:api OR intitle:"API" OR inurl:swagger OR inurl:docs)',
            "vars": ["domain"],
            "desc": "Find API docs and endpoints.",
        },
        {
            "name": "GitHub repos for an org",
            "query": 'site:github.com "{org_name}"',
            "vars": ["org_name"],
            "desc": "Find GitHub repositories related to an organization.",
        },
    ],
    "Sensitive Exposure Checks": [
        {
            "name": "Exposed configuration files",
            "query": 'site:{domain} (ext:env OR ext:ini OR ext:conf OR ext:cfg OR ext:yaml OR ext:yml)',
            "vars": ["domain"],
            "desc": "Find potentially exposed config files.",
        },
        {
            "name": "Exposed log files",
            "query": 'site:{domain} (ext:log OR filetype:log)',
            "vars": ["domain"],
            "desc": "Find publicly accessible log files.",
        },
        {
            "name": "Exposed database files",
            "query": 'site:{domain} (ext:sql OR ext:db OR ext:sqlite OR ext:mdb)',
            "vars": ["domain"],
            "desc": "Find exposed database files or dumps.",
        },
        {
            "name": "Backup files",
            "query": 'site:{domain} (ext:bak OR ext:backup OR ext:old OR ext:tmp)',
            "vars": ["domain"],
            "desc": "Find backup or temp files left on a server.",
        },
        {
            "name": "Error messages revealing info",
            "query": 'site:{domain} (intext:"sql syntax" OR intext:"mysql_fetch" OR intext:"Warning:" OR intext:"Fatal error")',
            "vars": ["domain"],
            "desc": "Find pages leaking error messages.",
        },
    ],
    "Social Media & Forums": [
        {
            "name": "Reddit mentions",
            "query": 'site:reddit.com "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find Reddit posts mentioning a keyword.",
        },
        {
            "name": "Reddit user profile",
            "query": 'site:reddit.com/user "{username}"',
            "vars": ["username"],
            "desc": "Find a specific Reddit user's profile and posts.",
        },
        {
            "name": "Reddit subreddit search",
            "query": 'site:reddit.com/r/{subreddit} "{keyword}"',
            "vars": ["subreddit", "keyword"],
            "desc": "Search within a specific subreddit.",
        },
        {
            "name": "LinkedIn profiles by company",
            "query": 'site:linkedin.com/in "{company_name}"',
            "vars": ["company_name"],
            "desc": "Find LinkedIn profiles associated with a company.",
        },
        {
            "name": "LinkedIn profiles by job title",
            "query": 'site:linkedin.com/in "{job_title}" "{location}"',
            "vars": ["job_title", "location"],
            "desc": "Find LinkedIn profiles by job title and location.",
        },
        {
            "name": "LinkedIn company page",
            "query": 'site:linkedin.com/company "{company_name}"',
            "vars": ["company_name"],
            "desc": "Find a company's LinkedIn page and details.",
        },
        {
            "name": "Twitter/X mentions",
            "query": '(site:x.com OR site:twitter.com) "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find tweets mentioning a keyword.",
        },
        {
            "name": "Twitter/X profile search",
            "query": '(site:x.com OR site:twitter.com) inurl:/{username}',
            "vars": ["username"],
            "desc": "Find a specific Twitter/X user profile.",
        },
        {
            "name": "Instagram profile search",
            "query": 'site:instagram.com "{username}"',
            "vars": ["username"],
            "desc": "Find an Instagram profile by username or name.",
        },
        {
            "name": "Instagram posts by keyword",
            "query": 'site:instagram.com/p "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find indexed Instagram posts containing a keyword.",
        },
        {
            "name": "Facebook profile search",
            "query": 'site:facebook.com "{full_name}"',
            "vars": ["full_name"],
            "desc": "Find Facebook profiles matching a name.",
        },
        {
            "name": "Facebook pages / groups",
            "query": '(site:facebook.com/pages OR site:facebook.com/groups) "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find Facebook pages or groups about a topic.",
        },
        {
            "name": "TikTok profile search",
            "query": 'site:tiktok.com/@{username}',
            "vars": ["username"],
            "desc": "Find a TikTok user's profile page.",
        },
        {
            "name": "TikTok videos by keyword",
            "query": 'site:tiktok.com "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find indexed TikTok videos mentioning a keyword.",
        },
        {
            "name": "YouTube channel search",
            "query": 'site:youtube.com/channel OR site:youtube.com/@{username}',
            "vars": ["username"],
            "desc": "Find a YouTube channel by username or handle.",
        },
        {
            "name": "YouTube videos by keyword",
            "query": 'site:youtube.com "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find YouTube videos mentioning a keyword.",
        },
        {
            "name": "Mastodon / fediverse profiles",
            "query": '(site:mastodon.social OR site:infosec.exchange OR site:fosstodon.org) "{keyword}"',
            "vars": ["keyword"],
            "desc": "Search major Mastodon instances for a keyword or username.",
        },
        {
            "name": "Bluesky profiles",
            "query": 'site:bsky.app "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find Bluesky profiles or posts mentioning a keyword.",
        },
        {
            "name": "Telegram public channels",
            "query": 'site:t.me "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find public Telegram channels related to a keyword.",
        },
        {
            "name": "Discord server mentions",
            "query": '(site:discord.com OR site:discord.gg) "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find public Discord server invites or mentions.",
        },
        {
            "name": "Pinterest boards / pins",
            "query": 'site:pinterest.com "{keyword}"',
            "vars": ["keyword"],
            "desc": "Find Pinterest boards and pins about a topic.",
        },
        {
            "name": "Pastebin / paste sites",
            "query": '(site:pastebin.com OR site:paste.ee OR site:ghostbin.com) "{keyword}"',
            "vars": ["keyword"],
            "desc": "Search paste sites for a keyword (useful for leaked data discovery).",
        },
        {
            "name": "Forum discussions",
            "query": '(site:reddit.com OR site:quora.com OR site:stackexchange.com) "{keyword}"',
            "vars": ["keyword"],
            "desc": "Search across major forums for a topic.",
        },
        {
            "name": "Person across all major social platforms",
            "query": '"{full_name}" (site:linkedin.com OR site:x.com OR site:twitter.com OR site:facebook.com OR site:instagram.com OR site:tiktok.com OR site:github.com)',
            "vars": ["full_name"],
            "desc": "Search for a person's presence across all major social platforms.",
        },
        {
            "name": "Username across platforms",
            "query": '"{username}" (site:github.com OR site:reddit.com OR site:x.com OR site:instagram.com OR site:tiktok.com OR site:linkedin.com OR site:youtube.com)',
            "vars": ["username"],
            "desc": "Hunt for a specific username across multiple platforms.",
        },
    ],
    "News & Public Records": [
        {
            "name": "News articles about a topic",
            "query": '(site:reuters.com OR site:apnews.com OR site:bbc.com) "{keyword}"',
            "vars": ["keyword"],
            "desc": "Search major news outlets for a topic.",
        },
        {
            "name": "Press releases",
            "query": '"{org_name}" ("press release" OR "news release" OR "media advisory")',
            "vars": ["org_name"],
            "desc": "Find press releases from an organization.",
        },
        {
            "name": "Court / legal documents",
            "query": '"{keyword}" (site:courtlistener.com OR site:law.justia.com OR filetype:pdf "court" OR "case no")',
            "vars": ["keyword"],
            "desc": "Search for legal filings and court records.",
        },
        {
            "name": "SEC filings",
            "query": 'site:sec.gov "{company_name}"',
            "vars": ["company_name"],
            "desc": "Find SEC filings for a company.",
        },
    ],
}

# ─── Session History ───────────────────────────────────────────────────────────
query_history: list[dict] = []


def add_to_history(query: str, source: str):
    query_history.append({
        "query": query,
        "source": source,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })


SEARCH_ENGINES = {
    "g": ("Google",     "https://www.google.com/search?q={}"),
    "n": ("Bing",       "https://www.bing.com/search?q={}"),
    "d": ("DuckDuckGo", "https://duckduckgo.com/?q={}"),
}


def open_in_browser(query: str, engine_key: str = "g"):
    """Open a query in the browser using the chosen search engine."""
    name, url_tmpl = SEARCH_ENGINES[engine_key]
    url = url_tmpl.format(urllib.parse.quote_plus(query))
    print(f"\n{C.DIM}  Opening ({name}): {url}{C.RESET}")
    webbrowser.open(url)


def pick_engine() -> str:
    """Prompt the user to choose a search engine; returns the key."""
    print(f"\n  {C.CYAN}[G]{C.RESET} Google   {C.CYAN}[N]{C.RESET} Bing   {C.CYAN}[D]{C.RESET} DuckDuckGo")
    while True:
        key = input(f"  {C.YELLOW}Engine>{C.RESET} ").strip().lower()
        if key in SEARCH_ENGINES:
            return key
        print(f"  {C.RED}Choose G, N, or D.{C.RESET}")


def copy_to_clipboard(text: str) -> bool:
    """Attempt to copy text to clipboard. Returns True on success."""
    try:
        import subprocess
        # Try xclip (Linux)
        process = subprocess.Popen(['xclip', '-selection', 'clipboard'],
                                   stdin=subprocess.PIPE)
        process.communicate(text.encode())
        return process.returncode == 0
    except FileNotFoundError:
        pass
    try:
        import subprocess
        # Try xsel (Linux)
        process = subprocess.Popen(['xsel', '--clipboard', '--input'],
                                   stdin=subprocess.PIPE)
        process.communicate(text.encode())
        return process.returncode == 0
    except FileNotFoundError:
        pass
    try:
        import subprocess
        # Try pbcopy (macOS)
        process = subprocess.Popen(['pbcopy'], stdin=subprocess.PIPE)
        process.communicate(text.encode())
        return process.returncode == 0
    except FileNotFoundError:
        pass
    return False


def query_actions(query: str, source: str):
    """Present actions for a generated query."""
    add_to_history(query, source)
    print(f"\n{C.GREEN}{C.BOLD}  Generated Query:{C.RESET}")
    print(f"  {C.WHITE}{C.BOLD}{query}{C.RESET}\n")

    while True:
        print(f"  {C.CYAN}[G]{C.RESET} Google   "
              f"{C.CYAN}[N]{C.RESET} Bing   "
              f"{C.CYAN}[D]{C.RESET} DuckDuckGo   "
              f"{C.CYAN}[C]{C.RESET} Copy   "
              f"{C.CYAN}[S]{C.RESET} Save   "
              f"{C.CYAN}[B]{C.RESET} Back")
        choice = input(f"  {C.YELLOW}>{C.RESET} ").strip().lower()

        if choice in SEARCH_ENGINES:
            open_in_browser(query, choice)
        elif choice == "c":
            if copy_to_clipboard(query):
                print(f"  {C.GREEN}✓ Copied to clipboard.{C.RESET}")
            else:
                print(f"  {C.YELLOW}⚠ Clipboard not available. Here's the query to copy manually:{C.RESET}")
                print(f"  {query}")
        elif choice == "s":
            save_query(query)
        elif choice == "b":
            break
        else:
            print(f"  {C.RED}Invalid choice.{C.RESET}")


def save_query(query: str, filepath: str | None = None):
    """Save a single query to file."""
    if not filepath:
        filepath = input(f"  {C.YELLOW}Filename (default: dorkmaster_queries.txt): {C.RESET}").strip()
        if not filepath:
            filepath = "dorkmaster_queries.txt"

    with open(filepath, "a") as f:
        f.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {query}\n")
    print(f"  {C.GREEN}✓ Saved to {filepath}{C.RESET}")


# ─── 1. Interactive Query Builder ──────────────────────────────────────────────

def query_builder():
    """Step-by-step interactive query builder."""
    print(f"\n{C.CYAN}{C.BOLD}  ── Interactive Query Builder ──{C.RESET}")
    print(f"  {C.DIM}Build a custom dork query step by step.{C.RESET}")
    print(f"  {C.DIM}Press Enter to skip any step. Type 'done' to finish early.{C.RESET}\n")

    parts: list[str] = []

    # Step 1: Target domain
    val = input(f"  {C.YELLOW}Target domain{C.RESET} (e.g. example.com): ").strip()
    if val.lower() == "done":
        return
    if val:
        parts.append(f"site:{val}")

    # Step 2: Keywords
    val = input(f"  {C.YELLOW}Keywords / phrase{C.RESET} (use quotes for exact match): ").strip()
    if val.lower() == "done" and parts:
        query_actions(" ".join(parts), "Builder")
        return
    if val:
        parts.append(val)

    # Step 3: File type
    val = input(f"  {C.YELLOW}File type{C.RESET} (e.g. pdf, docx, xlsx, sql, csv): ").strip()
    if val.lower() == "done" and parts:
        query_actions(" ".join(parts), "Builder")
        return
    if val:
        types = [t.strip() for t in val.split(",")]
        if len(types) == 1:
            parts.append(f"filetype:{types[0]}")
        else:
            ft = " OR ".join(f"filetype:{t}" for t in types)
            parts.append(f"({ft})")

    # Step 4: Intitle
    val = input(f"  {C.YELLOW}Word in page title{C.RESET} (intitle:): ").strip()
    if val.lower() == "done" and parts:
        query_actions(" ".join(parts), "Builder")
        return
    if val:
        parts.append(f'intitle:"{val}"')

    # Step 5: Inurl
    val = input(f"  {C.YELLOW}Word in URL{C.RESET} (inurl:): ").strip()
    if val.lower() == "done" and parts:
        query_actions(" ".join(parts), "Builder")
        return
    if val:
        parts.append(f"inurl:{val}")

    # Step 6: Intext
    val = input(f"  {C.YELLOW}Word in page body{C.RESET} (intext:): ").strip()
    if val.lower() == "done" and parts:
        query_actions(" ".join(parts), "Builder")
        return
    if val:
        parts.append(f'intext:"{val}"')

    # Step 7: Exclude terms
    val = input(f"  {C.YELLOW}Exclude terms{C.RESET} (comma-separated, e.g. pinterest,youtube): ").strip()
    if val.lower() == "done" and parts:
        query_actions(" ".join(parts), "Builder")
        return
    if val:
        for term in val.split(","):
            parts.append(f"-{term.strip()}")

    # Step 8: Date range
    val = input(f"  {C.YELLOW}After date{C.RESET} (YYYY-MM-DD, optional): ").strip()
    if val.lower() == "done" and parts:
        query_actions(" ".join(parts), "Builder")
        return
    if val:
        parts.append(f"after:{val}")

    val = input(f"  {C.YELLOW}Before date{C.RESET} (YYYY-MM-DD, optional): ").strip()
    if val.lower() == "done" and parts:
        query_actions(" ".join(parts), "Builder")
        return
    if val:
        parts.append(f"before:{val}")

    if not parts:
        print(f"\n  {C.RED}No operators added. Query is empty.{C.RESET}")
        return

    query = " ".join(parts)
    query_actions(query, "Builder")


# ─── 2. Template Browser ──────────────────────────────────────────────────────

def template_browser():
    """Browse and use pre-built dork templates."""
    while True:
        print(f"\n{C.CYAN}{C.BOLD}  ── Template Library ──{C.RESET}\n")

        categories = list(TEMPLATES.keys())
        for i, cat in enumerate(categories, 1):
            count = len(TEMPLATES[cat])
            print(f"  {C.CYAN}[{i}]{C.RESET} {cat} {C.DIM}({count} templates){C.RESET}")
        print(f"  {C.CYAN}[B]{C.RESET} Back to main menu")

        choice = input(f"\n  {C.YELLOW}>{C.RESET} ").strip().lower()
        if choice == "b":
            return

        try:
            idx = int(choice) - 1
            if 0 <= idx < len(categories):
                browse_category(categories[idx])
            else:
                print(f"  {C.RED}Invalid choice.{C.RESET}")
        except ValueError:
            print(f"  {C.RED}Invalid choice.{C.RESET}")


def browse_category(category: str):
    """Show templates within a category."""
    templates = TEMPLATES[category]
    while True:
        print(f"\n{C.CYAN}{C.BOLD}  ── {category} ──{C.RESET}\n")

        for i, tmpl in enumerate(templates, 1):
            print(f"  {C.CYAN}[{i}]{C.RESET} {tmpl['name']}")
            print(f"      {C.DIM}{tmpl['desc']}{C.RESET}")
            print(f"      {C.DIM}Pattern: {tmpl['query']}{C.RESET}\n")
        print(f"  {C.CYAN}[B]{C.RESET} Back")

        choice = input(f"  {C.YELLOW}>{C.RESET} ").strip().lower()
        if choice == "b":
            return

        try:
            idx = int(choice) - 1
            if 0 <= idx < len(templates):
                use_template(templates[idx])
            else:
                print(f"  {C.RED}Invalid choice.{C.RESET}")
        except ValueError:
            print(f"  {C.RED}Invalid choice.{C.RESET}")


def use_template(template: dict):
    """Fill in a template's variables and generate the query."""
    print(f"\n{C.CYAN}{C.BOLD}  ── {template['name']} ──{C.RESET}")
    print(f"  {C.DIM}{template['desc']}{C.RESET}")
    print(f"  {C.DIM}Pattern: {template['query']}{C.RESET}\n")

    values = {}
    for var in template["vars"]:
        label = var.replace("_", " ").title()
        val = input(f"  {C.YELLOW}{label}{C.RESET}: ").strip()
        if not val:
            print(f"  {C.RED}Skipped — can't generate query without {label}.{C.RESET}")
            return
        values[var] = val

    query = template["query"].format(**values)
    query_actions(query, f"Template: {template['name']}")


# ─── 3. Quick Domain Scan ─────────────────────────────────────────────────────

def quick_domain_scan():
    """Generate a batch of useful dork queries for a single domain."""
    print(f"\n{C.CYAN}{C.BOLD}  ── Quick Domain Scan ──{C.RESET}")
    print(f"  {C.DIM}Generate a batch of dork queries targeting one domain.{C.RESET}\n")

    domain = input(f"  {C.YELLOW}Target domain{C.RESET} (e.g. example.com): ").strip()
    if not domain:
        print(f"  {C.RED}No domain provided.{C.RESET}")
        return

    scans = [
        ("PDF files",             f'site:{domain} filetype:pdf'),
        ("Spreadsheets",          f'site:{domain} (filetype:xlsx OR filetype:csv)'),
        ("Open directories",      f'site:{domain} intitle:"index of /"'),
        ("Login/admin pages",     f'site:{domain} (inurl:admin OR inurl:login)'),
        ("Email addresses",       f'site:{domain} intext:"@{domain}"'),
        ("Config files",          f'site:{domain} (ext:env OR ext:yml OR ext:conf OR ext:ini)'),
        ("Log files",             f'site:{domain} (ext:log OR filetype:log)'),
        ("Error messages",        f'site:{domain} (intext:"sql syntax" OR intext:"Fatal error" OR intext:"Warning:")'),
        ("API / docs endpoints",  f'site:{domain} (inurl:api OR inurl:docs OR inurl:swagger)'),
        ("Subdomains",            f'site:*.{domain} -www'),
    ]

    print(f"\n{C.GREEN}{C.BOLD}  Scan results for {domain}:{C.RESET}\n")
    for i, (name, query) in enumerate(scans, 1):
        print(f"  {C.CYAN}[{i:>2}]{C.RESET} {name}")
        print(f"       {C.WHITE}{query}{C.RESET}\n")

    for _, query in scans:
        add_to_history(query, f"Domain Scan: {domain}")

    while True:
        print(f"  {C.CYAN}[#]{C.RESET}  Open a specific query by number")
        print(f"  {C.CYAN}[A]{C.RESET}  Open ALL in browser (tabs)")
        print(f"  {C.CYAN}[S]{C.RESET}  Save all to file")
        print(f"  {C.CYAN}[B]{C.RESET}  Back")

        choice = input(f"\n  {C.YELLOW}>{C.RESET} ").strip().lower()
        if choice == "b":
            return
        elif choice == "a":
            engine = pick_engine()
            for _, query in scans:
                open_in_browser(query, engine)
            print(f"  {C.GREEN}✓ Opened {len(scans)} queries in browser.{C.RESET}")
        elif choice == "s":
            filepath = input(f"  {C.YELLOW}Filename (default: scan_{domain}.txt): {C.RESET}").strip()
            if not filepath:
                filepath = f"scan_{domain.replace('.', '_')}.txt"
            with open(filepath, "w") as f:
                f.write(f"DorkMaster Domain Scan: {domain}\n")
                f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write("=" * 60 + "\n\n")
                for name, query in scans:
                    f.write(f"{name}\n{query}\n\n")
            print(f"  {C.GREEN}✓ Saved to {filepath}{C.RESET}")
        else:
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(scans):
                    name, query = scans[idx]
                    query_actions(query, f"Domain Scan: {name}")
                else:
                    print(f"  {C.RED}Invalid number.{C.RESET}")
            except ValueError:
                print(f"  {C.RED}Invalid choice.{C.RESET}")


# ─── 4. Operator Reference ────────────────────────────────────────────────────

def operator_reference():
    """Display a reference card for Google search operators."""
    print(f"\n{C.CYAN}{C.BOLD}  ── Google Search Operator Reference ──{C.RESET}\n")

    for op, desc in OPERATORS.items():
        print(f"  {C.GREEN}{op:<12}{C.RESET} {desc}")

    print(f"\n  {C.DIM}Combine operators to build powerful queries.{C.RESET}")
    print(f"  {C.DIM}Example: site:example.com filetype:pdf intitle:\"confidential\" -draft{C.RESET}")
    input(f"\n  {C.YELLOW}Press Enter to go back...{C.RESET}")


# ─── 5. History ───────────────────────────────────────────────────────────────

def show_history():
    """Show query history from this session."""
    if not query_history:
        print(f"\n  {C.DIM}No queries generated yet this session.{C.RESET}")
        input(f"  {C.YELLOW}Press Enter to go back...{C.RESET}")
        return

    while True:
        print(f"\n{C.CYAN}{C.BOLD}  ── Session History ({len(query_history)} queries) ──{C.RESET}\n")

        for i, entry in enumerate(query_history, 1):
            print(f"  {C.CYAN}[{i:>2}]{C.RESET} {C.DIM}{entry['timestamp']}{C.RESET}  {C.DIM}({entry['source']}){C.RESET}")
            print(f"       {C.WHITE}{entry['query']}{C.RESET}\n")

        print(f"  {C.CYAN}[#]{C.RESET}  Select a query by number")
        print(f"  {C.CYAN}[S]{C.RESET}  Save all to file")
        print(f"  {C.CYAN}[X]{C.RESET}  Clear history")
        print(f"  {C.CYAN}[B]{C.RESET}  Back")

        choice = input(f"\n  {C.YELLOW}>{C.RESET} ").strip().lower()
        if choice == "b":
            return
        elif choice == "x":
            query_history.clear()
            print(f"  {C.GREEN}✓ History cleared.{C.RESET}")
            return
        elif choice == "s":
            filepath = input(f"  {C.YELLOW}Filename (default: dorkmaster_history.txt): {C.RESET}").strip()
            if not filepath:
                filepath = "dorkmaster_history.txt"
            with open(filepath, "w") as f:
                f.write(f"DorkMaster Session History\n")
                f.write(f"Exported: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write("=" * 60 + "\n\n")
                for entry in query_history:
                    f.write(f"[{entry['timestamp']}] ({entry['source']})\n")
                    f.write(f"{entry['query']}\n\n")
            print(f"  {C.GREEN}✓ Saved {len(query_history)} queries to {filepath}{C.RESET}")
        else:
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(query_history):
                    query_actions(query_history[idx]["query"], "History Replay")
                else:
                    print(f"  {C.RED}Invalid number.{C.RESET}")
            except ValueError:
                print(f"  {C.RED}Invalid choice.{C.RESET}")


# ─── 6. Combo Builder ─────────────────────────────────────────────────────────

def combo_builder():
    """Freeform query editor — type raw dork syntax with live preview."""
    print(f"\n{C.CYAN}{C.BOLD}  ── Freeform Query Editor ──{C.RESET}")
    print(f"  {C.DIM}Type your full dork query using any operators.{C.RESET}")
    print(f"  {C.DIM}Tip: Use the Operator Reference [4] if you need a refresher.{C.RESET}\n")

    query = input(f"  {C.YELLOW}Query:{C.RESET} ").strip()
    if not query:
        print(f"  {C.RED}Empty query.{C.RESET}")
        return

    query_actions(query, "Freeform")


# ─── 7. Social Media Person Hunt ─────────────────────────────────────────────

def social_media_hunt():
    """Generate platform-targeted queries to find a person or username."""
    print(f"\n{C.CYAN}{C.BOLD}  ── Social Media Person Hunt ──{C.RESET}")
    print(f"  {C.DIM}Generate targeted queries across all major social platforms.{C.RESET}\n")

    full_name = input(f"  {C.YELLOW}Full name{C.RESET} (e.g. Jane Doe, leave blank to skip): ").strip()
    username  = input(f"  {C.YELLOW}Username / handle{C.RESET} (leave blank to skip): ").strip()
    location  = input(f"  {C.YELLOW}Location keyword{C.RESET} (city, country — optional): ").strip()

    if not full_name and not username:
        print(f"\n  {C.RED}Provide at least a name or username.{C.RESET}")
        return

    name_q     = f'"{full_name}"' if full_name else ""
    user_q     = f'"{username}"' if username else ""
    target_q   = name_q or user_q
    combined_q = f"{name_q} {user_q}".strip() if (full_name and username) else target_q
    loc_suffix = f' "{location}"' if location else ""

    scans: list[tuple[str, str]] = []

    if full_name:
        scans += [
            ("LinkedIn — profile",        f'site:linkedin.com/in {name_q}{loc_suffix}'),
            ("Facebook — profile",         f'site:facebook.com {name_q}{loc_suffix}'),
            ("Instagram — profile",        f'site:instagram.com {name_q}'),
            ("Twitter/X — mention",        f'(site:x.com OR site:twitter.com) {name_q}'),
            ("TikTok — mention",           f'site:tiktok.com {name_q}'),
            ("YouTube — mention",          f'site:youtube.com {name_q}'),
            ("Reddit — mention",           f'site:reddit.com {name_q}'),
            ("Bluesky — mention",          f'site:bsky.app {name_q}'),
            ("GitHub — mention",           f'site:github.com {name_q}'),
            ("News articles",              f'(site:reuters.com OR site:apnews.com OR site:bbc.com) {name_q}'),
            ("Resume / CV",                f'{name_q} (filetype:pdf OR filetype:doc) (resume OR CV)'),
            ("Paste sites — leak check",   f'(site:pastebin.com OR site:paste.ee) {name_q}'),
        ]

    if username:
        scans += [
            ("GitHub — username",          f'site:github.com/{username}'),
            ("Reddit — username",          f'site:reddit.com/user/{username}'),
            ("Instagram — handle",         f'site:instagram.com/{username}'),
            ("TikTok — handle",            f'site:tiktok.com/@{username}'),
            ("Twitter/X — handle",         f'(site:x.com OR site:twitter.com)/{username}'),
            ("YouTube — handle",           f'site:youtube.com/@{username}'),
            ("Bluesky — handle",           f'site:bsky.app/profile/{username}'),
            ("Mastodon — handle",          f'(site:mastodon.social OR site:infosec.exchange) {user_q}'),
            ("Telegram — channel",         f'site:t.me/{username}'),
            ("Cross-platform username",    f'{user_q} (site:github.com OR site:reddit.com OR site:x.com OR site:instagram.com OR site:tiktok.com)'),
        ]

    if full_name and username:
        scans.append(("Name + username combined", f'{combined_q}{loc_suffix}'))

    print(f"\n{C.GREEN}{C.BOLD}  Social media hunt results:{C.RESET}\n")
    for i, (label, query) in enumerate(scans, 1):
        print(f"  {C.CYAN}[{i:>2}]{C.RESET} {label}")
        print(f"       {C.WHITE}{query}{C.RESET}\n")

    for _, query in scans:
        add_to_history(query, f"Social Hunt: {combined_q}")

    while True:
        print(f"  {C.CYAN}[#]{C.RESET}  Open a specific query by number")
        print(f"  {C.CYAN}[A]{C.RESET}  Open ALL in browser (tabs)")
        print(f"  {C.CYAN}[S]{C.RESET}  Save all to file")
        print(f"  {C.CYAN}[B]{C.RESET}  Back")

        choice = input(f"\n  {C.YELLOW}>{C.RESET} ").strip().lower()
        if choice == "b":
            return
        elif choice == "a":
            engine = pick_engine()
            for _, query in scans:
                open_in_browser(query, engine)
            print(f"  {C.GREEN}✓ Opened {len(scans)} queries in browser.{C.RESET}")
        elif choice == "s":
            slug = (full_name or username).replace(" ", "_")
            filepath = input(f"  {C.YELLOW}Filename (default: social_hunt_{slug}.txt): {C.RESET}").strip()
            if not filepath:
                filepath = f"social_hunt_{slug}.txt"
            with open(filepath, "w") as f:
                f.write(f"DorkMaster Social Media Hunt\n")
                f.write(f"Target: {combined_q}{loc_suffix}\n")
                f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write("=" * 60 + "\n\n")
                for label, query in scans:
                    f.write(f"{label}\n{query}\n\n")
            print(f"  {C.GREEN}✓ Saved to {filepath}{C.RESET}")
        else:
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(scans):
                    label, query = scans[idx]
                    query_actions(query, f"Social Hunt: {label}")
                else:
                    print(f"  {C.RED}Invalid number.{C.RESET}")
            except ValueError:
                print(f"  {C.RED}Invalid choice.{C.RESET}")


# ─── Main Menu ─────────────────────────────────────────────────────────────────

def main():
    banner()

    while True:
        print(f"\n{C.BOLD}  ── Main Menu ──{C.RESET}\n")
        print(f"  {C.CYAN}[1]{C.RESET} Interactive Query Builder    {C.DIM}Step-by-step dork constructor{C.RESET}")
        print(f"  {C.CYAN}[2]{C.RESET} Template Library             {C.DIM}{sum(len(v) for v in TEMPLATES.values())} pre-built queries in {len(TEMPLATES)} categories{C.RESET}")
        print(f"  {C.CYAN}[3]{C.RESET} Quick Domain Scan            {C.DIM}Auto-generate 10 queries for a domain{C.RESET}")
        print(f"  {C.CYAN}[4]{C.RESET} Operator Reference           {C.DIM}Cheat sheet for Google operators{C.RESET}")
        print(f"  {C.CYAN}[5]{C.RESET} Freeform Query Editor        {C.DIM}Type raw dork syntax{C.RESET}")
        print(f"  {C.CYAN}[6]{C.RESET} Session History              {C.DIM}{len(query_history)} queries this session{C.RESET}")
        print(f"  {C.CYAN}[7]{C.RESET} Social Media Person Hunt     {C.DIM}Find a person/username across all platforms{C.RESET}")
        print(f"  {C.CYAN}[Q]{C.RESET} Quit")

        choice = input(f"\n  {C.YELLOW}>{C.RESET} ").strip().lower()

        match choice:
            case "1": query_builder()
            case "2": template_browser()
            case "3": quick_domain_scan()
            case "4": operator_reference()
            case "5": combo_builder()
            case "6": show_history()
            case "7": social_media_hunt()
            case "q":
                print(f"\n  {C.CYAN}Happy hunting. Stay ethical. 🔍{C.RESET}\n")
                sys.exit(0)
            case _:
                print(f"  {C.RED}Invalid choice.{C.RESET}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n  {C.CYAN}Session ended. Stay ethical. 🔍{C.RESET}\n")
        sys.exit(0)
