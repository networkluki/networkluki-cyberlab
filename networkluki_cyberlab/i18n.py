"""Interface language selection: English source strings with a Swedish catalog.

English text in the code is the translation key. Missing Swedish entries fall back
to English, so an untranslated string never hides information. Only interface text
is translated; stored results, custody entries, exports, reports and messages from
the analysis modules keep their original English wording.
"""

from __future__ import annotations

import string

LANGUAGES = (("en", "English"), ("sv", "Svenska"))  # endonyms: never translated
LANGUAGE_CODES = tuple(code for code, _name in LANGUAGES)
DEFAULT_LANGUAGE = "en"

_language = DEFAULT_LANGUAGE


def set_language(code: str) -> None:
    global _language
    if code not in LANGUAGE_CODES:
        raise ValueError(f"Unsupported interface language: {code!r}")
    _language = code


def language() -> str:
    return _language


def translate(text: str) -> str:
    """Return the current language's template for an English source string."""
    if _language == "sv":
        return SWEDISH.get(text, text)
    return text


def tr(text: str, /, **values) -> str:
    """Translate and, when values are given, fill named fields.

    Values are converted with str() at call time, so lazy Text and Number values
    render in the current language. Without values the template is returned as is,
    which keeps literal braces (for example in JSON examples) intact. The template is
    positional-only, so a field can have any name, "text" included.
    """
    template = translate(text)
    if not values:
        return template
    return template.format(**{name: str(value) for name, value in values.items()})


class Text:
    """A translatable message whose rendering follows later language changes."""

    __slots__ = ("source", "values")

    def __init__(self, source: str, /, **values):
        self.source = source
        self.values = values

    def __str__(self) -> str:
        return tr(self.source, **self.values)

    def __repr__(self) -> str:
        return f"Text({self.source!r}, **{self.values!r})"


class Lazy:
    """Text produced by a function each time it is rendered, for multi-line generated views."""

    __slots__ = ("render",)

    def __init__(self, render):
        self.render = render

    def __str__(self) -> str:
        return str(self.render())


class Number:
    """An integer rendered with the current language's thousands separator."""

    __slots__ = ("value",)

    def __init__(self, value: int):
        self.value = int(value)

    def __str__(self) -> str:
        grouped = f"{self.value:,}"
        # Swedish groups digits with a non-breaking space.
        return grouped.replace(",", " ") if _language == "sv" else grouped


def fields(template: str) -> set[str]:
    """Return the named replacement fields of a template."""
    return {name for _literal, name, _spec, _conversion in string.Formatter().parse(template) if name}


# Swedish interface text, keyed by the English source. Entries equal to their key mark
# names and technical terms that are deliberately the same in Swedish. " " is a
# non-breaking space, used as the Swedish thousands separator.
SWEDISH: dict[str, str] = {
    # Navigation, header and shared controls
    "Overview": "Översikt",
    "Network": "Nätverk",
    "Web & TLS": "Webb & TLS",
    "File forensics": "Filforensik",
    "Binary analysis": "Binäranalys",
    "History": "Historik",
    "Daily tasks": "Dagliga uppgifter",
    "Servers": "Servrar",
    "Development": "Utveckling",
    "AI assistant": "AI-assistent",
    "Code review": "Kodgranskning",
    "Utilities": "Verktyg",
    "Forensics lab": "Forensiklabb",
    "Infrastructure intel": "Infrastrukturanalys",
    "Local results\nNo administrator privileges required": "Lokala resultat\nKräver inga administratörsrättigheter",
    "Pages": "Sidor",
    "PROJECT": "PROJEKT",
    "Project name": "Projektnamn",
    "Interface language": "Gränssnittsspråk",
    "Color theme": "Färgtema",
    "Dark": "Mörkt",
    "Light": "Ljust",
    "Setting applied but not saved": "Inställningen används men kunde inte sparas",
    "Ready": "Redo",
    "Working…": "Arbetar…",
    "Cancel": "Avbryt",
    "Cancelling…": "Avbryter…",
    "Cancelling before closing…": "Avbryter innan stängning…",
    "Results": "Resultat",
    "Results: {module}": "Resultat: {module}",
    "Use in AI": "Använd i AI",
    "Copy output": "Kopiera utdata",
    "Copied": "Kopierat",
    "Export JSON": "Exportera JSON",
    "Export": "Export",
    "Exported": "Exporterat",
    "Export result": "Exportera resultat",
    "Export failed": "Exporten misslyckades",
    "Exports may contain sensitive file paths, strings and network details.":
        "Exporter kan innehålla känsliga filsökvägar, strängar och nätverksuppgifter.",
    "No analysis has been run yet.": "Ingen analys har körts ännu.",
    "No analysis has been run in this project view.": "Ingen analys har körts i den här projektvyn.",
    "Verifiable observations appear here after a run.": "Verifierbara observationer visas här efter en körning.",
    "Analysis in progress…": "Analys pågår…",
    "Complete": "Klart",
    "Review required": "Granskning krävs",
    "HASH MISMATCH": "HASHAVVIKELSE",
    "DNSSEC {status} for {domain}": "DNSSEC {status} för {domain}",
    "Complete · saved to project {project}.": "Klart · sparat i projektet {project}.",
    "Complete · this result is only available in this window. Export it to keep a copy.":
        "Klart · resultatet finns bara i det här fönstret. Exportera det för att behålla en kopia.",
    "{qualifier} · saved to project {project}.{custody}": "{qualifier} · sparat i projektet {project}.{custody}",
    "{qualifier} · this result is only available in this window. Export it to keep a copy.{custody}":
        "{qualifier} · resultatet finns bara i det här fönstret. Exportera det för att behålla en kopia.{custody}",
    "Cancelled · no result was saved.": "Avbruten · inget resultat sparades.",
    "The analysis could not be completed.": "Analysen kunde inte slutföras.",
    "Operation cancelled": "Åtgärden avbröts",
    "No differences.": "Inga skillnader.",
    "Read error": "Läsfel",
    "Browse…": "Bläddra…",
    "Choose file…": "Välj fil…",
    "Choose a file…": "Välj en fil…",
    "Choose a folder…": "Välj en mapp…",
    "Choose a file for read-only analysis": "Välj en fil för skrivskyddad analys",
    "All files (*)": "Alla filer (*)",
    "JSON files (*.json);;All files (*)": "JSON-filer (*.json);;Alla filer (*)",
    "Log files (*.log *.txt);;All files (*)": "Loggfiler (*.log *.txt);;Alla filer (*)",
    "Python files (*.py *.pyw)": "Python-filer (*.py *.pyw)",
    "Replace file?": "Ersätta filen?",
    "{name} already exists. Replace it?": "{name} finns redan. Vill du ersätta den?",
    "Choose an input": "Välj indata",
    "Choose the local file or folder before starting.": "Välj den lokala filen eller mappen innan du startar.",
    "Project name required": "Projektnamn krävs",
    "Could not open the project": "Kunde inte öppna projektet",
    "Enter a project name before starting the analysis.": "Ange ett projektnamn innan analysen startar.",
    "Could not save the result": "Kunde inte spara resultatet",
    "Could not complete the analysis": "Kunde inte slutföra analysen",
    "Could not start CyberLab": "Kunde inte starta CyberLab",
    "Review AI input": "Granska AI-indata",
    "Choose a smaller excerpt": "Välj ett mindre utdrag",
    "none": "ingen",
    "yes": "ja",
    "no": "nej",

    # Overview
    "YOUR UNIFIED WORKSPACE": "DIN SAMLADE ARBETSYTA",
    "Plan. Inspect. Understand.": "Planera. Inspektera. Förstå.",
    "Digital forensics, infrastructure intelligence, daily work, server observations and development reviews — "
    "connected by project, evidence and optional AI assistance.":
        "Digital forensik, infrastrukturanalys, dagligt arbete, serverobservationer och utvecklingsgranskningar — "
        "sammankopplade via projekt, underlag och valfri AI-hjälp.",
    "FORENSICS / EVIDENCE": "FORENSIK / BEVIS",
    "Digital Forensics Intelligence Lab": "Labb för digital forensik",
    "Hash and verify evidence, analyze disk and memory images, extract metadata, rebuild timelines and keep a "
    "hash-chained chain of custody with case reports.":
        "Hasha och verifiera bevis, analysera disk- och minnesavbilder, extrahera metadata, återskapa tidslinjer och "
        "för en hashkedjad beviskedja med ärenderapporter.",
    "Open Forensics lab": "Öppna Forensiklabbet",
    "INTELLIGENCE / PUBLIC INFRASTRUCTURE": "ANALYS / PUBLIK INFRASTRUKTUR",
    "Map domains, IP addresses, AS numbers and certificates from DNS, RDAP and CT with DNSSEC validation, "
    "history, a knowledge graph and watchlists.":
        "Kartlägg domäner, IP-adresser, AS-nummer och certifikat från DNS, RDAP och CT med DNSSEC-validering, "
        "historik, en kunskapsgraf och bevakningslistor.",
    "Open Infrastructure intel": "Öppna Infrastrukturanalys",
    "01 / EVERYDAY": "01 / VARDAG",
    "Track work, due dates and review tasks linked to evidence.":
        "Följ upp arbete, förfallodatum och granskningsuppgifter kopplade till underlag.",
    "02 / OPERATIONS": "02 / DRIFT",
    "Inspect system snapshots and review bounded log evidence.":
        "Inspektera ögonblicksbilder av system och granska avgränsade loggar.",
    "03 / DEVELOPMENT": "03 / UTVECKLING",
    "Inventory a project and review Python source without executing it.":
        "Inventera ett projekt och granska Python-källkod utan att köra den.",
    "Open workspace": "Öppna arbetsyta",
    "AI ASSISTANT / EXPLICIT INPUT": "AI-ASSISTENT / UTTRYCKLIG INDATA",
    "Review the evidence. Then ask for an explanation.": "Granska underlaget. Be sedan om en förklaring.",
    "Use an installed Ollama model to draft explanations. You choose the text to send; AI output remains "
    "unverified and never runs commands.":
        "Använd en installerad Ollama-modell för att skapa utkast till förklaringar. Du väljer vilken text som "
        "skickas; AI-svar förblir overifierade och kör aldrig kommandon.",
    "Open AI assistant": "Öppna AI-assistenten",
    "Project results shown": "Visade projektresultat",
    "Network and web results": "Nätverks- och webbresultat",
    "File, forensic and binary results": "Fil-, forensik- och binärresultat",
    "Security research tools": "Verktyg för säkerhetsanalys",
    "01  /  NETWORK": "01  /  NÄTVERK",
    "TCP connect": "TCP-anslutning",
    "Check selected ports on an explicitly specified IP address.":
        "Kontrollera valda portar på en uttryckligen angiven IP-adress.",
    "02  /  WEB": "02  /  WEBB",
    "HTTP/TLS HEAD": "HTTP/TLS HEAD",
    "Read response headers and TLS details from a selected target.":
        "Läs svarshuvuden och TLS-uppgifter från ett valt mål.",
    "03  /  FORENSICS": "03  /  FORENSIK",
    "SHA-256 / SHA-512": "SHA-256 / SHA-512",
    "Calculate file hashes and record basic file information.":
        "Beräkna filhashar och registrera grundläggande filinformation.",
    "04  /  BINARY ANALYSIS": "04  /  BINÄRANALYS",
    "Strings / hex": "Strängar / hex",
    "Inspect signatures, strings and hex without running the file.":
        "Inspektera signaturer, strängar och hex utan att köra filen.",
    "05  /  CODE REVIEW": "05  /  KODGRANSKNING",
    "Python AST review": "Python AST-granskning",
    "Find five bounded risky-code patterns without executing source.":
        "Hitta fem avgränsade mönster av riskabel kod utan att köra källkoden.",
    "06  /  UTILITIES": "06  /  VERKTYG",
    "JSON / text comparison": "JSON / textjämförelse",
    "Format strict JSON and compare bounded text locally.": "Formatera strikt JSON och jämför avgränsad text lokalt.",
    "Open tool": "Öppna verktyg",
    "Observations support further analysis; they do not certify that a system is secure.":
        "Observationer stödjer vidare analys; de intygar inte att ett system är säkert.",

    # Network and web
    "NETWORK / TCP": "NÄTVERK / TCP",
    "Network check": "Nätverkskontroll",
    "One IP address and up to 128 ports per run. No automatic target discovery.":
        "En IP-adress och upp till 128 portar per körning. Ingen automatisk upptäckt av mål.",
    "Target · IPv4 or IPv6": "Mål · IPv4 eller IPv6",
    "TCP ports · comma-separated or ranges": "TCP-portar · kommaseparerade eller intervall",
    "I am authorized to check the specified IP address and ports.":
        "Jag är behörig att kontrollera den angivna IP-adressen och portarna.",
    "Check TCP ports": "Kontrollera TCP-portar",
    "Confirm target": "Bekräfta mål",
    "Confirm that you are authorized to check the selected IP address and ports.":
        "Bekräfta att du är behörig att kontrollera den valda IP-adressen och portarna.",
    "WEB / HTTP / TLS": "WEBB / HTTP / TLS",
    "One HEAD request to the selected URL. Redirects are not followed and TLS certificates are verified.":
        "En HEAD-begäran till den valda URL:en. Omdirigeringar följs inte och TLS-certifikat verifieras.",
    "URL · http:// or https://": "URL · http:// eller https://",
    "https://your-test-environment.example/": "https://your-test-environment.example/",
    "I am authorized to check the specified web target.": "Jag är behörig att kontrollera det angivna webbmålet.",
    "Inspect HTTP and TLS": "Inspektera HTTP och TLS",
    "Confirm that you are authorized to check the specified web target.":
        "Bekräfta att du är behörig att kontrollera det angivna webbmålet.",

    # File and binary analysis
    "EVIDENCE / READ ONLY": "BEVIS / ENDAST LÄSNING",
    "STATIC / READ ONLY": "STATISK / ENDAST LÄSNING",
    "Static binary analysis": "Statisk binäranalys",
    "Calculate SHA-256 and SHA-512 in a single read. The source file content is not modified.":
        "Beräkna SHA-256 och SHA-512 i en enda läsning. Källfilens innehåll ändras inte.",
    "View the file signature, ASCII strings and hex. The file is never executed. This is not a disassembler.":
        "Visa filsignatur, ASCII-strängar och hex. Filen körs aldrig. Detta är ingen disassembler.",
    "Local file": "Lokal fil",
    "Select a regular file to inspect…": "Välj en vanlig fil att inspektera…",
    "Up to 2 GiB per file in this release. Files changed during inspection cannot produce a stable result.":
        "Upp till 2 GiB per fil i den här versionen. Filer som ändras under inspektionen kan inte ge ett stabilt "
        "resultat.",
    "Reads up to 4 MiB. Displays a limited set of strings and a short hex preview.":
        "Läser upp till 4 MiB. Visar ett begränsat urval strängar och en kort hexförhandsvisning.",
    "Calculate file hashes": "Beräkna filhashar",
    "Inspect binary file": "Inspektera binärfil",
    "Choose a file": "Välj en fil",
    "Choose a local file before starting the analysis.": "Välj en lokal fil innan analysen startar.",

    # Code review and utilities
    "SECURITY / STATIC REVIEW": "SÄKERHET / STATISK GRANSKNING",
    "Python code review": "Granskning av Python-kod",
    "Read-only checks for risky Python constructs. Findings require human review; an empty result does not "
    "establish that code is safe.":
        "Skrivskyddade kontroller av riskabla Python-konstruktioner. Fynd kräver mänsklig granskning; ett tomt "
        "resultat visar inte att koden är säker.",
    "Python source · .py or .pyw · UTF-8 · up to 256 KiB": "Python-källkod · .py eller .pyw · UTF-8 · upp till 256 KiB",
    "Select a Python source file…": "Välj en Python-källfil…",
    "Python source path": "Sökväg till Python-källfil",
    "Review Python source": "Granska Python-källkod",
    "Choose Python source": "Välj Python-källkod",
    "Choose a Python source file before starting the review.": "Välj en Python-källfil innan granskningen startar.",
    "EVERYDAY TOOLS / LOCAL": "VARDAGSVERKTYG / LOKALT",
    "JSON & text utilities": "JSON- och textverktyg",
    "Format JSON or compare two texts. Results are saved to the current project; avoid pasting secrets you do "
    "not want in local history.":
        "Formatera JSON eller jämför två texter. Resultaten sparas i det aktuella projektet; undvik att klistra in "
        "hemligheter som du inte vill ha i den lokala historiken.",
    "JSON · up to 128 KiB · nesting depth up to 64": "JSON · upp till 128 KiB · nästlingsdjup upp till 64",
    'Paste JSON, for example {"service": "apache"}': 'Klistra in JSON, till exempel {"service": "apache"}',
    "JSON input": "JSON-indata",
    "Validate and format JSON": "Validera och formatera JSON",
    "JSON formatter": "JSON-formaterare",
    "Each text: up to 128 KiB and 1,000 lines. Output: up to 256 KiB.":
        "Varje text: upp till 128 KiB och 1 000 rader. Utdata: upp till 256 KiB.",
    "Before": "Före",
    "After": "Efter",
    "Text before": "Text före",
    "Text after": "Text efter",
    "Compare text": "Jämför text",
    "Text comparison": "Textjämförelse",

    # History
    "PROJECT / EVIDENCE": "PROJEKT / UNDERLAG",
    "The latest 200 saved results for the selected project. Exports may contain sensitive file paths, strings "
    "and network details.":
        "De senaste 200 sparade resultaten för det valda projektet. Exporter kan innehålla känsliga filsökvägar, "
        "strängar och nätverksuppgifter.",
    "Refresh": "Uppdatera",
    "Create review task": "Skapa granskningsuppgift",
    "Time (UTC)": "Tid (UTC)",
    "Module": "Modul",
    "Target / file": "Mål / fil",
    "ID": "ID",
    "Select a saved result above.": "Välj ett sparat resultat ovan.",
    "Selected result": "Valt resultat",
    "Enter a project name to show its history.": "Ange ett projektnamn för att visa dess historik.",
    "Could not read history: {error}": "Kunde inte läsa historiken: {error}",
    "Results: {count} · {project}": "Resultat: {count} · {project}",
    "Could not create review task": "Kunde inte skapa granskningsuppgiften",
    "The selected result belongs to another project. Select it again in History.":
        "Det valda resultatet hör till ett annat projekt. Välj det igen i Historik.",
    "Review task added": "Granskningsuppgift tillagd",

    # Module names shown in History
    "Server snapshot": "Ögonblicksbild av server",
    "Log review": "Granskning av logg",
    "Project inspection": "Projektinspektion",
    "Python source review": "Granskning av Python-källkod",
    "AI draft": "AI-utkast",
    "Evidence integrity": "Bevisintegritet",
    "Disk image": "Diskavbild",
    "Memory image": "Minnesavbild",
    "Metadata": "Metadata",
    "Timeline": "Tidslinje",

    # Daily tasks
    "EVERYDAY / PROJECT TASKS": "VARDAG / PROJEKTUPPGIFTER",
    "Keep a project checklist and follow up on observations. Tasks never execute system changes.":
        "För en checklista per projekt och följ upp observationer. Uppgifter utför aldrig systemändringar.",
    "Task": "Uppgift",
    "What needs attention?": "Vad behöver åtgärdas?",
    "Task title": "Uppgiftens titel",
    "Daily work": "Dagligt arbete",
    "Server operations": "Serverdrift",
    "Task area": "Uppgiftsområde",
    "Due date · YYYY-MM-DD · optional": "Förfallodatum · ÅÅÅÅ-MM-DD · valfritt",
    "Optional task due date": "Valfritt förfallodatum för uppgiften",
    "Add task": "Lägg till uppgift",
    "Task added": "Uppgiften lades till",
    "Could not add task": "Kunde inte lägga till uppgiften",
    "Mark done": "Markera som klar",
    "Reopen task": "Öppna uppgiften igen",
    "Could not update task": "Kunde inte uppdatera uppgiften",
    "Area": "Område",
    "Due": "Förfaller",
    "Status": "Status",
    "Open": "Öppen",
    "Done": "Klar",
    "Select a task to view its evidence reference. Showing up to 200 tasks.":
        "Välj en uppgift för att se dess underlagsreferens. Visar upp till 200 uppgifter.",
    "Linked evidence: history result #{source}. The task records follow-up work; it does not apply changes.":
        "Kopplat underlag: historikresultat #{source}. Uppgiften dokumenterar uppföljning; den genomför inga "
        "ändringar.",
    "This task has no linked evidence record.": "Uppgiften har inget kopplat underlag.",
    "Enter a project name to show its tasks.": "Ange ett projektnamn för att visa dess uppgifter.",
    "Choose a project to view its task summary.": "Välj ett projekt för att se dess uppgiftssammanfattning.",
    "Open: {open} · Done: {done} · Overdue: {overdue}": "Öppna: {open} · Klara: {done} · Försenade: {overdue}",
    "Project tasks · {summary}": "Projektuppgifter · {summary}",
    "Could not read tasks: {error}": "Kunde inte läsa uppgifter: {error}",
    "Tasks could not be loaded.": "Uppgifterna kunde inte läsas in.",

    # Servers and development
    "OPERATIONS / READ-ONLY EVIDENCE": "DRIFT / SKRIVSKYDDAT UNDERLAG",
    "Collect a snapshot of this computer, import a server snapshot, or review a log. Imports are observations "
    "supplied by the file, not verified server identity.":
        "Ta en ögonblicksbild av den här datorn, importera en ögonblicksbild av en server eller granska en logg. "
        "Importer är observationer som filen anger, inte verifierad serveridentitet.",
    "System snapshot": "Ögonblicksbild av system",
    "Snapshots are captured on demand. Remote machines can export JSON with the included collect_snapshot.py "
    "tool; no remote commands or agents are started by this page.":
        "Ögonblicksbilder tas på begäran. Fjärrdatorer kan exportera JSON med det medföljande verktyget "
        "collect_snapshot.py; den här sidan startar inga fjärrkommandon eller agenter.",
    "Collect this computer": "Samla in från den här datorn",
    "Server snapshot JSON": "Ögonblicksbild av server (JSON)",
    "Import snapshot": "Importera ögonblicksbild",
    "UTF-8 log file": "UTF-8-loggfil",
    "Reviews a bounded text file and reports matching lines. A warning or error keyword is a signal for "
    "investigation, not proof of an incident.":
        "Granskar en avgränsad textfil och rapporterar matchande rader. Ett nyckelord för varning eller fel är en "
        "signal att utreda, inte bevis för en incident.",
    "Review log": "Granska logg",
    "DEVELOPMENT / READ-ONLY REVIEW": "UTVECKLING / SKRIVSKYDDAD GRANSKNING",
    "Inventory local project files and review selected Python source. No project code, Git hooks, plugins or "
    "build commands are executed.":
        "Inventera lokala projektfiler och granska vald Python-källkod. Ingen projektkod, inga Git-hooks, tillägg "
        "eller byggkommandon körs.",
    "Project inventory": "Projektinventering",
    "Project folder": "Projektmapp",
    "The bounded inventory identifies file types and common project files. Skipped paths and limits are "
    "included in the result.":
        "Den avgränsade inventeringen identifierar filtyper och vanliga projektfiler. Överhoppade sökvägar och "
        "gränser ingår i resultatet.",
    "Inspect project": "Inspektera projekt",
    "Python source file": "Python-källfil",
    "Static review signals require human investigation. They are not verified vulnerabilities or a complete "
    "security audit.":
        "Signaler från statisk granskning kräver mänsklig utredning. De är inte verifierade sårbarheter eller en "
        "fullständig säkerhetsgranskning.",

    # AI assistant
    "ASSISTANT / HUMAN REVIEW": "ASSISTENT / MÄNSKLIG GRANSKNING",
    "Draft an explanation of text you choose. AI interpretations are unverified; the assistant cannot execute "
    "commands or make system changes.":
        "Skapa ett utkast till förklaring av text som du väljer. AI-tolkningar är overifierade; assistenten kan "
        "inte köra kommandon eller göra systemändringar.",
    "Ollama service · loopback address only": "Ollama-tjänst · endast loopback-adress",
    "Ollama loopback endpoint": "Ollama-slutpunkt på loopback",
    "Installed Ollama model": "Installerad Ollama-modell",
    "Load models": "Läs in modeller",
    "No connection has been made. Load the available models when you are ready.":
        "Ingen anslutning har gjorts. Läs in de tillgängliga modellerna när du är redo.",
    "Ollama must use a downloaded local model. CyberLab cannot verify the server's privacy settings.":
        "Ollama måste använda en nedladdad lokal modell. CyberLab kan inte verifiera serverns "
        "integritetsinställningar.",
    "Question": "Fråga",
    "What should be explained or reviewed?": "Vad ska förklaras eller granskas?",
    "Question for the AI assistant": "Fråga till AI-assistenten",
    "Evidence preview · edit or remove sensitive details before sending":
        "Förhandsvisning av underlag · redigera eller ta bort känsliga uppgifter innan du skickar",
    "Paste the text to review, or select a saved result in History and choose Use in AI.":
        "Klistra in texten som ska granskas, eller välj ett sparat resultat i Historik och välj Använd i AI.",
    "Reviewed evidence to send to Ollama": "Granskat underlag att skicka till Ollama",
    "Question: {question} / {question_limit} characters · Evidence: {evidence} / {evidence_limit} UTF-8 bytes":
        "Fråga: {question} / {question_limit} tecken · Underlag: {evidence} / {evidence_limit} UTF-8-byte",
    "Evidence contains invalid Unicode text. Remove or replace it before sending.":
        "Underlaget innehåller ogiltig Unicode-text. Ta bort eller ersätt den innan du skickar.",
    "Your question, reviewed evidence and AI answer are saved in local history without encryption. Redact "
    "sensitive details before sending.":
        "Din fråga, det granskade underlaget och AI-svaret sparas okrypterat i den lokala historiken. Maskera "
        "känsliga uppgifter innan du skickar.",
    "I reviewed this text and configured Ollama with cloud features disabled.":
        "Jag har granskat texten och konfigurerat Ollama med molnfunktionerna avstängda.",
    "Confirm evidence review and disabled Ollama cloud features":
        "Bekräfta granskat underlag och avstängda molnfunktioner i Ollama",
    "Generate explanation": "Generera förklaring",
    "Unverified AI draft. Review its claims against the original evidence.":
        "Overifierat AI-utkast. Granska påståendena mot det ursprungliga underlaget.",
    "Unverified AI draft · check its claims against the original evidence. {saved}":
        "Overifierat AI-utkast · kontrollera påståendena mot det ursprungliga underlaget. {saved}",
    "Saved to project {project}.": "Sparat i projektet {project}.",
    "Not saved; export it to keep a copy.": "Inte sparat; exportera det för att behålla en kopia.",
    "Endpoint changed. Load its models explicitly before generating an explanation.":
        "Slutpunkten har ändrats. Läs in dess modeller uttryckligen innan du genererar en förklaring.",
    "Loading the selected Ollama service's models…": "Läser in modellerna från den valda Ollama-tjänsten…",
    "Models available: {count}. Select a downloaded local model; no evidence was sent.":
        "Tillgängliga modeller: {count}. Välj en nedladdad lokal modell; inget underlag skickades.",
    "Model lookup cancelled.": "Modellsökningen avbröts.",
    "Could not load models: {error}": "Kunde inte läsa in modeller: {error}",
    "Review the evidence and confirm that Ollama cloud features are disabled before sending.":
        "Granska underlaget och bekräfta att molnfunktionerna i Ollama är avstängda innan du skickar.",
    "Choose an installed model": "Välj en installerad modell",
    "Load and select an installed local Ollama model first.": "Läs in och välj en installerad lokal Ollama-modell först.",
    "This result exceeds the AI evidence limit. Copy a relevant excerpt from History into the evidence preview "
    "and review it before sending.":
        "Resultatet överskrider AI-gränsen för underlag. Kopiera ett relevant utdrag från Historik till "
        "förhandsvisningen av underlaget och granska det innan du skickar.",
    "This result exceeds the AI evidence limit. Copy a relevant excerpt into the AI evidence preview.":
        "Resultatet överskrider AI-gränsen för underlag. Kopiera ett relevant utdrag till förhandsvisningen av "
        "AI-underlaget.",

    # Forensics lab
    "DIGITAL FORENSICS INTELLIGENCE LAB": "LABB FÖR DIGITAL FORENSIK",
    "A read-only workstation for incident investigation: evidence hashing, disk and memory images, metadata, "
    "timeline reconstruction, a hash-chained custody log and case reports. Evidence is never executed, mounted "
    "or modified; results are analyst aids, not a validated forensic suite.":
        "En skrivskyddad arbetsstation för incidentutredning: hashning av bevis, disk- och minnesavbilder, "
        "metadata, rekonstruktion av tidslinjer, en hashkedjad beviskedjelogg och ärenderapporter. Bevis körs, "
        "monteras eller ändras aldrig; resultaten är stöd för analytikern, inte en validerad forensisk svit.",
    "Examiner · recorded in every custody entry this page creates":
        "Utredare · registreras i varje post som den här sidan lägger till i beviskedjan",
    "Examiner name or ID": "Utredarens namn eller ID",
    "Examiner name": "Utredarens namn",
    "Evidence file": "Bevisfil",
    "Records a SHA-256 baseline (up to 1 TiB) and a custody entry. Verification recomputes the hash and "
    "compares it with the baseline in constant time.":
        "Sparar ett SHA-256-referensvärde (upp till 1 TiB) och en post i beviskedjan. Verifieringen beräknar "
        "hashen på nytt och jämför den med referensvärdet i konstant tid.",
    "Record SHA-256 baseline": "Spara SHA-256-referensvärde",
    "Expected SHA-256 · filled in after a baseline, or paste a recorded value":
        "Förväntad SHA-256 · fylls i efter ett referensvärde, eller klistra in ett sparat värde",
    "Expected SHA-256": "Förväntad SHA-256",
    "Verify against baseline": "Verifiera mot referensvärdet",
    "Raw disk image (dd/img/raw)": "Rå diskavbild (dd/img/raw)",
    "Parses MBR/GPT partition tables (with CRC32 checks) and identifies NTFS, FAT, exFAT, ext2/3/4, XFS, "
    "Btrfs, HFS+, APFS, ISO 9660, LUKS, BitLocker and swap headers. E01/VMDK/qcow2 containers are identified "
    "but must be converted to raw first.":
        "Tolkar MBR/GPT-partitionstabeller (med CRC32-kontroller) och identifierar huvuden för NTFS, FAT, exFAT, "
        "ext2/3/4, XFS, Btrfs, HFS+, APFS, ISO 9660, LUKS, BitLocker och swap. E01/VMDK/qcow2-behållare "
        "identifieras men måste först konverteras till raw.",
    "Analyze disk image": "Analysera diskavbild",
    "Memory": "Minne",
    "Memory image (raw, LiME, ELF core, crash dump)": "Minnesavbild (raw, LiME, ELF core, kraschdump)",
    "Identifies the image format and scans the first 1 GiB for URL, IPv4 and e-mail indicators, selected "
    "review signals and private-key markers (offsets only). No process reconstruction.":
        "Identifierar avbildens format och söker igenom den första 1 GiB efter URL-, IPv4- och e-postindikatorer, "
        "utvalda granskningssignaler och markörer för privata nycklar (endast offset). Ingen "
        "processrekonstruktion.",
    "Analyze memory image": "Analysera minnesavbild",
    "Document or image file": "Dokument- eller bildfil",
    "Hashes the file and extracts filesystem times plus EXIF/GPS (JPEG, TIFF, PNG), PDF Info and risk names, "
    "and Office/OpenDocument properties and macro indicators.":
        "Hashar filen och extraherar filsystemstider samt EXIF/GPS (JPEG, TIFF, PNG), PDF Info och risknamn samt "
        "egenskaper och makroindikatorer för Office/OpenDocument.",
    "Extract metadata": "Extrahera metadata",
    "Evidence directory (mount images read-only)": "Bevismapp (montera avbilder skrivskyddat)",
    "Builds a MACB timeline from metadata of up to 1,000 entries without opening files. Symbolic links are "
    "skipped, not followed.":
        "Bygger en MACB-tidslinje från metadata för upp till 1 000 poster utan att öppna filer. Symboliska "
        "länkar hoppas över och följs inte.",
    "Build timeline": "Bygg tidslinje",
    "Chain of custody": "Beviskedja",
    "Tools above append entries automatically. Record transfers and observations here. Entries are "
    "hash-chained and cannot be edited from the application.":
        "Verktygen ovan lägger till poster automatiskt. Registrera överlämningar och observationer här. Posterna "
        "är hashkedjade och kan inte redigeras i programmet.",
    "Note": "Anteckning",
    "Transfer": "Överlämning",
    "Custody action": "Beviskedjeåtgärd",
    "Evidence item, e.g. laptop disk image, bag 12": "Bevisobjekt, t.ex. diskavbild från bärbar dator, påse 12",
    "Custody evidence description": "Beskrivning av bevisobjekt",
    "Note, e.g. transferred from A to B, sealed, stored in safe 3":
        "Anteckning, t.ex. överlämnad från A till B, förseglad, förvarad i kassaskåp 3",
    "Custody note": "Anteckning i beviskedjan",
    "Add custody entry": "Lägg till post i beviskedjan",
    "Verify chain": "Verifiera kedjan",
    "Generate case report…": "Skapa ärenderapport…",
    "Prepare AI hypotheses": "Förbered AI-hypoteser",
    "#": "#",
    "Action": "Åtgärd",
    "Examiner": "Utredare",
    "Evidence": "Bevis",
    "SHA-256": "SHA-256",
    "Custody && report": "Beviskedja && rapport",
    "acquired": "säkrad",
    "verified": "verifierad",
    "analyzed": "analyserad",
    "transferred": "överlämnad",
    "note": "anteckning",
    "No custody entries yet.": "Inga poster i beviskedjan ännu.",
    "Custody entries: {count} · run Verify chain to check integrity.":
        "Poster i beviskedjan: {count} · kör Verifiera kedjan för att kontrollera integriteten.",
    "Enter a project name to show its custody log.": "Ange ett projektnamn för att visa dess beviskedjelogg.",
    "Could not read custody log: {error}": "Kunde inte läsa beviskedjeloggen: {error}",
    "Custody entry added": "Post tillagd i beviskedjan",
    "Could not add custody entry": "Kunde inte lägga till post i beviskedjan",
    "Could not verify custody chain": "Kunde inte verifiera beviskedjan",
    "Chain VALID · entries: {count} · head hash {head}. Record the head hash outside this computer.":
        "Kedjan GILTIG · poster: {count} · topphash {head}. Anteckna topphashen utanför den här datorn.",
    "Chain INVALID · {problems}": "Kedjan OGILTIG · {problems}",
    "Custody chain invalid": "Beviskedjan är ogiltig",
    "VALID": "GILTIG",
    "INVALID": "OGILTIG",
    "Save case report": "Spara ärenderapport",
    "Case report saved · chain {state} · head hash {head}.": "Ärenderapport sparad · kedjan {state} · topphash {head}.",
    "Report exported": "Rapporten exporterades",
    "Could not build case report": "Kunde inte skapa ärenderapporten",
    "Could not prepare AI input": "Kunde inte förbereda AI-indata",
    "Examiner required": "Utredare krävs",
    "Enter the examiner name; it is recorded in the chain of custody.":
        "Ange utredarens namn; det registreras i beviskedjan.",
    "Enter the examiner name before generating a report.": "Ange utredarens namn innan du skapar en rapport.",
    "Choose the evidence file or folder before starting.": "Välj bevisfilen eller mappen innan du startar.",
    "Expected hash required": "Förväntad hash krävs",
    " Custody entry recorded.": " Post tillagd i beviskedjan.",
    " Custody entry NOT recorded.": " Beviskedjan uppdaterades INTE.",
    " Custody entry NOT recorded because the result was not saved.":
        " Beviskedjan uppdaterades INTE eftersom resultatet inte sparades.",
    "Custody entry not recorded": "Beviskedjan uppdaterades inte",
    "Evidence hash mismatch": "Bevisets hash stämmer inte",
    "The recomputed SHA-256 does not match the expected baseline. Preserve both copies and investigate before "
    "relying on this evidence.":
        "Den omberäknade SHA-256 matchar inte det förväntade referensvärdet. Bevara båda kopiorna och utred innan "
        "du förlitar dig på det här beviset.",

    # Infrastructure intel
    "PASSIVE OSINT / PUBLIC INFRASTRUCTURE": "PASSIV OSINT / PUBLIK INFRASTRUKTUR",
    "Map domains, IP addresses, routed prefixes, AS numbers, organizations and certificates from allow-listed "
    "public sources, keep their history and explore the relations as a graph. Collection is one level deep, "
    "rate limited and bounded per run.":
        "Kartlägg domäner, IP-adresser, routade prefix, AS-nummer, organisationer och certifikat från godkända "
        "publika källor, behåll deras historik och utforska relationerna som en graf. Insamlingen går en nivå "
        "djupt, är hastighetsbegränsad och avgränsad per körning.",
    "Seed · domain, public IP address or AS number": "Startpunkt · domän, publik IP-adress eller AS-nummer",
    "example.com · 192.0.2.1 · AS64500": "example.com · 192.0.2.1 · AS64500",
    "Intelligence seed": "Startpunkt för analys",
    "DNS resolver": "DNS-resolver",
    "DNS resolver address": "DNS-resolverns adress",
    "DNS": "DNS",
    "A, AAAA, NS, MX, TXT, CAA, SOA, DMARC and PTR through the resolver above":
        "A, AAAA, NS, MX, TXT, CAA, SOA, DMARC och PTR via resolvern ovan",
    "DNSSEC validation": "DNSSEC-validering",
    "Validate the domain's records from the IANA root trust anchor; queries set DO and CD so CyberLab, not the "
    "resolver, decides":
        "Validera domänens poster från IANA:s rotförtroendeankare; frågorna sätter DO och CD så att CyberLab, inte "
        "resolvern, avgör",
    "ASN (Team Cymru)": "ASN (Team Cymru)",
    "IP-to-ASN and AS names through DNS TXT queries": "IP till ASN och AS-namn via DNS TXT-frågor",
    "RDAP": "RDAP",
    "Registration data from servers listed in IANA's RDAP bootstrap": "Registreringsdata från servrar i IANA:s RDAP-bootstrap",
    "Certificate Transparency": "Certificate Transparency",
    "crt.sh search for certificates naming the domain": "crt.sh-sökning efter certifikat som anger domänen",
    "RIPEstat": "RIPEstat",
    "Announced prefixes for AS seeds": "Annonserade prefix för AS-startpunkter",
    "Live TLS handshake": "Live-TLS-handskakning",
    "Connects to port 443 of the investigated host itself": "Ansluter till port 443 på den undersökta värden själv",
    "DNS queries go to the resolver above; RDAP, crt.sh and RIPEstat see the queried names. Only the live TLS "
    "option contacts the investigated host.":
        "DNS-frågor går till resolvern ovan; RDAP, crt.sh och RIPEstat ser de efterfrågade namnen. Endast "
        "alternativet för live-TLS kontaktar den undersökta värden.",
    "Collect now": "Samla in nu",
    "Every hour": "Varje timme",
    "Every 6 hours": "Var 6:e timme",
    "Daily": "Dagligen",
    "Weekly": "Varje vecka",
    "{minutes} min": "{minutes} min",
    "Watch interval": "Bevakningsintervall",
    "Add to watchlist": "Lägg till i bevakningslistan",
    "Focus on an entity, e.g. example.com or AS64500": "Fokusera på en entitet, t.ex. example.com eller AS64500",
    "Graph focus": "Graffokus",
    "Depth ": "Djup ",
    "Graph depth": "Grafdjup",
    "Focus": "Fokusera",
    "Latest seeds": "Senaste startpunkter",
    "Analyze relations with AI": "Analysera relationer med AI",
    "Current view (with node positions)": "Aktuell vy (med nodpositioner)",
    "Whole project": "Hela projektet",
    "Graph export scope": "Omfattning för grafexport",
    "Export graph…": "Exportera graf…",
    "Export graph": "Exportera graf",
    "GraphML for Gephi, yEd, Cytoscape or NetworkX; JSON with provenance and shared infrastructure":
        "GraphML för Gephi, yEd, Cytoscape eller NetworkX; JSON med ursprung och delad infrastruktur",
    "·  dashed = relation no longer observed  ·  double-click a node to focus":
        "·  streckad = relationen observeras inte längre  ·  dubbelklicka på en nod för att fokusera",
    "Select a node to view its sources, history and relations.":
        "Välj en nod för att se dess källor, historik och relationer.",
    "Entity details": "Entitetsdetaljer",
    "Shared infrastructure": "Delad infrastruktur",
    "Infrastructure shared by two or more domains in the current view appears here.":
        "Infrastruktur som delas av två eller fler domäner i den aktuella vyn visas här.",
    "Knowledge graph": "Kunskapsgraf",
    "Changes detected between collections: new or ended relations and changed source data. The first "
    "collection of an entity establishes its baseline.":
        "Ändringar som upptäckts mellan insamlingar: nya eller upphörda relationer och ändrade källdata. Den första "
        "insamlingen av en entitet blir dess utgångsläge.",
    "Detected (UTC)": "Upptäckt (UTC)",
    "Entity": "Entitet",
    "Source": "Källa",
    "Change": "Ändring",
    "Detail": "Detalj",
    "Changes": "Ändringar",
    "Collect due watchlist items automatically while CyberLab is open":
        "Samla in förfallna objekt i bevakningslistan automatiskt medan CyberLab är öppet",
    "Automatic watchlist collection": "Automatisk insamling för bevakningslistan",
    "For collection while the app is closed, schedule `networkluki-cyberlab --intel-collect-due` with a "
    "systemd user timer or Task Scheduler. One item is collected at a time; failed runs wait for their next "
    "interval.":
        "För insamling medan appen är stängd, schemalägg `networkluki-cyberlab --intel-collect-due` med en "
        "systemd-användartimer eller Schemaläggaren i Windows. Ett objekt samlas in åt gången; misslyckade "
        "körningar väntar till nästa intervall.",
    "Automatic collection: {problem}": "Automatisk insamling: {problem}",
    "Latest automatic collection problem · {time} UTC · {seed} · {problem}":
        "Senaste problem vid automatisk insamling · {time} UTC · {seed} · {problem}",
    "{problem}: {error}": "{problem}: {error}",
    " {problem}": " {problem}",
    "Seed": "Startpunkt",
    "Interval": "Intervall",
    "Sources": "Källor",
    "Enabled": "Aktiv",
    "Last run (UTC)": "Senaste körning (UTC)",
    "Next run (UTC)": "Nästa körning (UTC)",
    "Enable / disable": "Aktivera / inaktivera",
    "Remove": "Ta bort",
    "Collect next due item now": "Samla in nästa förfallna objekt nu",
    "Watchlist": "Bevakningslista",
    "Select at least one source.": "Välj minst en källa.",
    "Check the seed and sources": "Kontrollera startpunkt och källor",
    "Graph not updated": "Grafen uppdaterades inte",
    "Could not add watch": "Kunde inte lägga till bevakningen",
    "Seed added to watchlist": "Startpunkten lades till i bevakningslistan",
    "Could not update watchlist": "Kunde inte uppdatera bevakningslistan",
    "Could not read the watchlist": "Kunde inte läsa bevakningslistan",
    "No watchlist item is due": "Inget objekt i bevakningslistan har förfallit",
    "Could not read intelligence data: {error}": "Kunde inte läsa infrastrukturdata: {error}",
    "Could not build graph: {error}": "Kunde inte bygga grafen: {error}",
    "[{strength}] {relation}: {pivot} — {count} domains ({domains})":
        "[{strength}] {relation}: {pivot} — {count} domäner ({domains})",
    "strong": "stark",
    "medium": "medel",
    "weak": "svag",
    "shared certificate": "delat certifikat",
    "shared registrant": "delad registrerad innehavare",
    "shared SPF include": "delad SPF-include",
    "shared IP address": "delad IP-adress",
    "shared name server": "delad namnserver",
    "shared mail exchanger": "delad e-postserver (MX)",
    "shared allocation": "delad adresstilldelning",
    "shared routed prefix": "delat routat prefix",
    "shared origin AS": "delat ursprungs-AS",
    "shared network holder": "delad nätinnehavare",
    "shared registrar": "delad registrar",
    "relation added": "relation tillkom",
    "relation ended": "relation upphörde",
    "relation restored": "relation återkom",
    "observation changed": "observation ändrades",
    "No infrastructure shared by two or more domains in this view.":
        "Ingen infrastruktur delas av två eller fler domäner i den här vyn.",
    "View truncated at 200 entities; focus on an entity to explore further.":
        "Vyn är begränsad till 200 entiteter; fokusera på en entitet för att utforska vidare.",
    "No intelligence collected in this project yet.": "Ingen data har samlats in i det här projektet ännu.",
    "Search failed": "Sökningen misslyckades",
    "No matching entity": "Ingen matchande entitet",
    "Could not load entity: {error}": "Kunde inte läsa in entiteten: {error}",
    "first seen {first}  ·  last seen {last}": "först sedd {first}  ·  senast sedd {last}",
    "[{provenance}] collected {collected}, unchanged until {confirmed}, versions: {versions}":
        "[{provenance}] insamlad {collected}, oförändrad till {confirmed}, versioner: {versions}",
    "RELATIONS": "RELATIONER",
    "CHANGES": "ÄNDRINGAR",
    "ENDED {time}": "UPPHÖRDE {time}",
    "{kind}: {value}\nfirst seen {first}\nlast seen {last}": "{kind}: {value}\nförst sedd {first}\nsenast sedd {last}",
    "{relation} [{provenance}]\nfirst seen {first}\nlast seen {last}":
        "{relation} [{provenance}]\nförst sedd {first}\nsenast sedd {last}",
    "Could not read the graph": "Kunde inte läsa grafen",
    "Nothing to export": "Inget att exportera",
    "Collect a seed or show a graph before exporting.": "Samla in en startpunkt eller visa en graf innan du exporterar.",
    "Exported · entities: {entities} · relations: {relations}": "Exporterat · entiteter: {entities} · relationer: {relations}",
    " Values not stored: {count} · listed under graph_update.skipped.":
        " Värden som inte sparades: {count} · finns under graph_update.skipped.",
    "No graph": "Ingen graf",
    "Collect a seed or focus on an entity before asking for an analysis.":
        "Samla in en startpunkt eller fokusera på en entitet innan du ber om en analys.",
}
