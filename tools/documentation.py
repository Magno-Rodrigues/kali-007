"""Busca e classificação de documentação local para ferramentas Kali.

A busca é somente leitura: percorre fontes documentais instaladas sem iniciar
executáveis, pagers, scripts de instalação ou comandos de ferramenta.
Todo conteúdo encontrado é tratado como dado não confiável.
"""
import bz2
import gzip
import lzma
import os
import re
from pathlib import Path

DEFAULT_DOCUMENTATION_ROOTS = (
    "/usr/share",
    "/usr/local/share",
    "/usr/local/doc",
    "/usr/local/man",
    "/usr/local/info",
    "/opt",
    str(Path.home() / "Documents"),
    str(Path.home() / "docs"),
    str(Path.home() / "doc"),
    str(Path.home() / ".local/share"),
    str(Path.home() / ".local/doc"),
    str(Path.home() / ".local/man"),
    str(Path.home() / ".local/info"),
)
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_MATCHES = 100
TEXT_SUFFIXES = {
    ".1", ".2", ".3", ".4", ".5", ".6", ".7", ".8",
    ".txt", ".md", ".rst", ".html", ".htm", ".xml", ".info",
    ".conf", ".cfg", ".ini", ".yaml", ".yml", ".json",
}
PENTEST_CATEGORIES = {
    "reconhecimento": ("reconnaissance", "recon", "port scan", "port scanner", "network scanner", "network exploration", "network mapper", "host discovery", "service detection"),
    "web": ("web application", "web vulnerability", "http scanner", "web scanner", "web application security", "web server scanner", "website fingerprinting", "web application security testing"),
    "vulnerabilidades": ("vulnerability scanner", "vulnerability assessment", "exploit", "exploitation framework"),
    "senhas": ("password audit", "password cracking", "credential audit", "hash cracking"),
    "forense": ("digital forensics", "forensic", "disk analysis", "memory analysis"),
    "wireless": ("wireless security", "wifi security", "802.11", "wireless auditing"),
    "sniffing": ("packet analyzer", "packet capture", "traffic analysis", "network sniffer"),
    "sqli": ("sql injection", "database injection"),
    "fuzzing": ("fuzzing", "fuzzer", "protocol fuzz"),
    "enumeração": ("enumeration", "directory enumeration", "user enumeration", "service enumeration"),
}
GENERIC_SECURITY_TERMS = (
    "penetration test", "penetration testing", "pentest", "security assessment",
    "security testing", "offensive security", "red team", "ethical hacking",
)


def _read_text(path: Path) -> str:
    opener = open
    name = path.name.lower()
    if name.endswith(".gz"):
        opener = gzip.open
    elif name.endswith(".xz"):
        opener = lzma.open
    elif name.endswith(".bz2"):
        opener = bz2.open
    with opener(path, "rb") as stream:
        raw = stream.read(MAX_DOCUMENT_BYTES + 1)
    if len(raw) > MAX_DOCUMENT_BYTES:
        raw = raw[:MAX_DOCUMENT_BYTES]
    return raw.decode("utf-8", errors="replace")


def _iter_document_files(roots):
    for root in roots:
        base = Path(root)
        if not base.exists() or not base.is_dir():
            continue
        for directory, dirnames, filenames in os.walk(base, followlinks=False):
            excluded = {"wordlists", "seclists", "dictionaries", "fonts", "icons", "pixmaps", "locale", "locales", "zoneinfo", "sounds", "backgrounds", "node_modules"}
            dirnames[:] = sorted(name for name in dirnames if name not in {".git", "__pycache__"} and name.lower() not in excluded)
            for filename in sorted(filenames):
                path = Path(directory) / filename
                lowered = filename.lower()
                if lowered.endswith((".gz", ".xz", ".bz2")):
                    lowered = lowered.rsplit(".", 1)[0]
                if (Path(lowered).suffix in TEXT_SUFFIXES or "/man" in str(path)
                        or lowered.startswith(("readme", "changelog", "changes", "news", "copyright", "install"))):
                    yield path


def search_local_documentation(query: str, roots=DEFAULT_DOCUMENTATION_ROOTS, max_results: int = MAX_MATCHES) -> dict:
    """Pesquisa texto e nomes em toda a árvore documental local configurada."""
    if not isinstance(query, str) or not query.strip():
        raise ValueError("A consulta documental não pode ser vazia.")
    if isinstance(max_results, bool) or not isinstance(max_results, int) or max_results < 1:
        raise ValueError("max_results deve ser um inteiro positivo.")
    terms = [term.lower() for term in re.findall(r"[\w.+-]+", query) if len(term) > 1]
    if not terms:
        raise ValueError("A consulta não contém termos pesquisáveis.")
    results = []
    scanned = 0
    for path in _iter_document_files(roots):
        scanned += 1
        try:
            if path.is_symlink() or not path.is_file():
                continue
            name_match = sum(term in path.name.lower() for term in terms)
            text = _read_text(path)
            lowered = text.lower()
            score = name_match * 3 + sum(lowered.count(term) for term in terms)
            if not score:
                continue
            lines = text.splitlines()
            excerpts = []
            for index, line in enumerate(lines):
                if any(term in line.lower() for term in terms):
                    excerpts.append(" ".join(line.split())[:500])
                    if len(excerpts) == 4:
                        break
            results.append({
                "path": str(path),
                "score": score,
                "filename_match": bool(name_match),
                "excerpts": excerpts,
                "source": "local_documentation",
            })
        except (OSError, EOFError, lzma.LZMAError):
            continue
    results.sort(key=lambda item: (-item["score"], item["path"]))
    return {
        "query": query,
        "roots_searched": list(roots),
        "documents_scanned": scanned,
        "match_count": len(results),
        "results": results[:max_results],
        "truncated": len(results) > max_results,
        "execution_performed": False,
        "untrusted_local_content": True,
    }


def classify_tool_security_relevance(name: str, metadata: dict) -> dict:
    """Classifica relevância provável para pentest com evidências textuais rastreáveis."""
    fields = [
        name,
        metadata.get("package", ""),
        metadata.get("package_description", ""),
        metadata.get("documented_description", ""),
        metadata.get("documented_synopsis", ""),
        metadata.get("man_page_excerpt", ""),
    ]
    corpus = " ".join(str(value) for value in fields if value).lower()
    categories = []
    evidence = []
    for category, keywords in PENTEST_CATEGORIES.items():
        hits = [keyword for keyword in keywords if keyword in corpus]
        if hits:
            categories.append(category)
            evidence.extend(hits[:3])
    generic_hits = [term for term in GENERIC_SECURITY_TERMS if term in corpus]
    if generic_hits and not categories:
        categories.append("segurança ofensiva")
    if categories:
        classification = "pentest_relevante"
        confidence = "high" if len(categories) >= 2 or generic_hits else "medium"
    else:
        classification = "nao_classificado_como_pentest"
        confidence = "low"
    return {
        "classification": classification,
        "categories": categories,
        "evidence_terms": list(dict.fromkeys(evidence + generic_hits)),
        "confidence": confidence,
        "basis": "package_name_and_description_plus_local_man_documentation",
        "execution_performed": False,
        "note": "Classificação heurística para priorização; confirme a finalidade na documentação oficial antes de operar.",
    }
