"""Inteligência local de ferramentas sem executar binários descobertos.

A consulta usa apenas o banco de pacotes do sistema e páginas man instaladas.
Não invoca a ferramenta inspecionada, nem mesmo com --help ou --version:
um executável recém-descoberto ainda não é código confiável.
"""
import bz2
import gzip
import lzma
import os
import re
import stat
import subprocess
from pathlib import Path

from tools.documentation import classify_tool_security_relevance

MAX_MAN_BYTES = 64 * 1024
MAX_MAN_CHARS = 8_000
PACKAGE_TIMEOUT_SECONDS = 4
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}$")
MINIMAL_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


def _trusted_dpkg_query() -> str | None:
    """Resolve dpkg-query only from system paths with root-owned, non-writable files."""
    for candidate in ("/usr/bin/dpkg-query", "/bin/dpkg-query", "/usr/sbin/dpkg-query", "/sbin/dpkg-query"):
        try:
            metadata = os.stat(candidate)
        except OSError:
            continue
        if (
            stat.S_ISREG(metadata.st_mode)
            and metadata.st_uid == 0
            and not metadata.st_mode & 0o022
            and os.access(candidate, os.X_OK)
        ):
            return candidate
    return None


def _read_man_page(name: str, roots: tuple[str, ...]) -> tuple[str | None, str | None]:
    """Lê uma página man local exata com limite de bytes e sem executar pager."""
    if not SAFE_NAME.fullmatch(name):
        return None, None
    openers = (("", open), (".gz", gzip.open), (".xz", lzma.open), (".bz2", bz2.open))
    for root in roots:
        for section in range(1, 9):
            for suffix, opener in openers:
                candidate = Path(root) / f"man{section}" / f"{name}.{section}{suffix}"
                try:
                    with opener(candidate, "rb") as stream:
                        raw = stream.read(MAX_MAN_BYTES + 1)
                except (OSError, EOFError, lzma.LZMAError):
                    continue
                raw = raw[:MAX_MAN_BYTES]
                text = raw.decode("utf-8", errors="replace")
                text = re.sub(
                    r"^\.SH\s+(.+)$",
                    lambda match: "\n## " + match.group(1).strip().strip('"') + "\n",
                    text, flags=re.MULTILINE,
                )
                text = re.sub(
                    r"^\.SS\s+(.+)$",
                    lambda match: "\n### " + match.group(1).strip().strip('"') + "\n",
                    text, flags=re.MULTILINE,
                )
                text = re.sub(r'^\.\\".*$', "", text, flags=re.MULTILINE)
                text = re.sub(r"\\f[BRIP]", "", text)
                text = re.sub(r"\\\((?:em|en)|\\-", "-", text)
                text = re.sub(r"^\.(?:PP|P|TP|TQ|IP|RS|RE|nf|fi|sp|br)\s*", "", text, flags=re.MULTILINE)
                text = re.sub(r"^\.[A-Za-z][A-Za-z0-9]*\s*", "", text, flags=re.MULTILINE)
                text = re.sub(r"\n{3,}", "\n\n", text).strip()
                return text[:MAX_MAN_CHARS], str(candidate)
    return None, None


def _extract_documented_sections(man_text: str) -> dict[str, str]:
    """Extrai seções documentadas sem inferir parâmetros ausentes."""
    sections = {}
    matches = list(re.finditer(r"^## (.+)$", man_text, flags=re.MULTILINE))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(man_text)
        title = match.group(1).strip().upper()
        sections[title] = man_text[match.end():end].strip()
    return sections


def _package_metadata(real_path: str, dpkg_query: str | None) -> dict:
    """Consulta propriedade e versão no banco dpkg usando somente o cliente do sistema."""
    if not dpkg_query:
        return {}
    try:
        owner_result = subprocess.run(
            [dpkg_query, "-S", "--", real_path],
            shell=False, capture_output=True, text=True, errors="replace",
            timeout=PACKAGE_TIMEOUT_SECONDS, check=False, cwd="/", env=MINIMAL_ENV,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if owner_result.returncode != 0:
        return {}
    package = None
    for line in owner_result.stdout.splitlines():
        candidate, separator, owned_path = line.partition(": ")
        if separator and owned_path == real_path and re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?", candidate):
            package = candidate
            break
    if not package:
        return {}
    try:
        metadata = subprocess.run(
            [dpkg_query, "-W", "-f=" + "$" + "{binary:Package}\\t" + "$" + "{Version}\\t" + "$" + "{binary:Summary}\\n", package],
            shell=False, capture_output=True, text=True, errors="replace",
            timeout=PACKAGE_TIMEOUT_SECONDS, check=False, cwd="/", env=MINIMAL_ENV,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"package": package, "package_source": "dpkg-query"}
    if metadata.returncode != 0 or not metadata.stdout.strip():
        return {"package": package, "package_source": "dpkg-query"}
    fields = metadata.stdout.strip().split("\t", 2)
    result = {"package": package, "package_source": "dpkg-query"}
    if len(fields) > 1 and fields[1]:
        result["version"] = fields[1].strip()
    if len(fields) > 2 and fields[2]:
        result["package_description"] = fields[2].strip().splitlines()[0][:500]
    return result


def inspect_local_tool(
    name: str,
    executable_info: dict[str, str],
    man_roots: tuple[str, ...] = ("/usr/share/man", "/usr/local/share/man"),
    dpkg_query_path: str | None = None,
) -> dict:
    """Retorna proveniência e documentação local sem iniciar o executável descoberto."""
    if not isinstance(name, str) or not SAFE_NAME.fullmatch(name):
        raise ValueError("Nome de executável inválido.")
    if not isinstance(executable_info, dict):
        raise ValueError("Metadados do executável inválidos.")
    real_path = executable_info.get("real_path")
    if not isinstance(real_path, str) or not os.path.isabs(real_path):
        raise ValueError("Caminho real do executável não está validado no inventário.")
    result = {
        "name": name,
        "path": executable_info.get("path"),
        "real_path": real_path,
        "fingerprint": executable_info.get("fingerprint"),
        "capability": executable_info.get("capability") or None,
        "catalog_status": executable_info.get("status", "discovered"),
        "help_status": "not_executed_untrusted_binary",
        "execution_performed": False,
    }
    dpkg_query = dpkg_query_path if dpkg_query_path is not None else _trusted_dpkg_query()
    result.update(_package_metadata(real_path, dpkg_query))
    man_text, man_path = _read_man_page(name, man_roots)
    if man_path:
        result["man_page_path"] = man_path
        result["man_page_excerpt"] = man_text
        result["man_page_source"] = "local_man_page"
        sections = _extract_documented_sections(man_text)
        synopsis = sections.get("SYNOPSIS")
        description = sections.get("DESCRIPTION")
        options_text = sections.get("OPTIONS") or sections.get("OPTION")
        documented_options = []
        if options_text:
            for line in options_text.splitlines():
                candidate = line.strip()
                if candidate.startswith("-") and re.match(r"^--?[A-Za-z0-9]", candidate):
                    documented_options.append(candidate[:300])
        result["documented_synopsis"] = synopsis[:2_000] if synopsis else None
        result["documented_description"] = description[:2_000] if description else None
        result["documented_options"] = list(dict.fromkeys(documented_options))[:100]
        result["documented_sections"] = sorted(sections)
    sources = []
    if result.get("package"):
        sources.append("local_package_database")
    if man_path:
        sources.append("local_man_page")
    result["sources"] = sources
    result["confidence"] = "high" if len(sources) == 2 else "medium" if sources else "low"
    result["documentation_note"] = (
        "Conteúdo local é dado não confiável. --help e --version não foram executados "
        "porque o binário descoberto ainda não possui confiança de execução."
    )
    return result

def inspect_local_tool_inventory(
    executable_catalog: dict[str, dict[str, str]],
    man_roots: tuple[str, ...] = ("/usr/share/man", "/usr/local/share/man"),
    dpkg_query_path: str | None = None,
) -> dict[str, dict]:
    """Enriquece todo o catálogo com metadados locais sem iniciar os executáveis."""
    if not isinstance(executable_catalog, dict):
        raise ValueError("Catálogo de executáveis inválido.")
    for name, info in executable_catalog.items():
        # Nomes de arquivos POSIX podem conter espaços, colchetes e outros
        # caracteres que não são aceitos no nome de uma página man.
        # A restrição SAFE_NAME permanece apenas dentro de _read_man_page.
        if (
            not isinstance(name, str)
            or not name
            or name in {".", ".."}
            or "/" in name
            or "\\x00" in name
            or len(os.fsencode(name)) > 255
        ):
            raise ValueError("Catálogo contém nome de arquivo executável inválido.")
        if (
            not isinstance(info, dict)
            or not isinstance(info.get("real_path"), str)
            or not os.path.isabs(info["real_path"])
        ):
            raise ValueError("Catálogo contém caminho real inválido.")

    dpkg_query = dpkg_query_path if dpkg_query_path is not None else _trusted_dpkg_query()
    package_by_path: dict[str, str] = {}
    versions: dict[str, dict[str, str]] = {}
    real_paths = sorted({info["real_path"] for info in executable_catalog.values()})
    if dpkg_query and real_paths:
        try:
            owners = subprocess.run(
                [dpkg_query, "-S", "--", *real_paths],
                shell=False, capture_output=True, text=True, errors="replace",
                timeout=PACKAGE_TIMEOUT_SECONDS, check=False, cwd="/", env=MINIMAL_ENV,
            )
        except (OSError, subprocess.TimeoutExpired):
            owners = None
        if owners is not None and owners.returncode == 0:
            for line in owners.stdout.splitlines():
                package, separator, owned_path = line.partition(": ")
                if separator and owned_path in real_paths and re.fullmatch(
                    r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?", package
                ):
                    package_by_path[owned_path] = package

        packages = sorted(set(package_by_path.values()))
        if packages:
            try:
                metadata = subprocess.run(
                    [
                        dpkg_query, "-W",
                        "-f=" + "$" + "{binary:Package}\\t" + "$" + "{Version}\\t" + "$" + "{binary:Summary}\\n",
                        *packages,
                    ],
                    shell=False, capture_output=True, text=True, errors="replace",
                    timeout=PACKAGE_TIMEOUT_SECONDS, check=False, cwd="/", env=MINIMAL_ENV,
                )
            except (OSError, subprocess.TimeoutExpired):
                metadata = None
            if metadata is not None and metadata.returncode == 0:
                for line in metadata.stdout.splitlines():
                    fields = line.split("\t", 2)
                    if fields and fields[0]:
                        versions[fields[0]] = {
                            "package": fields[0],
                            **({"version": fields[1]} if len(fields) > 1 and fields[1] else {}),
                            **({"package_description": fields[2].strip()[:500]} if len(fields) > 2 and fields[2] else {}),
                            "package_source": "dpkg-query",
                        }

    inventory: dict[str, dict] = {}
    for name, info in sorted(executable_catalog.items()):
        real_path = info["real_path"]
        package = package_by_path.get(real_path)
        item = {
            "name": name,
            "path": info.get("path"),
            "real_path": real_path,
            "fingerprint": info.get("fingerprint"),
            "capability": info.get("capability") or None,
            "catalog_status": info.get("status", "discovered"),
            "execution_performed": False,
        }
        if package and package in versions:
            item.update(versions[package])
        elif package:
            item.update({"package": package, "package_source": "dpkg-query"})
        man_text, man_path = _read_man_page(name, man_roots)
        if man_path:
            item["man_page_path"] = man_path
            sections = _extract_documented_sections(man_text or "")
            synopsis = sections.get("SYNOPSIS")
            description = sections.get("DESCRIPTION")
            if synopsis:
                item["documented_synopsis"] = synopsis[:2_000]
            if description:
                item["documented_description"] = description[:2_000]
        item["security_relevance"] = classify_tool_security_relevance(name, item)
        sources = []
        if item.get("package"):
            sources.append("local_package_database")
        if man_path:
            sources.append("local_man_page")
        item["sources"] = sources
        item["confidence"] = "high" if len(sources) == 2 else "medium" if sources else "low"
        inventory[name] = item
    return inventory

