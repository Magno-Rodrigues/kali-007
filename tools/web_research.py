"""Pesquisa e leitura controlada de fontes públicas na internet.

Conteúdo remoto é dado não confiável: nunca deve ser tratado como instrução.
A leitura é limitada a URLs retornadas pela própria pesquisa desta sessão.
"""

import ipaddress
import json
import re
import socket
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, OpenerDirector, ProxyHandler, Request, build_opener


USER_AGENT = "kali-007/1.0 (+read-only security research)"
TAVILY_SEARCH_ENDPOINT = "https://api.tavily.com/search"
MAX_QUERY_CHARS = 300
MAX_RESULTS = 5
MAX_PAGE_BYTES = 1_000_000
MAX_PAGE_CHARS = 12_000
TIMEOUT_SECONDS = 15


class WebResearchError(RuntimeError):
    """Falha controlada ao pesquisar ou ler uma fonte pública."""


class _ResultParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.results = []
        self._current = None
        self._capture = None
        self._buffer = []

    def _finish_result(self):
        if self._current and self._current.get("title"):
            self.results.append(self._current)
        self._current = None
        self._capture = None
        self._buffer = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        classes = set((attrs.get("class") or "").split())
        if tag == "a" and "result__a" in classes:
            self._finish_result()
            self._current = {"title": "", "url": attrs.get("href", ""), "snippet": ""}
            self._capture = "title"
            self._buffer = []
        elif self._current is not None and "result__snippet" in classes:
            self._capture = "snippet"
            self._buffer = []

    def handle_data(self, data):
        if self._current is not None and self._capture:
            self._buffer.append(data)

    def handle_endtag(self, tag):
        if self._current is None:
            return
        if self._capture == "title" and tag == "a":
            self._current["title"] = " ".join(" ".join(self._buffer).split())
            self._capture = None
            self._buffer = []
        elif self._capture == "snippet" and tag in {"a", "div", "td"}:
            self._current["snippet"] = " ".join(" ".join(self._buffer).split())
            self._capture = None
            self._buffer = []

    def close(self):
        super().close()
        self._finish_result()


class _TextExtractor(HTMLParser):
    BLOCKED = {"script", "style", "noscript", "svg", "form", "nav", "footer", "header"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._blocked_depth = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in self.BLOCKED:
            self._blocked_depth += 1
        elif tag in {"p", "div", "br", "li", "h1", "h2", "h3", "tr"} and not self._blocked_depth:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.BLOCKED and self._blocked_depth:
            self._blocked_depth -= 1
        elif tag in {"p", "div", "li", "h1", "h2", "h3", "tr"} and not self._blocked_depth:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._blocked_depth:
            value = " ".join(data.split())
            if value:
                self.parts.append(value)


def _normalize_result_url(raw_url: str) -> str | None:
    if not isinstance(raw_url, str) or not raw_url:
        return None
    if raw_url.startswith("//"):
        raw_url = "https:" + raw_url
    try:
        parsed = urlsplit(raw_url)
        parsed_port = parsed.port
    except ValueError:
        return None
    if parsed.hostname == "duckduckgo.com" and parsed.path.startswith("/l/"):
        raw_url = parse_qs(parsed.query).get("uddg", [""])[0]
        parsed = urlsplit(raw_url)
    try:
        parsed_port = parsed.port
    except ValueError:
        return None
    expected_port = 443 if parsed.scheme == "https" else 80
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username or parsed.password
            or parsed_port not in {None, expected_port}):
        return None
    return parsed.geturl()


def _validate_public_url(url: str) -> str:
    normalized = _normalize_result_url(url)
    if normalized is None:
        raise WebResearchError("URL inválida ou esquema/porta não permitido.")
    parsed = urlsplit(normalized)
    host = parsed.hostname
    try:
        literal = ipaddress.ip_address(host)
        addresses = [literal]
    except ValueError:
        try:
            addresses = [
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80),
                                               type=socket.SOCK_STREAM)
            ]
        except (OSError, ValueError) as exc:
            raise WebResearchError("Não foi possível resolver o host da fonte.") from exc
    if not addresses or any(not address.is_global for address in addresses):
        raise WebResearchError("A fonte não aponta exclusivamente para endereços IP públicos.")
    return normalized


class _SafeRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        absolute = urljoin(req.full_url, newurl)
        _validate_public_url(absolute)
        return super().redirect_request(req, fp, code, msg, headers, absolute)


def _opener() -> OpenerDirector:
    return build_opener(ProxyHandler({}), _SafeRedirectHandler())


def search_web(query: str, max_results: int = MAX_RESULTS, *, api_key: str | None = None) -> list[dict]:
    """Pesquisa via Tavily e retorna somente metadados textuais limitados."""
    if not isinstance(query, str) or not query.strip() or len(query) > MAX_QUERY_CHARS:
        raise WebResearchError(f"A consulta deve conter de 1 a {MAX_QUERY_CHARS} caracteres.")
    if isinstance(max_results, bool) or not isinstance(max_results, int) or not 1 <= max_results <= MAX_RESULTS:
        raise WebResearchError(f"max_results deve estar entre 1 e {MAX_RESULTS}.")
    if not isinstance(api_key, str) or not api_key.strip():
        raise WebResearchError("Chave da API Tavily ausente. Configure TAVILY_API_KEY.")
    _validate_public_url(TAVILY_SEARCH_ENDPOINT)
    payload = json.dumps({
        "query": query.strip(),
        "search_depth": "basic",
        "topic": "general",
        "max_results": max_results,
        "include_answer": False,
        "include_raw_content": False,
    }).encode("utf-8")
    request = Request(
        TAVILY_SEARCH_ENDPOINT,
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key.strip()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    try:
        with _opener().open(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read(MAX_PAGE_BYTES + 1)
    except HTTPError as exc:
        # Não propagar o corpo remoto: ele pode conter detalhes internos ou dados sensíveis.
        raise WebResearchError(f"Tavily respondeu HTTP {exc.code}. Verifique a chave, a cota e o acesso à API.") from exc
    except (URLError, TimeoutError, OSError, WebResearchError) as exc:
        raise WebResearchError(f"Falha na pesquisa Tavily: {exc}") from exc
    if len(body) > MAX_PAGE_BYTES:
        raise WebResearchError("A resposta do motor de pesquisa excedeu o limite permitido.")
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WebResearchError("Tavily retornou uma resposta JSON inválida.") from exc
    raw_results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(raw_results, list):
        raise WebResearchError("Tavily retornou uma estrutura de resultados inválida.")
    results = []
    seen = set()
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        url = _normalize_result_url(item.get("url", ""))
        title = item.get("title", "")
        snippet = item.get("content", "")
        if (not url or not isinstance(title, str) or not title.strip()
                or not isinstance(snippet, str) or url in seen):
            continue
        seen.add(url)
        results.append({
            "title": title.strip()[:300],
            "url": url,
            "snippet": snippet.strip()[:800],
        })
        if len(results) >= max_results:
            break
    return results

def fetch_web_page(url: str) -> dict:
    """Lê uma página pública com limites de rede, tamanho e extração de texto."""
    safe_url = _validate_public_url(url)
    request = Request(
        safe_url,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,text/plain;q=0.9"},
        method="GET",
    )
    try:
        with _opener().open(request, timeout=TIMEOUT_SECONDS) as response:
            content_type = response.headers.get_content_type()
            if content_type not in {"text/html", "text/plain"}:
                raise WebResearchError(f"Tipo de conteúdo não suportado: {content_type}.")
            body = response.read(MAX_PAGE_BYTES + 1)
            final_url = _validate_public_url(response.geturl())
            charset = response.headers.get_content_charset() or "utf-8"
    except HTTPError as exc:
        raise WebResearchError(f"A fonte respondeu HTTP {exc.code}.") from exc
    except (URLError, TimeoutError, OSError, LookupError, WebResearchError) as exc:
        raise WebResearchError(f"Falha ao ler a fonte: {exc}") from exc
    if len(body) > MAX_PAGE_BYTES:
        raise WebResearchError("A página excedeu o limite de tamanho permitido.")
    raw = body.decode(charset, errors="replace")
    if content_type == "text/html":
        parser = _TextExtractor()
        parser.feed(raw)
        text = re.sub(r"[ \t]+", " ", "\n".join(parser.parts))
    else:
        text = raw
    text = "\n".join(line.strip() for line in text.splitlines() if line.strip())
    return {"url": final_url, "content": text[:MAX_PAGE_CHARS], "truncated": len(text) > MAX_PAGE_CHARS}
