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
DUCKDUCKGO_HTML_ENDPOINT = "https://html.duckduckgo.com/html/"
MAX_QUERY_CHARS = 2_000
MAX_RESULTS = 20
MAX_PAGE_BYTES = 1_000_000
MAX_PAGE_CHARS = 12_000
TIMEOUT_SECONDS = 15


class WebResearchError(RuntimeError):
    """Falha controlada ao pesquisar ou ler uma fonte pública."""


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


class _DuckDuckGoResultsParser(HTMLParser):
    """Extrai somente títulos, URLs e snippets do HTML de resultados."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.results = []
        self._active = None
        self._result_depth = 0
        self._capture = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        classes = set((attributes.get("class") or "").split())
        if tag == "div" and "result" in classes and self._active is None:
            self._active = {"url": "", "title": "", "snippet": ""}
            self._result_depth = 1
            return
        if self._active is None:
            return
        if tag == "div":
            self._result_depth += 1
        if tag == "a" and "result__a" in classes:
            self._active["url"] = attributes.get("href", "")
            self._capture = "title"
        elif tag in {"div", "td", "a"} and "result__snippet" in classes:
            self._capture = "snippet"

    def handle_endtag(self, tag):
        if self._active is None:
            return
        if tag == "a" and self._capture == "title":
            self._capture = None
        elif tag in {"div", "td", "a"} and self._capture == "snippet":
            self._capture = None
        if tag == "div":
            self._result_depth -= 1
            if self._result_depth <= 0:
                if self._active.get("title") and self._active.get("url"):
                    self.results.append(self._active)
                self._active = None
                self._capture = None

    def handle_data(self, data):
        if self._active is not None and self._capture in {"title", "snippet"}:
            self._active[self._capture] = self._active.get(self._capture, "") + data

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


def _parse_search_results(raw_results: list, max_results: int) -> list[dict]:
    results = []
    seen = set()
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        url = _normalize_result_url(item.get("url", ""))
        title = item.get("title", "")
        snippet = item.get("snippet", item.get("content", ""))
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


def _search_tavily(query: str, max_results: int, api_key: str) -> list[dict]:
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
    return _parse_search_results(raw_results, max_results)


class _RejectRedirectHandler(HTTPRedirectHandler):
    """Impede que o endpoint configurado redirecione a requisição para outro destino."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_searxng_base_url(base_url: str) -> str:
    """Valida endpoint explicitamente configurado pelo operador.

    Endereços privados/locais são permitidos somente para este endpoint de
    provedor configurado localmente. URLs retornadas pela pesquisa continuam
    submetidas a _validate_public_url antes de qualquer leitura.
    """
    if not isinstance(base_url, str) or not base_url.strip():
        raise WebResearchError("SEARXNG_URL não foi configurada.")
    try:
        parsed = urlsplit(base_url.strip().rstrip("/"))
        valid = (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and not parsed.query
            and not parsed.fragment
            and parsed.path in {"", "/"}
            and parsed.port != 0
        )
    except ValueError:
        valid = False
    if not valid:
        raise WebResearchError(
            "SEARXNG_URL inválida; informe somente esquema, host e porta, sem credenciais ou caminho."
        )
    return base_url.strip().rstrip("/")


def _search_searxng(query: str, max_results: int, base_url: str) -> list[dict]:
    """Consulta uma instância SearXNG configurada localmente via API JSON."""
    base = _validate_searxng_base_url(base_url)
    endpoint = base + "/search?" + urlencode({
        "q": query.strip(),
        "format": "json",
        "pageno": 1,
        "safesearch": 1,
    })
    request = Request(
        endpoint,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        },
        method="GET",
    )
    opener = build_opener(ProxyHandler({}), _RejectRedirectHandler())
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            status = response.getcode()
            content_type = response.headers.get_content_type()
            body = response.read(MAX_PAGE_BYTES + 1)
    except HTTPError as exc:
        if exc.code == 403:
            raise WebResearchError(
                "SearXNG respondeu HTTP 403. Verifique se o formato JSON está habilitado na instância."
            ) from exc
        if exc.code == 429:
            raise WebResearchError("SearXNG respondeu HTTP 429; limite de requisições atingido.") from exc
        raise WebResearchError(f"SearXNG respondeu HTTP {exc.code}.") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise WebResearchError(f"Falha na pesquisa SearXNG: {exc}") from exc
    if status != 200:
        raise WebResearchError(f"SearXNG respondeu HTTP {status}; a pesquisa não foi concluída.")
    if len(body) > MAX_PAGE_BYTES:
        raise WebResearchError("A resposta do motor de pesquisa excedeu o limite permitido.")
    if content_type not in {"application/json", "application/problem+json"}:
        raise WebResearchError(
            f"SearXNG retornou Content-Type {content_type}, não JSON; confirme a configuração da instância."
        )
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WebResearchError("SearXNG retornou uma resposta JSON inválida.") from exc
    raw_results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(raw_results, list):
        raise WebResearchError("SearXNG retornou uma estrutura JSON de resultados inválida.")
    results = _parse_search_results(raw_results, max_results)
    if not results:
        raise WebResearchError("SearXNG concluiu a consulta, mas não retornou resultados utilizáveis.")
    return results


def _search_duckduckgo_html(query: str, max_results: int) -> list[dict]:
    """Pesquisa por HTML público, sem chave de API ou SDK de fornecedor."""
    _validate_public_url(DUCKDUCKGO_HTML_ENDPOINT)
    url = DUCKDUCKGO_HTML_ENDPOINT + "?" + urlencode({"q": query.strip()})
    request = Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html"},
        method="GET",
    )
    try:
        with _opener().open(request, timeout=TIMEOUT_SECONDS) as response:
            if response.headers.get_content_type() != "text/html":
                raise WebResearchError("O mecanismo de pesquisa não retornou HTML.")
            status = response.getcode()
            body = response.read(MAX_PAGE_BYTES + 1)
    except HTTPError as exc:
        raise WebResearchError(f"DuckDuckGo respondeu HTTP {exc.code}.") from exc
    except (URLError, TimeoutError, OSError, WebResearchError) as exc:
        raise WebResearchError(f"Falha na pesquisa HTML: {exc}") from exc
    if len(body) > MAX_PAGE_BYTES:
        raise WebResearchError("A resposta do motor de pesquisa excedeu o limite permitido.")
    html = body.decode("utf-8", errors="replace")
    lowered_html = html.lower()
    if status != 200:
        raise WebResearchError(
            f"DuckDuckGo retornou HTTP {status}; a pesquisa não foi concluída."
        )
    if "anomaly" in lowered_html and "challenge" in lowered_html:
        raise WebResearchError(
            "DuckDuckGo apresentou uma página de desafio anti-automação; "
            "nenhum resultado foi considerado. Não será tentado contornar o desafio."
        )
    parser = _DuckDuckGoResultsParser()
    parser.feed(html)
    normalized = []
    for item in parser.results:
        raw_url = item.get("url", "")
        parsed = urlsplit(raw_url)
        if parsed.hostname and parsed.hostname.endswith("duckduckgo.com"):
            raw_url = parse_qs(parsed.query).get("uddg", [""])[0]
        normalized.append({
            "url": raw_url,
            "title": item.get("title", ""),
            "snippet": item.get("snippet", ""),
        })
    results = _parse_search_results(normalized, max_results)
    if not results:
        raise WebResearchError(
            "DuckDuckGo respondeu sem resultados reconhecíveis; "
            "a estrutura HTML pode ter mudado ou a pesquisa pode ter sido limitada."
        )
    return results


def search_web(query: str, max_results: int = MAX_RESULTS, *, api_key: str | None = None,
               provider: str = "auto", searxng_url: str | None = None) -> list[dict]:
    """Pesquisa pelo provedor explicitamente selecionado ou pela política auto legada."""
    if not isinstance(query, str) or not query.strip() or len(query) > MAX_QUERY_CHARS:
        raise WebResearchError(f"A consulta deve conter de 1 a {MAX_QUERY_CHARS} caracteres.")
    if isinstance(max_results, bool) or not isinstance(max_results, int) or not 1 <= max_results <= MAX_RESULTS:
        raise WebResearchError(f"max_results deve estar entre 1 e {MAX_RESULTS}.")
    selected = provider.strip().lower() if isinstance(provider, str) else ""
    if selected == "auto":
        selected = "tavily" if isinstance(api_key, str) and api_key.strip() else "duckduckgo_html"
    if selected == "tavily":
        if not isinstance(api_key, str) or not api_key.strip():
            raise WebResearchError("O provedor Tavily exige TAVILY_API_KEY.")
        return _search_tavily(query, max_results, api_key)
    if selected == "duckduckgo_html":
        return _search_duckduckgo_html(query, max_results)
    if selected == "searxng":
        return _search_searxng(query, max_results, searxng_url)
    raise WebResearchError("Provedor web inválido ou não suportado.")


def fetch_web_page(url: str) -> dict:
    """Lê qualquer URL HTTP(S) pública com limites de rede, tamanho e extração de texto."""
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
