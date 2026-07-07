"""Serwer MCP dla Shodan.IO oparty o FastMCP i oficjalna biblioteke shodan-python.

Klucz API pobierany jest wylacznie ze zmiennej srodowiskowej SHODAN_API_KEY.
"""

import os

import shodan
from dotenv import load_dotenv
from fastmcp import FastMCP

load_dotenv()

mcp = FastMCP(name="shodan")

# Mapowanie parametrow tool-a na filtry (dorki) Shodan.
# Klucz = nazwa parametru funkcji, wartosc = nazwa filtra w skladni Shodan.
_FILTERS = {
    "org": "org",
    "hostname": "hostname",
    "net": "net",
    "ip": "ip",
    "port": "port",
    "country": "country",
    "city": "city",
    "product": "product",
    "version": "version",
    "os": "os",
    "asn": "asn",
    "isp": "isp",
    "title": "http.title",
    "http_status": "http.status",
    "ssl": "ssl",
    "vuln": "vuln",
    "tag": "tag",
    "after": "after",
    "before": "before",
    "has_screenshot": "has_screenshot",
}


def _get_client() -> shodan.Shodan:
    """Tworzy klienta Shodan na podstawie SHODAN_API_KEY.

    Rzuca RuntimeError, jesli klucz nie jest ustawiony.
    """
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        raise RuntimeError("Brak SHODAN_API_KEY w srodowisku")
    return shodan.Shodan(key)


def _fmt(value) -> str:
    """Formatuje wartosc filtra; owija w cudzyslowy gdy zawiera spacje."""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value)
    if " " in text:
        return '"' + text.replace('"', '\\"') + '"'
    return text


def _build_query(query: str = "", **filters) -> str:
    """Sklada finalne zapytanie Shodan z wolnego tekstu i filtrow-dorkow.

    Filtry o wartosci None sa pomijane. Wartosci ze spacjami sa cytowane.
    """
    parts = []
    base = (query or "").strip()
    if base:
        parts.append(base)
    for param, value in filters.items():
        if value is None:
            continue
        dork = _FILTERS.get(param, param)
        parts.append(f"{dork}:{_fmt(value)}")
    return " ".join(parts)


def _parse_facets(facets: str | None):
    """Zamienia string typu 'port:10,org:5' na liste akceptowana przez biblioteke."""
    if not facets:
        return None
    result = [item.strip() for item in facets.split(",") if item.strip()]
    return result or None


def _trim(match: dict) -> dict:
    """Wybiera kluczowe pola z rekordu Shodan, aby ograniczyc rozmiar odpowiedzi."""
    location = match.get("location") or {}
    trimmed = {
        "ip_str": match.get("ip_str"),
        "port": match.get("port"),
        "transport": match.get("transport"),
        "hostnames": match.get("hostnames"),
        "domains": match.get("domains"),
        "org": match.get("org"),
        "isp": match.get("isp"),
        "asn": match.get("asn"),
        "os": match.get("os"),
        "product": match.get("product"),
        "version": match.get("version"),
        "location": {
            "country_code": location.get("country_code"),
            "country_name": location.get("country_name"),
            "city": location.get("city"),
        },
        "timestamp": match.get("timestamp"),
    }
    http = match.get("http") or {}
    if http.get("title"):
        trimmed["http_title"] = http["title"]
    data = match.get("data")
    if data:
        trimmed["data"] = data[:500]
    return trimmed


@mcp.tool
def search(
    query: str = "",
    org: str | None = None,
    hostname: str | None = None,
    net: str | None = None,
    ip: str | None = None,
    port: int | None = None,
    country: str | None = None,
    city: str | None = None,
    product: str | None = None,
    version: str | None = None,
    os: str | None = None,
    asn: str | None = None,
    isp: str | None = None,
    title: str | None = None,
    http_status: int | None = None,
    ssl: str | None = None,
    vuln: str | None = None,
    tag: str | None = None,
    after: str | None = None,
    before: str | None = None,
    has_screenshot: bool | None = None,
    page: int = 1,
    facets: str | None = None,
    raw: bool = False,
) -> dict:
    """Wyszukiwanie w Shodan. Laczy wolny 'query' z opcjonalnymi filtrami-dorkami.

    Parametry:
        query: wolny tekst zapytania (np. "nginx"). Moze byc pusty, jesli podano filtry.
        org: filtr org: (organizacja / wlasciciel).
        hostname: filtr hostname:.
        net: filtr net: (zakres CIDR, np. 1.2.3.0/24).
        ip: filtr ip:.
        port: filtr port:.
        country: filtr country: (kod ISO, np. PL).
        city: filtr city:.
        product: filtr product: (np. nginx).
        version: filtr version:.
        os: filtr os:.
        asn: filtr asn: (np. AS12345).
        isp: filtr isp:.
        title: filtr http.title:.
        http_status: filtr http.status:.
        ssl: filtr ssl:.
        vuln: filtr vuln: (wymaga odpowiedniego planu Shodan).
        tag: filtr tag:.
        after: filtr after: (data dd/mm/yyyy).
        before: filtr before: (data dd/mm/yyyy).
        has_screenshot: filtr has_screenshot:.
        page: numer strony wynikow (100 wynikow na strone).
        facets: agregacje, np. "port:10,org:5".
        raw: gdy True zwraca pelny surowy JSON z Shodan zamiast przycietego.

    Zwraca slownik z liczba wynikow (total), lista dopasowan (matches) oraz facets.
    """
    q = _build_query(
        query,
        org=org,
        hostname=hostname,
        net=net,
        ip=ip,
        port=port,
        country=country,
        city=city,
        product=product,
        version=version,
        os=os,
        asn=asn,
        isp=isp,
        title=title,
        http_status=http_status,
        ssl=ssl,
        vuln=vuln,
        tag=tag,
        after=after,
        before=before,
        has_screenshot=has_screenshot,
    )
    if not q:
        return {"error": "Podaj 'query' lub co najmniej jeden filtr"}

    try:
        api = _get_client()
        results = api.search(q, page=page, facets=_parse_facets(facets))
    except RuntimeError as exc:
        return {"error": str(exc)}
    except shodan.APIError as exc:
        return {"error": f"Shodan API: {exc}", "query": q}

    if raw:
        return results

    matches = results.get("matches", [])
    return {
        "query": q,
        "total": results.get("total"),
        "page": page,
        "returned": len(matches),
        "matches": [_trim(m) for m in matches],
        "facets": results.get("facets"),
    }


@mcp.tool
def host(
    ip: str,
    history: bool = False,
    minify: bool = False,
    raw: bool = False,
) -> dict:
    """Zwraca szczegolowe informacje o adresie IP z bazy Shodan.

    Parametry:
        ip: adres IP do sprawdzenia.
        history: gdy True zwraca pelna historie banerow (a nie tylko ostatnie).
        minify: gdy True prosi Shodan o okrojony zestaw danych (szybciej, mniej pol).
        raw: gdy True zwraca pelny surowy JSON z Shodan zamiast przycietego.

    Zwraca slownik z danymi hosta (org, isp, asn, lokalizacja, porty, tagi, podatnosci)
    oraz lista wykrytych uslug (services).
    """
    if not (ip or "").strip():
        return {"error": "Podaj 'ip'"}

    try:
        api = _get_client()
        result = api.host(ip.strip(), history=history, minify=minify)
    except RuntimeError as exc:
        return {"error": str(exc)}
    except shodan.APIError as exc:
        return {"error": f"Shodan API: {exc}", "ip": ip}

    if raw:
        return result

    services = result.get("data", [])
    return {
        "ip_str": result.get("ip_str"),
        "ports": result.get("ports"),
        "hostnames": result.get("hostnames"),
        "domains": result.get("domains"),
        "org": result.get("org"),
        "isp": result.get("isp"),
        "asn": result.get("asn"),
        "os": result.get("os"),
        "location": {
            "country_code": result.get("country_code"),
            "country_name": result.get("country_name"),
            "city": result.get("city"),
        },
        "tags": result.get("tags"),
        "vulns": result.get("vulns"),
        "last_update": result.get("last_update"),
        "services_count": len(services),
        "services": [_trim(s) for s in services],
    }


if __name__ == "__main__":
    mcp.run()
