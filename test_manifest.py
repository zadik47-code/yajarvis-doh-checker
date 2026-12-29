#!/usr/bin/env python3
"""Проверка plugin.json и Lua-пакета doh-checker под YaJarvis 0.11.8."""
import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VALID_CATEGORIES = {
    "assistant", "home", "media", "info", "productivity",
    "dev", "fun", "system", "other",
}
VALID_ICONS = {
    "puzzle", "shield", "cloud", "wifi", "home", "bolt", "music", "radio",
    "mic", "speaker", "voice", "moon", "heart", "search", "tune", "link",
    "list", "refresh", "play", "done",
}
ALLOWED_PROVIDES = {
    "tools", "commands", "events", "llm", "stt", "local_stt", "tts", "music",
}
ALLOWED_LUA_PERMISSIONS = {
    "commands", "tools", "events", "say", "ask", "transcribe",
    "network", "storage", "timers", "plugins", "spectrum", "udp",
    "station_diagnostics", "dialog",
}
VALID_SETTING_TYPES = {
    "text", "textarea", "password", "bool", "select", "number", "range",
    "table", "repeater", "sequence",
}
OFFICIAL_IDS = {
    "chatgpt", "openai", "gemini", "grok", "elevenlabs", "homeassistant",
    "yandexhome", "smartlife", "xiaomi", "vpn", "youtube", "training", "vosk",
    "yandex-music", "telegram", "weather", "currency", "dice",
}
CORE_TOOLS = {
    "smart_home", "play_music", "music_control", "alice_command",
    "recall_conversation", "edit_memory", "switch_profile", "review_current_wake",
    "home_assistant", "xiaomi_home", "smart_life",
}
EXPECTED_TOOLS = {"dns_check_ai", "dns_check_one", "dns_switch", "dns_list"}
DNS_LIST = [
    "dns.dns-ai.ru", "dns.comss.one", "dns.geodema.love", "xbox-dns.ru",
    "dns.adguard-dns.com", "dns.geohide.ru", "dns.wlrus.cfd", "free.shecan.ir",
    "d.webshiftvpn.ru", "dns.semqka.xyz", "dns.magicdns.ru", "supercell.xbox-dns.ru",
]


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def valid_id(value):
    return isinstance(value, str) and 2 <= len(value) <= 32 and re.fullmatch(
        r"[a-z0-9][a-z0-9-]*", value
    ) is not None


def valid_key(key):
    return isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", key) is not None


def check_setting_basic(s, depth=0):
    if not isinstance(s, dict):
        fail("элемент settings должен быть объектом")
    key = s.get("key", "")
    if not valid_key(key):
        fail(f"некорректный ключ settings: {key!r}")
    if not str(s.get("label", "")).strip():
        fail(f"settings.{key}: пустой label")
    if "description" in s:
        fail(f"settings.{key}: поле description не из схемы, есть label/hint")
    kind = s.get("type", "")
    if kind not in VALID_SETTING_TYPES:
        fail(f"settings.{key}: неизвестный тип {kind!r}")
    if depth > 0 and kind == "password":
        fail(f"settings.{key}: password внутри коллекций запрещён")
    if kind == "number":
        lo, hi = s.get("min"), s.get("max")
        if lo is None or hi is None or hi <= lo:
            fail(f"settings.{key}: нужны корректные min/max")
        default = s.get("default")
        if not isinstance(default, (int, float)):
            fail(f"settings.{key}: default для number должен быть числом")
        if default < lo or default > hi:
            fail(f"settings.{key}: default вне диапазона min..max")
    if kind == "select":
        options = s.get("options")
        if not isinstance(options, list) or not options or not all(
            isinstance(o, str) and o for o in options
        ):
            fail(f"settings.{key}: select должен иметь непустой список options")
        if s.get("default") not in options:
            fail(f"settings.{key}: default должен входить в options")
    if kind in ("table", "repeater", "sequence"):
        if depth >= 3:
            fail(f"settings.{key}: слишком глубокая вложенность коллекций")
        fields = s.get("fields")
        if not isinstance(fields, list) or not fields:
            fail(f"settings.{key}: коллекция должна объявлять непустой fields")
        seen = set()
        for sub in fields:
            check_setting_basic(sub, depth + 1)
            subkey = sub.get("key")
            if subkey in seen:
                fail(f"settings.{key}: повторный ключ поля {subkey!r}")
            seen.add(subkey)
        for col in s.get("columns", []):
            if not isinstance(col, dict) or col.get("key") not in seen:
                fail(f"settings.{key}: колонка {col!r} не найдена в fields")
        max_items = s.get("max_items")
        if max_items is not None and (not isinstance(max_items, int) or max_items < 1 or max_items > 200):
            fail(f"settings.{key}: max_items должен быть 1..200")


def main():
    manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
    main_name = manifest.get("main")
    main_lua = ROOT / main_name if isinstance(main_name, str) else None
    if not main_lua or not main_lua.is_file():
        fail(f"нет файла {main_name!r}")
    if main_lua.stat().st_size > 512 * 1024:
        fail("main.lua больше 512 КБ")

    pid = manifest.get("id")
    if not valid_id(pid) or pid in OFFICIAL_IDS:
        fail(f"некорректный или зарезервированный id {pid!r}")
    if pid != "doh-checker":
        fail(f"ожидается id doh-checker, получено {pid!r}")
    for field in ("name", "version", "description", "author"):
        if not str(manifest.get(field, "")).strip():
            fail(f"пустое поле {field}")
    if manifest.get("author") != "zadik47-code":
        fail(f"author должен быть zadik47-code: {manifest.get('author')!r}")
    if not re.fullmatch(r"\d+\.\d+\.\d+", str(manifest.get("version", ""))):
        fail("version должен быть SemVer")
    if manifest.get("kind") != "lua" or manifest.get("main") != "main.lua":
        fail("ожидается kind=lua и main=main.lua")
    if manifest.get("api") != 1:
        fail("для Lua ожидается api=1")
    if manifest.get("category") not in VALID_CATEGORIES:
        fail(f"некорректная category {manifest.get('category')!r}")
    if manifest.get("icon") not in VALID_ICONS:
        fail(f"некорректная icon {manifest.get('icon')!r}")
    if manifest.get("homepage") != "https://github.com/zadik47-code/yajarvis-doh-checker":
        fail("homepage должен указывать на репозиторий zadik47-code/yajarvis-doh-checker")
    min_core = manifest.get("min_core", "")
    if not re.fullmatch(r"\d+\.\d+\.\d+", min_core) or tuple(
        map(int, min_core.split("."))
    ) > (0, 11, 8) or tuple(map(int, min_core.split("."))) < (0, 11, 2):
        fail(f"min_core {min_core!r} должен быть 0.11.2..0.11.8")

    provides = manifest.get("provides", [])
    if not isinstance(provides, list) or set(provides) != {"commands", "tools"}:
        fail(f"provides должен быть ['commands', 'tools']: {provides!r}")
    if not set(provides) <= ALLOWED_PROVIDES:
        fail(f"неизвестные provides: {provides!r}")
    permissions = manifest.get("permissions", [])
    expected_permissions = {"commands", "tools", "network", "plugins", "storage"}
    if not isinstance(permissions, list) or set(permissions) != expected_permissions:
        fail(f"permissions должны быть ровно {sorted(expected_permissions)}: {permissions!r}")
    if len(permissions) != len(expected_permissions):
        fail("permissions не должны содержать повторов")
    extra = set(permissions) - ALLOWED_LUA_PERMISSIONS
    if extra:
        fail(f"неизвестные permissions: {sorted(extra)}")
    if "network" not in permissions:
        fail("нужен permission network")
    allow = manifest.get("network_allow", [])
    if not isinstance(allow, list) or sorted(allow) != sorted(DNS_LIST):
        fail(f"network_allow должен содержать ровно 12 DoH-хостов: {allow!r}")
    if "entry" in manifest:
        fail("устаревшее поле entry: нужно main")
    if "title" in manifest:
        fail("поле title не из схемы: для названия используется name")
    if "tools" in manifest:
        fail("инструменты должны быть в main.lua, а не в plugin.json")

    settings = manifest.get("settings", [])
    if not isinstance(settings, list) or not settings:
        fail("settings должен быть непустым массивом")
    by_key = {}
    for s in settings:
        check_setting_basic(s)
        key = s.get("key")
        if key in by_key:
            fail(f"повторный ключ settings: {key!r}")
        by_key[key] = s
        if not str(s.get("hint", "")).strip():
            fail(f"settings.{key}: пустой hint")
    if set(by_key) != {"active_dns", "check_mode", "check_domain", "timeout_ms", "send_tg_report"}:
        fail(f"неожиданный набор настроек: {sorted(by_key)}")

    active = by_key["active_dns"]
    if active.get("type") != "select" or sorted(active.get("options", [])) != sorted(DNS_LIST):
        fail("active_dns должен быть select со списком DoH-хостов")
    mode = by_key["check_mode"]
    if mode.get("type") != "select" or set(mode.get("options", [])) != {"ai", "single"}:
        fail("check_mode должен быть select ai/single")
    if by_key["check_domain"].get("type") != "text":
        fail("check_domain должен быть text")
    timeout = by_key["timeout_ms"]
    if (timeout.get("type"), timeout.get("default"), timeout.get("min"), timeout.get("max")) != (
        "number", 4000, 1000, 10000
    ):
        fail("timeout_ms должен быть number 4000 в диапазоне 1000..10000")
    if by_key["send_tg_report"].get("type") != "bool" or by_key["send_tg_report"].get("default") is not True:
        fail("send_tg_report должен быть bool default=true")

    lua = main_lua.read_text(encoding="utf-8")
    for needle in (
        "jarvis.plugins.call", "jarvis.store.get",
        "jarvis.store.set", "jarvis.fetch",
        "tools =", "handler = function", "command = function",
        "init = function", "configure = function",
        "dns_check_ai", "dns_check_one", "dns_switch", "dns_list",
    ):
        if needle not in lua:
            fail(f"в main.lua нет {needle}")
    for call_name in ("jarvis.plugins.call", "jarvis.store.get", "jarvis.store.set",
                      "jarvis.fetch"):
        if f"pcall({call_name}" not in lua:
            fail(f"{call_name} не найден внутри pcall")
        direct_re = re.compile(re.escape(call_name) + r"\s*\(")
        for raw_line in lua.splitlines():
            line = raw_line.strip()
            if line.startswith("--"):
                continue
            if direct_re.search(line) and f"pcall({call_name}" not in line:
                fail(f"{call_name} вызван без pcall: {line}")
    lua_code = "\n".join(line for line in lua.splitlines() if not line.strip().startswith("--"))
    forbidden_patterns = (
        r"(?<![A-Za-z0-9_])os\.",
        r"(?<![A-Za-z0-9_])io\.",
        r"(?<![A-Za-z0-9_])require\s*\(",
        r"(?<![A-Za-z0-9_])dofile\s*\(",
        r"(?<![A-Za-z0-9_])loadfile\s*\(",
        r"(?<![A-Za-z0-9_])load\s*\(",
        r"(?<![A-Za-z0-9_])collectgarbage\b",
        r"(?<![A-Za-z0-9_])package\.",
        r"(?<![A-Za-z0-9_])debug\.",
        r"(?<![A-Za-z0-9_])coroutine\b",
        r"apply_cmd_template",
    )
    for pattern in forbidden_patterns:
        if re.search(pattern, lua_code):
            fail(f"в main.lua найдено запрещённое: {pattern}")
    for tool_name in re.findall(r'name\s*=\s*"([^"]+)"', lua):
        if tool_name in CORE_TOOLS:
            fail(f"инструмент {tool_name!r} конфликтует с CORE_TOOLS")
    if set(re.findall(r'^\s*name = "([^"]+)"', lua, re.MULTILINE)) != EXPECTED_TOOLS:
        fail("в main.lua должны быть инструменты: " + ", ".join(sorted(EXPECTED_TOOLS)))
    hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", lua))
    if hosts:
        fail(f"в Lua не должно быть жёстко прописанных URL-хостов (все через network_allow): {sorted(hosts)}")
    if "api.telegram.org" in lua or "telegram" in lua.lower() and "tg-sender" not in lua:
        fail("Telegram-отправка должна идти через tg-sender")

    zip_path = ROOT / "jarvis-plugin.zip"
    if zip_path.exists():
        with zipfile.ZipFile(zip_path) as z:
            names = z.namelist()
            if sorted(names) != ["main.lua", "plugin.json"]:
                fail(f"в ZIP должны быть только plugin.json и main.lua в корне: {names}")
            if z.read("main.lua") != main_lua.read_bytes():
                fail("main.lua в ZIP не совпадает с исходником")
            if z.read("plugin.json") != (ROOT / "plugin.json").read_bytes():
                fail("plugin.json в ZIP не совпадает с исходником")
            if any(n.startswith("doh-checker/") for n in names):
                fail("в ZIP не должно быть вложенной папки doh-checker/")

    print("MANIFEST TESTS PASSED")
    print(f"id={pid} version={manifest['version']} min_core={min_core} permissions={permissions}")
    print(f"provides={provides} settings={sorted(by_key)} tools={sorted(EXPECTED_TOOLS)}")


if __name__ == "__main__":
    main()
