-- Плагин «DoH-чекер для ИИ-агентов» для YaJarvis (Lua 5.4, api 1, min_core 0.11.2).
-- Проверяет DoH-серверы RFC 8484 (wire-format, GET ?dns=...) по доменам ИИ-агентов.
-- Системный DNS не меняется: песочница YaJarvis не даёт выполнять shell-команды.

local DNS_LIST = {
  "dns.dns-ai.ru",
  "dns.comss.one",
  "dns.geodema.love",
  "xbox-dns.ru",
  "dns.adguard-dns.com",
  "dns.geohide.ru",
  "dns.wlrus.cfd",
  "free.shecan.ir",
  "d.webshiftvpn.ru",
  "dns.semqka.xyz",
  "dns.magicdns.ru",
  "supercell.xbox-dns.ru",
}

local AI_DOMAINS = {
  "generativelanguage.googleapis.com",
  "api.openai.com",
  "api.anthropic.com",
  "cheaptoken.ru",
}

local DNS_IN_LIST = {}
for i = 1, #DNS_LIST do
  DNS_IN_LIST[DNS_LIST[i]:lower()] = DNS_LIST[i]
end

local STORE_KEY = "active_doh"
local TG_PLUGIN_ID = "tg-sender"

local DEFAULT_TIMEOUT_MS = 3500
local MIN_TIMEOUT_MS = 1000
local MAX_TIMEOUT_MS = 10000
-- Один вызов инструмента/команды в YaJarvis живёт 20 с wall-clock.
local CALL_BUDGET_MS = 17500
local MIN_REQUEST_MS = 1000
local MIN_START_MARGIN_MS = 1100
local MAX_REPORT_LEN = 3900
local MAX_ERROR_LEN = 160

local RCODES = {
  [0] = "NOERROR",
  [1] = "FORMERR",
  [2] = "SERVFAIL",
  [3] = "NXDOMAIN",
  [4] = "NOTIMP",
  [5] = "REFUSED",
}

local cfg = {
  active_dns = "dns.dns-ai.ru",
  check_mode = "ai",
  check_domain = "generativelanguage.googleapis.com",
  timeout_ms = DEFAULT_TIMEOUT_MS,
  send_tg_report = true,
}

local last_setting_active = nil
local call_started = 0

local function begin_budget()
  call_started = 0
  if type(jarvis) == "table" and type(jarvis.now) == "function" then
    local ok, value = pcall(jarvis.now)
    if ok and type(value) == "number" and value == value then
      call_started = math.floor(value)
    end
  end
end

local function now_ms()
  if type(jarvis) == "table" and type(jarvis.now) == "function" then
    local ok, value = pcall(jarvis.now)
    if ok and type(value) == "number" and value == value then
      return math.floor(value)
    end
  end
  return 0
end

local function remaining_ms()
  if call_started <= 0 then return CALL_BUDGET_MS end
  local elapsed = now_ms() - call_started
  if elapsed < 0 then elapsed = 0 end
  return CALL_BUDGET_MS - elapsed
end

local function trim(s)
  return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", ""))
end

local function utf8_truncate(s, max_chars)
  s = tostring(s or "")
  local len = utf8.len(s)
  if not len then
    if #s <= max_chars then return s end
    return s:sub(1, max_chars)
  end
  if len <= max_chars then return s end
  local cut = utf8.offset(s, max_chars + 1)
  if not cut then return s end
  return s:sub(1, cut - 1)
end

local function clean_error(err)
  local e = tostring(err or "")
  e = e:gsub("[\r\n]+stack traceback:.*$", "")
  e = e:gsub("^runtime error:%s*", "")
  e = e:gsub("[%c]+", " ")
  e = e:gsub("%s+", " ")
  e = trim(e)
  if e == "" then e = "неизвестная ошибка" end
  return utf8_truncate(e, MAX_ERROR_LEN)
end

local function normalize(raw)
  local s = tostring(raw or "")
  if type(jarvis) == "table" and type(jarvis.normalize) == "function" then
    local ok, value = pcall(jarvis.normalize, s)
    if ok and type(value) == "string" then return trim(value) end
  end
  if type(jarvis) == "table" and type(jarvis.norm) == "function" then
    local ok, value = pcall(jarvis.norm, s)
    if ok and type(value) == "string" then return trim(value) end
  end
  return trim(s:lower())
end

local function set_status(text)
  if type(jarvis) == "table" and type(jarvis.status) == "function" then
    pcall(jarvis.status, utf8_truncate(tostring(text or ""), 200))
  end
end

local function log(text)
  if type(jarvis) == "table" and type(jarvis.log) == "function" then
    pcall(jarvis.log, utf8_truncate(tostring(text or ""), 600))
  end
end

local function describe_net_error(err)
  local e = clean_error(err)
  local lower = e:lower()
  if lower:find("network_allow", 1, true) or lower:find("networkallow", 1, true)
      or e:find("запрещённый домен", 1, true) then
    return "домен не разрешён в network_allow"
  end
  if lower:find("timeout", 1, true) or lower:find("timed out", 1, true)
      or e:find("прерван", 1, true) or e:find("время", 1, true) then
    return "превышено время ожидания"
  end
  if lower:find("certificate", 1, true) or e:find("сертификат", 1, true) then
    return "ошибка сертификата"
  end
  return e
end

local function parse_bool(value, default)
  if value == nil then return default end
  if value == true or value == "true" or value == 1 then return true end
  if value == false or value == "false" or value == 0 then return false end
  return default
end

local function parse_number_setting(value, default, min_value, max_value)
  local n = tonumber(value)
  if not n or n ~= n or n == math.huge or n == -math.huge then return default end
  n = math.floor(n)
  if n < min_value or n > max_value then return default end
  return n
end

local function store_get(key)
  if type(jarvis) ~= "table" or type(jarvis.store) ~= "table"
      or type(jarvis.store.get) ~= "function" then
    return nil
  end
  local ok, value = pcall(jarvis.store.get, key)
  if not ok then return nil end
  return value
end

local function store_set(key, value)
  if type(jarvis) ~= "table" or type(jarvis.store) ~= "table"
      or type(jarvis.store.set) ~= "function" then
    return false
  end
  local ok = pcall(jarvis.store.set, key, value)
  return ok
end

local function load_active_from_store()
  local value = store_get(STORE_KEY)
  if type(value) == "string" then
    local exact = DNS_IN_LIST[trim(value):lower()]
    if exact then
      cfg.active_dns = exact
      return true
    end
  end
  return false
end

local function save_active()
  return store_set(STORE_KEY, cfg.active_dns)
end

local function apply_settings(settings, detect_change)
  if type(settings) ~= "table" then
    settings = type(jarvis) == "table" and type(jarvis.settings) == "table" and jarvis.settings or {}
  end
  local requested = trim(settings.active_dns or "")
  local exact = DNS_IN_LIST[requested:lower()]
  if exact then
    if detect_change and last_setting_active ~= nil and last_setting_active ~= exact then
      cfg.active_dns = exact
      save_active()
    end
    last_setting_active = exact
  end
  if settings.check_mode == "single" or settings.check_mode == "ai" then
    cfg.check_mode = settings.check_mode
  end
  if type(settings.check_domain) == "string" and trim(settings.check_domain) ~= "" then
    cfg.check_domain = trim(settings.check_domain)
  end
  cfg.timeout_ms = parse_number_setting(settings.timeout_ms, DEFAULT_TIMEOUT_MS,
    MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
  cfg.send_tg_report = parse_bool(settings.send_tg_report, true)
end

local function update_status()
  if cfg.active_dns and cfg.active_dns ~= "" then
    set_status("DoH-чекер: активен " .. cfg.active_dns)
  else
    set_status("DoH-чекер готов")
  end
end

local function make_doh_url(host)
  local h = trim(host or ""):lower()
  local exact = DNS_IN_LIST[h]
  if not exact then return nil end
  return "https://" .. exact .. "/dns-query"
end

local function find_in_list(host)
  if host == nil then return nil end
  local h = trim(host):lower()
  return DNS_IN_LIST[h]
end

local function valid_domain(domain)
  local d = trim(domain):lower():gsub("%.$", "")
  if d == "" or #d > 253 then return nil end
  if not d:match("^[a-z0-9%.%-]+$") then return nil end
  if d:find("%.%.") or d:sub(1, 1) == "." or d:sub(-1) == "." then return nil end
  for label in d:gmatch("[^%.]+") do
    if #label == 0 or #label > 63 then return nil end
    if label:sub(1, 1) == "-" or label:sub(-1) == "-" then return nil end
  end
  return d
end

-- Мини-реализация base64/base64url без внешних модулей.
local B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local B64_DECODE = {}
for i = 1, #B64_ALPHABET do
  B64_DECODE[B64_ALPHABET:sub(i, i)] = i - 1
end
B64_DECODE["-"] = 62
B64_DECODE["_"] = 63

local function b64_encode(bytes, url_safe)
  local out = {}
  local n = #bytes
  local i = 1
  while i <= n do
    local b1 = string.byte(bytes, i)
    local b2 = i + 1 <= n and string.byte(bytes, i + 1) or nil
    local b3 = i + 2 <= n and string.byte(bytes, i + 2) or nil
    local c1 = math.floor(b1 / 4)
    local c2 = (b1 % 4) * 16 + (b2 and math.floor(b2 / 16) or 0)
    local c3 = b2 and ((b2 % 16) * 4 + (b3 and math.floor(b3 / 64) or 0)) or nil
    local c4 = b3 and (b3 % 64) or nil
    out[#out + 1] = B64_ALPHABET:sub(c1 + 1, c1 + 1)
    out[#out + 1] = B64_ALPHABET:sub(c2 + 1, c2 + 1)
    if c3 then out[#out + 1] = B64_ALPHABET:sub(c3 + 1, c3 + 1)
    elseif not url_safe then out[#out + 1] = "=" end
    if c4 then out[#out + 1] = B64_ALPHABET:sub(c4 + 1, c4 + 1)
    elseif not url_safe then out[#out + 1] = "=" end
    i = i + 3
  end
  local text = table.concat(out)
  if url_safe then
    text = text:gsub("%+", "-"):gsub("/", "_")
  end
  return text
end

local function b64_decode(text)
  local s = tostring(text or ""):gsub("%s+", "")
  s = s:gsub("-", "+"):gsub("_", "/")
  s = s:gsub("=+$", "")
  local out = {}
  local buffer = 0
  local bits = 0
  for i = 1, #s do
    local ch = s:sub(i, i)
    local val = B64_DECODE[ch]
    if val ~= nil then
      buffer = buffer * 64 + val
      bits = bits + 6
      if bits >= 8 then
        bits = bits - 8
        local div = 2 ^ bits
        local byte = math.floor(buffer / div) % 256
        out[#out + 1] = string.char(byte)
        buffer = buffer % div
      end
    end
  end
  return table.concat(out)
end

local function u16(bytes, pos)
  local hi = string.byte(bytes, pos) or 0
  local lo = string.byte(bytes, pos + 1) or 0
  return hi * 256 + lo
end

local function u32(bytes, pos)
  return ((string.byte(bytes, pos) or 0) * 16777216)
    + ((string.byte(bytes, pos + 1) or 0) * 65536)
    + ((string.byte(bytes, pos + 2) or 0) * 256)
    + (string.byte(bytes, pos + 3) or 0)
end

local function build_dns_query(domain, qtype)
  local labels = {}
  local send_id = 0x4741
  labels[#labels + 1] = string.char(math.floor(send_id / 256), send_id % 256)
  labels[#labels + 1] = string.char(0x01, 0x00) -- стандартный запрос, RD=1
  labels[#labels + 1] = string.char(0x00, 0x01) -- QDCOUNT=1
  labels[#labels + 1] = string.char(0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
  for label in domain:gmatch("[^%.]+") do
    labels[#labels + 1] = string.char(#label) .. label
  end
  labels[#labels + 1] = string.char(0x00)
  labels[#labels + 1] = string.char(0x00, qtype or 1)
  labels[#labels + 1] = string.char(0x00, 0x01) -- IN
  return table.concat(labels)
end

-- Разбор имени в DNS-пакете с поддержкой compression pointers.
local function read_name(bytes, pos, depth)
  depth = depth or 0
  if depth > 16 then return nil, nil end
  local labels = {}
  local len = #bytes
  local jumped = false
  local next_pos = pos
  local guard = 0
  while true do
    guard = guard + 1
    if guard > 128 or pos < 1 or pos > len then return nil, nil end
    local b = string.byte(bytes, pos)
    if b == 0 then
      pos = pos + 1
      if not jumped then next_pos = pos end
      break
    elseif b >= 192 then
      if pos + 1 > len then return nil, nil end
      local ptr = (b % 64) * 256 + (string.byte(bytes, pos + 1) or 0)
      if not jumped then next_pos = pos + 2 end
      jumped = true
      pos = ptr + 1
    else
      if pos + b > len then return nil, nil end
      labels[#labels + 1] = bytes:sub(pos + 1, pos + b)
      pos = pos + b + 1
      if not jumped then next_pos = pos end
    end
  end
  return table.concat(labels, "."), next_pos
end

local function format_ipv6(bytes)
  local groups = {}
  for i = 0, 7 do
    local hi = string.byte(bytes, i * 2 + 1) or 0
    local lo = string.byte(bytes, i * 2 + 2) or 0
    groups[#groups + 1] = string.format("%x", hi * 256 + lo)
  end
  return table.concat(groups, ":")
end

local function parse_dns_response(bytes)
  if type(bytes) ~= "string" or #bytes < 12 then
    return { ok = false, error = "слишком короткий DNS-ответ" }
  end
  local flags = u16(bytes, 3)
  local qdcount = u16(bytes, 5)
  local ancount = u16(bytes, 7)
  local rcode = flags % 16
  if (math.floor(flags / 32768) % 2) ~= 1 then
    return { ok = false, error = "ответ не помечен как DNS-ответ" }
  end
  local pos = 13
  for _ = 1, qdcount do
    local _, after = read_name(bytes, pos)
    if not after then return { ok = false, error = "битое имя в вопросе" } end
    pos = after + 4
  end
  local ips = {}
  local aaaa = {}
  local answers = 0
  for _ = 1, ancount do
    local _, after = read_name(bytes, pos)
    if not after then break end
    pos = after
    if pos + 9 > #bytes then break end
    local rtype = u16(bytes, pos)
    local rdlen = u16(bytes, pos + 8)
    pos = pos + 10
    if pos + rdlen - 1 > #bytes then break end
    local rdata = bytes:sub(pos, pos + rdlen - 1)
    pos = pos + rdlen
    answers = answers + 1
    if rtype == 1 and rdlen == 4 then
      ips[#ips + 1] = string.format("%d.%d.%d.%d",
        string.byte(rdata, 1), string.byte(rdata, 2),
        string.byte(rdata, 3), string.byte(rdata, 4))
    elseif rtype == 28 and rdlen == 16 then
      aaaa[#aaaa + 1] = format_ipv6(rdata)
    end
  end
  return {
    ok = true,
    rcode = rcode,
    rcode_name = RCODES[rcode] or ("RCODE " .. tostring(rcode)),
    answers = answers,
    ips = ips,
    aaaa = aaaa,
  }
end

local query_cache = {}

local function encoded_query(domain, qtype)
  local key = tostring(qtype or 1) .. ":" .. domain
  if not query_cache[key] then
    query_cache[key] = b64_encode(build_dns_query(domain, qtype or 1), true)
  end
  return query_cache[key]
end

local function request_timeout_for_budget()
  local rem = remaining_ms()
  if rem < MIN_START_MARGIN_MS then return nil, rem end
  local t = math.min(cfg.timeout_ms, rem - 200)
  if t < MIN_REQUEST_MS then t = MIN_REQUEST_MS end
  return math.floor(t), rem
end

-- Проверка одного DoH-сервера на одном домене через RFC 8484 wire-format.
local function check_host_domain(host, domain, timeout_ms)
  local base_url = make_doh_url(host)
  if not base_url then
    return { ok = false, host = host, domain = domain, ms = 0, error = "хост не из списка" }
  end
  local d = valid_domain(domain)
  if not d then
    return { ok = false, host = host, domain = tostring(domain), ms = 0, error = "некорректный домен" }
  end
  local req_url = base_url .. "?dns=" .. encoded_query(d, 1)
  local timeout = timeout_ms or cfg.timeout_ms
  local started = now_ms()
  local ok, resp = pcall(jarvis.fetch, req_url, {
    method = "GET",
    headers = {
      ["Accept"] = "application/dns-message",
    },
    timeout_ms = timeout,
    response_encoding = "base64",
  })
  local elapsed = now_ms() - started
  if elapsed < 0 then elapsed = 0 end
  local ms = math.floor(elapsed)

  if not ok then
    return {
      ok = false, host = host, domain = d, url = base_url, ms = ms,
      error = describe_net_error(resp),
    }
  end
  if type(resp) ~= "table" then
    return { ok = false, host = host, domain = d, url = base_url, ms = ms, error = "некорректный ответ" }
  end
  local status = tonumber(resp.status) or 0
  if status ~= 200 then
    return {
      ok = false, host = host, domain = d, url = base_url, status = status, ms = ms,
      error = status > 0 and ("HTTP " .. tostring(status)) or "нет HTTP-статуса",
    }
  end
  local payload = resp.body_base64 or resp.body
  if type(payload) ~= "string" or payload == "" then
    return { ok = false, host = host, domain = d, url = base_url, status = status, ms = ms, error = "пустой ответ" }
  end
  local bytes = b64_decode(payload)
  local parsed = parse_dns_response(bytes)
  if not parsed.ok then
    return {
      ok = false, host = host, domain = d, url = base_url, status = status, ms = ms,
      error = parsed.error,
    }
  end
  if parsed.rcode ~= 0 then
    return {
      ok = false, host = host, domain = d, url = base_url, status = status, ms = ms,
      rcode = parsed.rcode,
      error = parsed.rcode_name,
    }
  end
  if #parsed.ips == 0 and #parsed.aaaa == 0 and parsed.answers == 0 then
    return {
      ok = false, host = host, domain = d, url = base_url, status = status, ms = ms,
      rcode = parsed.rcode,
      error = "нет записей в ответе",
    }
  end
  local ip = parsed.ips[1] or parsed.aaaa[1] or "CNAME"
  return {
    ok = true, host = host, domain = d, url = base_url, status = status, ms = ms,
    ip = ip, rcode = parsed.rcode,
  }
end

local function selected_domains(custom_domain)
  if custom_domain ~= nil and trim(custom_domain) ~= "" then
    local d = valid_domain(custom_domain)
    if not d then return nil, "некорректный домен для проверки" end
    return { d }
  end
  if cfg.check_mode == "single" then
    local d = valid_domain(cfg.check_domain)
    if not d then return nil, "некорректный домен в настройке check_domain" end
    return { d }
  end
  local out = {}
  for i = 1, #AI_DOMAINS do out[i] = AI_DOMAINS[i] end
  return out
end

-- Проверка одного хоста по выбранным доменам (в пределах общего бюджета вызова).
local function check_host(host, custom_domain)
  local exact = find_in_list(host)
  if not exact then
    return { ok = false, host = tostring(host), error = "хост не из списка" }
  end
  local domains, derr = selected_domains(custom_domain)
  if not domains then
    return { ok = false, host = exact, error = derr }
  end
  local ok_count = 0
  local total_ms = 0
  local details = {}
  local skipped = 0
  for _, d in ipairs(domains) do
    local timeout, rem = request_timeout_for_budget()
    if not timeout then
      skipped = skipped + 1
      details[#details + 1] = {
        ok = false, host = exact, domain = d, ms = 0,
        error = "пропущено: лимит времени вызова",
      }
    else
      local r = check_host_domain(exact, d, timeout)
      total_ms = total_ms + (r.ms or 0)
      if r.ok then ok_count = ok_count + 1 end
      details[#details + 1] = r
    end
  end
  local tested = #domains - skipped
  local avg_ms = math.floor(total_ms / math.max(1, tested))
  local first_error = nil
  for i = 1, #details do
    if not details[i].ok then
      first_error = details[i].error
      break
    end
  end
  return {
    ok = ok_count > 0,
    all_ok = ok_count == #domains,
    partial = skipped > 0,
    host = exact,
    url = make_doh_url(exact),
    ok_count = ok_count,
    total_domains = #domains,
    tested_domains = tested,
    skipped_domains = skipped,
    ms = avg_ms,
    details = details,
    error = (ok_count == 0) and (first_error or "недоступен") or nil,
  }
end

local function send_tg(text)
  if not cfg.send_tg_report then return false, "выключено" end
  if type(jarvis) ~= "table" or type(jarvis.plugins) ~= "table"
      or type(jarvis.plugins.call) ~= "function" then
    return false, "jarvis.plugins недоступен"
  end
  local message = utf8_truncate(tostring(text or ""), MAX_REPORT_LEN)
  local ok_call, reply = pcall(jarvis.plugins.call, TG_PLUGIN_ID, "send", { text = message }, { timeout_ms = 5000 })
  if not ok_call then
    return false, "ошибка вызова tg-sender: " .. clean_error(reply)
  end
  if type(reply) ~= "table" then
    return false, "некорректный ответ tg-sender"
  end
  if reply.ok ~= true then
    return false, clean_error(reply.error or "tg-sender не отправил сообщение")
  end
  local result = reply.result
  if type(result) == "table" and result.ok == false then
    return false, clean_error(result.error or result.text or "tg-sender вернул ошибку")
  end
  return true, "отправлено"
end

local function format_report(res)
  local lines = { "Проверка DoH под ИИ-агентов" }
  for _, r in ipairs(res.results) do
    if r.ok then
      local mark = (r.host == cfg.active_dns) and "[активен] " or (r.all_ok and "[OK] " or "[частично] ")
      local suffix = r.partial and (", пропущено " .. tostring(r.skipped_domains)) or ""
      lines[#lines + 1] = mark .. r.host .. " — " .. r.ok_count .. "/" .. r.total_domains
        .. ", ~" .. tostring(r.ms) .. " мс" .. suffix
    else
      lines[#lines + 1] = "[FAIL] " .. r.host .. " — " .. tostring(r.error or "ошибка")
    end
  end
  if res.best then
    local best = nil
    for _, r in ipairs(res.results) do
      if r.host == res.best then best = r break end
    end
    lines[#lines + 1] = "Лучший под ИИ: " .. res.best
      .. (best and (" (" .. best.ok_count .. "/" .. best.total_domains .. ", ~" .. tostring(best.ms) .. " мс)") or "")
  else
    lines[#lines + 1] = "Рабочих DoH-серверов не найдено."
  end
  lines[#lines + 1] = "Активный в плагине: " .. tostring(cfg.active_dns)
  return table.concat(lines, "\n")
end

-- Проверка всех серверов за один вызов с общим лимитом времени.
local function check_all(custom_domain)
  local domains, derr = selected_domains(custom_domain)
  if not domains then
    return { ok = false, error = derr }
  end
  local results = {}
  local by_host = {}
  for i = 1, #DNS_LIST do
    local host = DNS_LIST[i]
    local r = {
      ok = false, all_ok = false, partial = false, host = host,
      url = make_doh_url(host), ok_count = 0, total_domains = #domains,
      tested_domains = 0, skipped_domains = 0, ms = 0, details = {},
    }
    results[i] = r
    by_host[host] = r
  end

  -- Круг за кругом по доменам: сначала проверяем все серверы на первом домене,
  -- затем на втором и т.д., пока хватает бюджета вызова.
  for di = 1, #domains do
    local d = domains[di]
    local any_started = false
    for hi = 1, #DNS_LIST do
      local host = DNS_LIST[hi]
      local r = by_host[host]
      local timeout = request_timeout_for_budget()
      if not timeout then
        r.skipped_domains = r.skipped_domains + 1
        r.details[#r.details + 1] = {
          ok = false, host = host, domain = d, ms = 0,
          error = "пропущено: лимит времени вызова",
        }
      elseif r.ok_count == 0 and di > 1 then
        -- Сервер уже не ответил на первый домен: не тратим на него бюджет.
        r.skipped_domains = r.skipped_domains + 1
        r.details[#r.details + 1] = {
          ok = false, host = host, domain = d, ms = 0,
          error = "пропущено после ошибки на предыдущем домене",
        }
      else
        any_started = true
        local res = check_host_domain(host, d, timeout)
        r.details[#r.details + 1] = res
        r.tested_domains = r.tested_domains + 1
        if res.ok then
          r.ok_count = r.ok_count + 1
          r.ms = r.ms + (res.ms or 0)
        end
      end
    end
    if not any_started then
      -- Бюджет исчерпан: оставшиеся домены не проверяются.
      for hi = 1, #DNS_LIST do
        local r = by_host[DNS_LIST[hi]]
        local still = #domains - #r.details
        if still > 0 then
          r.skipped_domains = r.skipped_domains + still
          for k = 1, still do
            r.details[#r.details + 1] = {
              ok = false, host = r.host, domain = domains[di + k] or d, ms = 0,
              error = "пропущено: лимит времени вызова",
            }
          end
        end
      end
      break
    end
  end

  local working = {}
  for i = 1, #results do
    local r = results[i]
    r.ok = r.ok_count > 0
    r.all_ok = r.ok_count == #domains
    r.partial = r.skipped_domains > 0
    if r.tested_domains > 0 then
      r.ms = math.floor(r.ms / r.tested_domains)
    else
      r.ms = 0
    end
    if r.ok then
      working[#working + 1] = r
    else
      local first_error = nil
      for j = 1, #r.details do
        if not r.details[j].ok then
          first_error = r.details[j].error
          break
        end
      end
      r.error = first_error or "недоступен"
    end
  end

  table.sort(working, function(a, b)
    if a.ok_count ~= b.ok_count then
      return a.ok_count > b.ok_count
    end
    if a.partial ~= b.partial then
      return not a.partial
    end
    return a.ms < b.ms
  end)

  local res = {
    ok = true,
    total = #DNS_LIST,
    working_count = #working,
    best = working[1] and working[1].host or nil,
    active = cfg.active_dns,
    results = results,
  }
  local tg_ok, tg_err = send_tg(format_report(res))
  res.telegram = { ok = tg_ok, error = tg_err }
  return res
end

local function switch_to(host, custom_domain)
  local target_host = host
  local prechecked = nil
  if host == "auto" then
    local all = check_all(custom_domain)
    if not all.ok then
      return { ok = false, error = all.error or "Не удалось выполнить проверку." }
    end
    if not all.best then
      return { ok = false, error = "Ни один DoH-сервер из списка не ответил." }
    end
    target_host = all.best
    for _, r in ipairs(all.results) do
      if r.host == target_host then prechecked = r break end
    end
  else
    local exact = find_in_list(host)
    if not exact then
      return { ok = false, error = "Хост '" .. tostring(host) .. "' не найден в списке плагина." }
    end
    target_host = exact
  end

  local chk = prechecked
  -- Если сервер уже ответил хотя бы на один домен при проверке auto,
  -- повторная проверка не нужна (бюджет вызова может быть уже израсходован).
  if not chk or (chk.partial and chk.ok_count == 0) then
    local timeout = request_timeout_for_budget()
    if not timeout then
      if not chk then
        return {
          ok = false,
          error = "Не хватило времени вызова для проверки " .. target_host
            .. ". Запустите проверку ещё раз или увеличьте таймаут.",
        }
      end
    else
      local domains, derr = selected_domains(custom_domain)
      if not domains then return { ok = false, error = derr } end
      local ok_count = 0
      local first_err = nil
      for _, d in ipairs(domains) do
        local t = request_timeout_for_budget()
        if not t then break end
        local r = check_host_domain(target_host, d, t)
        if r.ok then ok_count = ok_count + 1 elseif not first_err then first_err = r.error end
      end
      chk = {
        host = target_host,
        ok = ok_count > 0,
        ok_count = ok_count,
        total_domains = #domains,
        ms = chk and chk.ms or 0,
        error = first_err or "недоступен",
      }
    end
  end

  if not chk.ok then
    return {
      ok = false,
      error = "Переключение отменено: " .. target_host .. " не отвечает (" .. tostring(chk.error) .. ").",
    }
  end

  cfg.active_dns = target_host
  save_active()
  local doh_url = make_doh_url(target_host)
  local report = "DoH переключён в плагине: " .. target_host .. "\nURL: " .. tostring(doh_url)
    .. "\nДомены: " .. tostring(chk.ok_count) .. "/" .. tostring(chk.total_domains)
    .. "\nСредний отклик: ~" .. tostring(chk.ms or 0) .. " мс"
    .. "\nСистемный DNS не изменялся: плагин только сохраняет выбранный сервер."
  local tg_ok, tg_err = send_tg(report)
  return {
    ok = true,
    active = target_host,
    url = doh_url,
    ok_count = chk.ok_count,
    total_domains = chk.total_domains,
    ms = chk.ms or 0,
    applied_system = false,
    note = "Системный DNS не изменяется: у Lua-плагина нет доступа к shell. Выбранный сервер сохраняется в плагине.",
    telegram = { ok = tg_ok, error = tg_err },
  }
end

local function check_ai_tool(args)
  begin_budget()
  local domain = type(args) == "table" and args.domain or nil
  return check_all(domain)
end

local function check_one_tool(args)
  begin_budget()
  if type(args) ~= "table" or not args.host or trim(tostring(args.host)) == "" then
    return { ok = false, error = "Укажи host" }
  end
  local res = check_host(args.host, args.domain)
  local tg_ok, tg_err = send_tg(
    "Проверка DoH " .. tostring(res.host) .. ": "
      .. (res.ok and (tostring(res.ok_count or 0) .. "/" .. tostring(res.total_domains or 0)
        .. ", ~" .. tostring(res.ms or 0) .. " мс") or ("ошибка — " .. tostring(res.error)))
  )
  res.telegram = { ok = tg_ok, error = tg_err }
  return res
end

local function switch_tool(args)
  begin_budget()
  if type(args) ~= "table" or not args.host or trim(tostring(args.host)) == "" then
    return { ok = false, error = "Укажи host или 'auto'" }
  end
  return switch_to(trim(tostring(args.host)), args.domain)
end

local function list_tool()
  local list = {}
  for i = 1, #DNS_LIST do list[i] = DNS_LIST[i] end
  local domains = {}
  for i = 1, #AI_DOMAINS do domains[i] = AI_DOMAINS[i] end
  return {
    ok = true,
    active = cfg.active_dns,
    list = list,
    ai_domains = domains,
  }
end

local plugin = {
  init = function()
    apply_settings(type(jarvis) == "table" and jarvis.settings or nil, false)
    load_active_from_store()
    update_status()
  end,

  configure = function(settings)
    if type(settings) ~= "table" then
      settings = type(jarvis) == "table" and jarvis.settings or nil
    end
    apply_settings(settings, true)
    if not cfg.active_dns or cfg.active_dns == "" then
      load_active_from_store()
    end
    update_status()
  end,

  command = function(text)
    local t = normalize(text)
    if t == "" then return nil end
    local function starts_with(s, prefix)
      return s == prefix or s:sub(1, #prefix + 1) == prefix .. " "
    end
    local is_check = starts_with(t, "проверь днс") or starts_with(t, "проверь doh")
      or starts_with(t, "проверь dns") or starts_with(t, "чекни днс")
      or starts_with(t, "чекни doh") or starts_with(t, "чекни dns")
    if is_check then
      begin_budget()
      local res = check_all(nil)
      if not res.ok then return res.error end
      if res.best then
        return "Проверил " .. tostring(res.total) .. " DoH-серверов под ИИ. Рабочих: "
          .. tostring(res.working_count) .. ". Лучший — " .. res.best
          .. ". Активный в плагине: " .. tostring(res.active) .. "."
      end
      return "Ни один DoH-сервер из списка не ответил."
    end
    local is_best = starts_with(t, "лучший днс") or starts_with(t, "авто днс")
      or starts_with(t, "лучший doh") or starts_with(t, "авто doh")
      or starts_with(t, "лучший dns") or starts_with(t, "авто dns")
    if is_best then
      begin_budget()
      local res = switch_to("auto", nil)
      if res.ok then
        return "Выбрал лучший DoH под ИИ: " .. res.active .. " (" .. tostring(res.ok_count)
          .. " из " .. tostring(res.total_domains) .. ", " .. tostring(res.ms)
          .. " мс). Системный DNS не менялся, сервер сохранён в плагине."
      end
      return tostring(res.error or "Не удалось выбрать DoH-сервер.")
    end
    return nil
  end,

  tools = {
    {
      name = "dns_check_ai",
      description = "Проверить все DoH-серверы из списка по доменам ИИ-агентов (Gemini, OpenAI, Anthropic, cheaptoken.ru) через RFC 8484 и выбрать самый быстрый рабочий.",
      parameters = {
        type = "object",
        properties = {
          domain = {
            type = "string",
            description = "Необязательный конкретный домен для проверки вместо всего AI-списка",
          },
        },
      },
      handler = function(args)
        local ok, result = pcall(check_ai_tool, args)
        if ok then return result end
        return { ok = false, error = "error: " .. clean_error(result) }
      end,
    },
    {
      name = "dns_check_one",
      description = "Проверить один конкретный DoH-сервер из списка по доменам ИИ или по указанному домену.",
      parameters = {
        type = "object",
        properties = {
          host = {
            type = "string",
            description = "Домен DNS-сервера из списка (например: dns.comss.one или dns.dns-ai.ru)",
          },
          domain = {
            type = "string",
            description = "Необязательный домен для проверки",
          },
        },
        required = { "host" },
      },
      handler = function(args)
        local ok, result = pcall(check_one_tool, args)
        if ok then return result end
        return { ok = false, error = "error: " .. clean_error(result) }
      end,
    },
    {
      name = "dns_switch",
      description = "Проверить и выбрать активный DoH-сервер внутри плагина (передай 'auto' для выбора самого быстрого рабочего под ИИ). Системный DNS Android не изменяется.",
      parameters = {
        type = "object",
        properties = {
          host = {
            type = "string",
            description = "Домен DNS-сервера из списка или 'auto'",
          },
          domain = {
            type = "string",
            description = "Необязательный домен для проверки",
          },
        },
        required = { "host" },
      },
      handler = function(args)
        local ok, result = pcall(switch_tool, args)
        if ok then return result end
        return { ok = false, error = "error: " .. clean_error(result) }
      end,
    },
    {
      name = "dns_list",
      description = "Показать список всех DoH-серверов, AI-доменов для проверки и текущий активный сервер плагина.",
      parameters = {
        type = "object",
        properties = {},
      },
      handler = function()
        local ok, result = pcall(list_tool)
        if ok then return result end
        return { ok = false, error = "error: " .. clean_error(result) }
      end,
    },
  },
}

return plugin
