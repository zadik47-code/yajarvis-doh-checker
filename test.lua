-- Локальные тесты DoH-чекера с mock-рантаймом jarvis (без сети).

local function json_escape(s)
  return (tostring(s):gsub("\\", "\\\\"):gsub('"', '\\"'):gsub("\n", "\\n"):gsub("\r", "\\r"):gsub("\t", "\\t"))
end

local function encode_json(v)
  local t = type(v)
  if t == "nil" then return "null" end
  if t == "boolean" then return v and "true" or "false" end
  if t == "number" then return tostring(v) end
  if t == "string" then return '"' .. json_escape(v) .. '"' end
  if t == "table" then
    local is_array = #v > 0
    if is_array then
      local parts = {}
      for i = 1, #v do parts[i] = encode_json(v[i]) end
      return "[" .. table.concat(parts, ",") .. "]"
    end
    local parts = {}
    for k, val in pairs(v) do
      if val ~= nil then parts[#parts + 1] = '"' .. json_escape(tostring(k)) .. '":' .. encode_json(val) end
    end
    return "{" .. table.concat(parts, ",") .. "}"
  end
  return '""'
end

local function decode_json(s)
  -- Достаточно простого декодера для тестовых ответов Telegram.
  return { ok = true, result = { message_id = 42 } }
end

local state = {
  now = 1700000000000,
  store = {},
  settings = {},
  fetch_queue = {},
  fetch_calls = {},
  plugin_calls = {},
  status = nil,
}

local function new_fetch_response(entry)
  local status = entry.status or 200
  return {
    status = status,
    ok = status >= 200 and status < 300,
    body = entry.body,
    body_base64 = entry.body_base64,
  }
end

local jarvis = {}
jarvis.now = function() return state.now end
local cyr_upper = { "А","Б","В","Г","Д","Е","Ё","Ж","З","И","Й","К","Л","М","Н","О","П","Р","С","Т","У","Ф","Х","Ц","Ч","Ш","Щ","Ъ","Ы","Ь","Э","Ю","Я" }
local cyr_lower = { "а","б","в","г","д","е","ё","ж","з","и","й","к","л","м","н","о","п","р","с","т","у","ф","х","ц","ч","ш","щ","ъ","ы","ь","э","ю","я" }
jarvis.normalize = function(s)
  s = tostring(s or "")
  for i = 1, #cyr_upper do s = s:gsub(cyr_upper[i], cyr_lower[i]) end
  s = s:lower():gsub("ё", "е")
  s = s:gsub("[%p%c]", " "):gsub("%s+", " "):gsub("^%s+", ""):gsub("%s+$", "")
  return s
end
jarvis.status = function(t) state.status = t end
jarvis.log = function() end
jarvis.json = { encode = encode_json, decode = decode_json }
jarvis.store = {
  get = function(k) return state.store[k] end,
  set = function(k, v) if v == nil then state.store[k] = nil else state.store[k] = v end end,
}
jarvis.plugins = {
  call = function(id, tool, args, opts)
    state.plugin_calls[#state.plugin_calls + 1] = { id = id, tool = tool, args = args, opts = opts }
    local entry = table.remove(state.fetch_queue, 1)
    -- плагин-очередь отдельная
    local p = table.remove(state.plugin_queue or {}, 1)
    if p then return p end
    return { ok = true, result = { ok = true } }
  end,
  list = function() return {} end,
}
jarvis.fetch = function(url, opts)
  state.now = state.now + (state.fetch_delay or 40)
  state.fetch_calls[#state.fetch_calls + 1] = { url = url, opts = opts }
  local entry = table.remove(state.fetch_queue, 1)
  if not entry then return { status = 500, ok = false, body = "" } end
  if entry.raw_error ~= nil then error(entry.raw_error) end
  return new_fetch_response(entry)
end

jarvis.settings = state.settings
_G.jarvis = jarvis
-- os не должен использоваться в main.lua; для teardown тестов уберём.

local okay, plugin = pcall(dofile, "/data/data/com.opencode.android/files/home/firmware-search/doh-checker-plugin/main.lua")
assert(okay, tostring(plugin))

local results = {}
local function test(name, fn)
  state.now = 1700000000000
  state.store = {}
  state.settings = {}
  state.fetch_queue = {}
  state.fetch_calls = {}
  state.plugin_calls = {}
  state.plugin_queue = {}
  state.fetch_delay = 40
  state.settings = {}
  jarvis.settings = state.settings
  local ok, err = pcall(fn)
  if ok then
    results[#results + 1] = "ok - " .. name
  else
    results[#results + 1] = "not ok - " .. name .. ": " .. tostring(err)
    _G.FAILED = true
  end
end

test("init загружает настройки и статус", function()
  plugin.init()
  assert(state.status == "DoH-чекер: активен dns.dns-ai.ru", tostring(state.status))
end)

test("dns_list возвращает список и активный сервер", function()
  plugin.init()
  local r = plugin.tools[4].handler({})
  assert(r.ok == true)
  assert(r.active == "dns.dns-ai.ru")
  assert(#r.list == 12)
  assert(#r.ai_domains == 4)
end)

test("dns_check_one выполняет RFC 8484 запрос и парсит A-запись", function()
  plugin.init()
  state.fetch_queue = {
    { status = 200, body_base64 = "R0GBgAABAAEAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQABwAwAAQABAAAAPAAEAQIDBA==" },
    { ok = true, result = { ok = true } },
  }
  local r = plugin.tools[2].handler({ host = "dns.comss.one", domain = "generativelanguage.googleapis.com" })
  assert(r.ok == true, tostring(r.error))
  assert(r.details[1] and r.details[1].ip == "1.2.3.4", tostring(r.details[1] and r.details[1].ip))
  assert(r.ok_count == 1 and r.total_domains == 1)
  assert(#state.fetch_calls == 1)
  local call = state.fetch_calls[1]
  assert(call.url:match("^https://dns%.comss%.one/dns%-query%?dns=[A-Za-z0-9_%-]+$"), call.url)
  local qpart = call.url:match("%?dns=(.+)$")
  assert(qpart and not qpart:find("=", 1, true), "в base64url не должно быть padding")
  assert(call.opts.headers["Accept"] == "application/dns-message")
  assert(call.opts.response_encoding == "base64")
  assert(state.plugin_calls[1].id == "tg-sender")
  assert(state.plugin_calls[1].tool == "send")
end)

test("dns_check_one отдаёт ошибку при NXDOMAIN", function()
  plugin.init()
  state.fetch_queue = {
    { status = 200, body_base64 = "R0GBgwABAAAAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQAB" },
  }
  local r = plugin.tools[2].handler({ host = "dns.dns-ai.ru", domain = "example.com" })
  assert(r.ok == false)
  assert(r.error == "NXDOMAIN", tostring(r.error))
end)

test("dns_check_one отдаёт ошибку при SERVFAIL", function()
  plugin.init()
  state.fetch_queue = {
    { status = 200, body_base64 = "R0GBggABAAAAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQAB" },
  }
  local r = plugin.tools[2].handler({ host = "dns.dns-ai.ru", domain = "example.com" })
  assert(r.ok == false)
  assert(r.error == "SERVFAIL", tostring(r.error))
end)

test("dns_check_one отклоняет хост не из списка", function()
  plugin.init()
  state.fetch_queue = {}
  local r = plugin.tools[2].handler({ host = "evil.example.com" })
  assert(r.ok == false)
  assert(r.error == "хост не из списка", tostring(r.error))
  assert(#state.fetch_calls == 0)
end)

test("dns_check_one требует host", function()
  plugin.init()
  local r = plugin.tools[2].handler({})
  assert(r.ok == false)
  assert(r.error == "Укажи host")
end)

test("dns_check_ai ограничивает общий бюджет вызова", function()
  plugin.init()
  for i = 1, 12 do
    state.fetch_queue[i] = { status = 200, body_base64 = "R0GBgAABAAEAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQABwAwAAQABAAAAPAAEAQIDBA==" }
  end
  state.fetch_delay = 1500
  local r = plugin.tools[1].handler({ domain = "generativelanguage.googleapis.com" })
  assert(r.ok == true)
  -- Должно успеть меньше 12 запросов и не превысить 20 c.
  assert(#state.fetch_calls < 12, "запросов: " .. #state.fetch_calls)
  assert(#state.fetch_calls >= 1)
  local skipped = 0
  for _, host in ipairs(r.results) do skipped = skipped + host.skipped_domains end
  assert(skipped > 0)
end)

test("dns_check_ai сортирует лучший сервер", function()
  plugin.init()
  local ok_body = "R0GBgAABAAEAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQABwAwAAQABAAAAPAAEAQIDBA=="
  local bad_body = "R0GBggABAAAAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQAB"
  for i = 1, 12 do
    if i == 12 then
      state.fetch_queue[i] = { status = 200, body_base64 = bad_body }
    else
      state.fetch_queue[i] = { status = 200, body_base64 = ok_body }
    end
  end
  local r = plugin.tools[1].handler({ domain = "generativelanguage.googleapis.com" })
  assert(r.ok == true)
  assert(r.working_count == 11, tostring(r.working_count))
  assert(r.best ~= nil)
  assert(r.best ~= "supercell.xbox-dns.ru")
end)

test("dns_switch auto сохраняет лучший сервер и не меняет системный DNS", function()
  plugin.init()
  local ok_body = "R0GBgAABAAEAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQABwAwAAQABAAAAPAAEAQIDBA=="
  for i = 1, 12 do
    state.fetch_queue[i] = { status = 200, body_base64 = ok_body }
  end
  local r = plugin.tools[3].handler({ host = "auto", domain = "example.com" })
  assert(r.ok == true, tostring(r.error))
  assert(r.active ~= nil)
  assert(r.applied_system == false)
  assert(state.store.active_doh == r.active)
  assert(r.note:find("Системный DNS не изменяется", 1, true))
end)

test("dns_switch отклоняет нерабочий сервер", function()
  plugin.init()
  state.fetch_queue = {
    { status = 200, body_base64 = "R0GBggABAAAAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQAB" },
  }
  local r = plugin.tools[3].handler({ host = "dns.dns-ai.ru", domain = "example.com" })
  assert(r.ok == false)
  assert(r.error:find("Переключение отменено", 1, true))
  assert(state.store.active_doh == nil)
end)

test("configure сохраняет выбор active_dns", function()
  state.settings.active_dns = "dns.dns-ai.ru"
  state.settings.timeout_ms = 3000
  state.settings.send_tg_report = false
  plugin.init()
  state.settings.active_dns = "dns.comss.one"
  plugin.configure(state.settings)
  assert(state.store.active_doh == "dns.comss.one")
  assert(state.status:find("dns.comss.one", 1, true))
end)

test("команда «проверь днс» запускает проверку", function()
  state.settings.send_tg_report = false
  plugin.init()
  local body = "R0GBgAABAAEAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQABwAwAAQABAAAAPAAEAQIDBA=="
  -- 12 хостов x 4 домена = 48 запросов максимум, но бюджет ограничит.
  for i = 1, 48 do state.fetch_queue[i] = { status = 200, body_base64 = body } end
  local ans = plugin.command("Проверь DNS")
  assert(ans ~= nil)
  assert(ans:find("DoH", 1, true) or ans:find("Рабочих", 1, true), tostring(ans))
  assert(#state.plugin_calls == 0, "отправка в Telegram выключена")
end)

test("чужая команда возвращает nil", function()
  plugin.init()
  assert(plugin.command("привет") == nil)
end)

test("ошибка jarvis.fetch не роняет инструмент", function()
  plugin.init()
  state.fetch_queue = {
    { raw_error = "boom timeout" },
  }
  local r = plugin.tools[2].handler({ host = "dns.dns-ai.ru", domain = "example.com" })
  assert(r.ok == false)
  assert(r.error:find("время", 1, true) or r.error:find("timeout", 1, true) or r.error:find("boom", 1, true), tostring(r.error))
end)

test("tg-sender reply ok=false не считается успехом", function()
  plugin.init()
  state.fetch_queue = {
    { status = 200, body_base64 = "R0GBgAABAAEAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQABwAwAAQABAAAAPAAEAQIDBA==" },
  }
  state.plugin_queue = { { ok = false, error = "not_configured" } }
  local r = plugin.tools[2].handler({ host = "dns.dns-ai.ru", domain = "example.com" })
  assert(r.telegram.ok == false)
  assert(r.telegram.error == "not_configured", tostring(r.telegram.error))
end)

test("форматы base64url без padding и разбор base64 корректны", function()
  plugin.init()
  state.fetch_queue = {
    { status = 200, body_base64 = "R0GBgAABAAEAAAAAEmdlbmVyYXRpdmVsYW5ndWFnZQpnb29nbGVhcGlzA2NvbQAAAQABwAwAAQABAAAAPAAEAQIDBA==" },
  }
  plugin.tools[2].handler({ host = "dns.dns-ai.ru", domain = "example.com" })
  local url = state.fetch_calls[1].url
  local q = url:match("%?dns=(.+)$")
  assert(q and #q > 10)
  assert(not q:find("=", 1, true))
  assert(not q:find("+", 1, true))
  assert(not q:find("/", 1, true))
end)

print(table.concat(results, "\n"))
if _G.FAILED then os.exit(1) end
