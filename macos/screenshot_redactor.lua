-- screenshot-redactor — Hammerspoon binding.
-- ⌃⌥⌘V: clean the clipboard screenshot in place (press again within the
-- undo window to restore the original).  Installed by macos/install.sh,
-- which substitutes @REPO@ and @PYTHON@.
local M = {}

M.repo = "@REPO@"
M.python = "@PYTHON@"
M.undoWindow = 60          -- seconds; must match VCC_UNDO_WINDOW (default 60)
M.timeout = 20             -- seconds before we give up and fail closed
M.hotkey = { { "ctrl", "alt", "cmd" }, "v" }

local busy = false
local emergency = nil      -- original image kept by Lua if Python itself died
local cleanupTimer = nil

local function notify(title, text)
  hs.notify.new({ title = title, informativeText = text or "", withdrawAfter = 8 }):send()
end

local function scheduleCleanup()
  if cleanupTimer then cleanupTimer:stop() end
  cleanupTimer = hs.timer.doAfter(M.undoWindow + 2, function()
    local t = hs.task.new(M.python, nil, { "-m", "redactor", "cleanup" })
    t:setWorkingDirectory(M.repo)
    t:start()
    emergency = nil
  end)
end

-- Python could not even run / produced garbage: fail closed in Lua.
local function failClosed(reason)
  local img = hs.pasteboard.readImage()
  if img then
    hs.pasteboard.setContents("[screenshot-redactor] failed — screenshot withheld. Press ⌃⌥⌘V again to restore it.")
    emergency = { img = img, cc = hs.pasteboard.changeCount(), t = hs.timer.secondsSinceEpoch() }
    scheduleCleanup()
  end
  notify("⚠️ Screenshot NOT checked — withheld", reason)
end

function M.pasteSafe()
  if busy then return end
  -- undo for the Lua-level emergency stash
  if emergency and hs.pasteboard.changeCount() == emergency.cc
     and hs.timer.secondsSinceEpoch() - emergency.t <= M.undoWindow then
    hs.pasteboard.writeObjects(emergency.img)
    emergency = nil
    notify("Original restored", "Clipboard holds the ORIGINAL (unredacted) screenshot again.")
    return
  end
  busy = true
  local task
  local killer = hs.timer.doAfter(M.timeout, function()
    if task and task:isRunning() then task:terminate() end
  end)
  task = hs.task.new(M.python, function(code, stdout, stderr)
    busy = false
    killer:stop()
    local line = nil
    for l in (stdout or ""):gmatch("[^\n]+") do
      if l:sub(1, 1) == "{" then line = l end
    end
    local ok, res = pcall(hs.json.decode, line or "")
    if not ok or type(res) ~= "table" or not res.status then
      failClosed("redactor crashed (exit " .. tostring(code) .. "): " .. tostring(stderr):sub(1, 200))
      return
    end
    if res.status == "redacted" or res.status == "error" then scheduleCleanup() end
    notify(res.title or res.status, res.message)
  end, { "-m", "redactor", "paste-safe" })
  task:setWorkingDirectory(M.repo)
  if not task:start() then
    busy = false
    killer:stop()
    failClosed("could not start " .. M.python)
  end
end

M.binding = hs.hotkey.bind(M.hotkey[1], M.hotkey[2], M.pasteSafe)
-- Second, simpler binding: Ctrl+Cmd+V.
M.bindingAlt = hs.hotkey.bind({ "ctrl", "cmd" }, "v", M.pasteSafe)
return M
