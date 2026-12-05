-- Load from the Rex server owner's init.lua with an absolute CLI and state path.
return function(config)
  assert(type(config.binary) == "string" and config.binary:sub(1, 1) == "/")
  assert(type(config.state) == "string" and config.state:sub(1, 1) == "/")

  local function argv(kind, ...)
    local args = { config.binary, kind, "-state", config.state }
    for i = 1, select("#", ...) do
      args[#args + 1] = select(i, ...)
    end
    return args
  end

  local function call(kind, ...)
    local result = rex.exec(argv(kind, ...), { clear_env = true, timeout = 12 })
    if not result or not result.ok then
      rex.log("warn", "Basecamp command failed. Check the local CLI and control server.")
      return nil
    end
    return rex.json.decode(result.stdout)
  end

  local function open(ctx, kind, ...)
    local result, err = rex.session.new_window{
      session_id = ctx.session_id,
      window_label = kind == "job" and "Basecamp job" or "Basecamp",
      layout = rex.layout.block{
        flavor = "com.superlogical.terminal.shell",
        options = { command = argv(kind, ...), shell = "none", exit = { on_completion = false } },
      },
    }
    if not result then error("Could not open the Basecamp terminal: " .. (err or "unknown error"), 0) end
    if ctx.client_id and ctx.session_id and result.window_id and rex.client and type(rex.client.queue) == "function" then
      local ok = pcall(rex.client.queue, "session.select", {
        session_id = ctx.session_id, window_id = result.window_id,
      })
      if not ok then rex.log("warn", "Open the Basecamp tab to see the output.") end
    end
    return result
  end

  rex.action{
    name = "basecamp_projects",
    title = "Basecamp: Projects…",
    args = { project = "string?", view = "string?" },
    run = function(ctx, args)
      local ui = rex.ui
      local has_picker = ui and type(ui.pick) == "function" and type(ui.input) == "function"
      if not has_picker and not args.project then
        return open(ctx, "project", "list")
      end
      local projects = call("project", "list")
      if not projects then return end
      local items, indexed = {}, {}
      for _, p in ipairs(projects) do
        items[#items + 1] = { id = p.id, title = p.id, icon = "folder",
          subtitle = p.paused and "Paused" or (p.profile and p.profile.mode or "Unavailable") }
        indexed[p.id] = p
      end
      local id = args.project or ui.pick{ title = "Basecamp projects", items = items }
      if not indexed[id] then return end
      if args.view or not has_picker then
        local view = args.view or "inspect"
        if view == "inspect" or view == "jobs" or view == "reviews" then
          return open(ctx, "project", view, id)
        end
        return
      end
      local choice = ui.pick{ title = id, items = {
        { id = "inspect", title = "Project and usage" }, { id = "submit", title = "Submit task" },
        { id = "watch", title = "Watch job" }, { id = "cancel", title = "Cancel job" },
        { id = "reviews", title = "Pending reviews" },
        indexed[id].paused and { id = "resume", title = "Resume project" } or { id = "pause", title = "Pause project" },
      } }
      if choice == "submit" then
        local task = ui.input{ title = "Task for " .. id, confirm = "Submit task" }
        if not task or task == "" then return end
        local job = call("job", "submit", id, task)
        if job then return open(ctx, "job", "watch", id, job.id) end
      elseif choice == "watch" or choice == "cancel" then
        local jobs = call("project", "jobs", id)
        if not jobs then return end
        local choices = {}
        for i = #jobs, 1, -1 do
          local job = jobs[i]
          if choice == "watch" or job.status == "queued" or job.status == "running" or job.status == "checking" then
            choices[#choices + 1] = { id = job.id, title = job.id, subtitle = job.status }
          end
        end
        local job = ui.pick{ title = choice == "watch" and "Watch job" or "Cancel job", items = choices }
        if job then return open(ctx, "job", choice, id, job) end
      elseif choice then
        return open(ctx, "project", choice, id)
      end
    end,
  }
end
