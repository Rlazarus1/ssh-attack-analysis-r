# Source every helper in R/ so scripts, the report and the tests share one copy.
local({
  here <- if (dir.exists("R")) "R" else file.path("..", "..", "R")
  for (f in list.files(here, pattern = "\\.R$", full.names = TRUE)) {
    if (basename(f) != "load.R") source(f)
  }
})
