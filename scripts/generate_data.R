# Build the sample data: one week to train on, a different week to test on.
# Run from the project root:  Rscript scripts/generate_data.R
source("R/load.R")

make_week <- function(name, start, seed) {
  sim <- simulate_auth_log(start = as.POSIXct(start, tz = "UTC"), days = 7, seed = seed)
  lines <- format_auth_lines(sim$attempts, cron_start = as.POSIXct(start, tz = "UTC"))
  writeLines(lines, file.path("data", paste0(name, "_auth.log")))
  readr::write_csv(sim$labels, file.path("data", paste0(name, "_labels.csv")))
  cat(sprintf("%-5s %6d log lines, %3d IPs (%d malicious)\n",
              name, length(lines), nrow(sim$labels), sum(sim$labels$malicious)))
}

dir.create("data", showWarnings = FALSE)
make_week("train", "2026-12-01", seed = 1)
make_week("test", "2026-12-08", seed = 2)
