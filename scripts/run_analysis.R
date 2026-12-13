# Render the report to report/analysis.md (GitHub shows it like a web page).
# Run from the project root:  Rscript scripts/run_analysis.R
if (!file.exists("data/train_auth.log")) source("scripts/generate_data.R")
rmarkdown::render("report/analysis.Rmd", quiet = TRUE)
cat("Report written to report/analysis.md\n")
