# Install the R packages this project uses (run once):  Rscript install.R
pkgs <- c("dplyr", "ggplot2", "readr", "stringr", "tibble", "lubridate", "scales",
          "rpart", "randomForest", "rmarkdown", "knitr", "testthat")
missing <- setdiff(pkgs, rownames(installed.packages()))
if (length(missing)) install.packages(missing, repos = "https://cloud.r-project.org")
cat("All packages ready.\n")
