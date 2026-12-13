# Small helpers to score a detector against the known labels.

#' Precision, recall, F1 and the confusion counts for TRUE/FALSE predictions.
score_detector <- function(truth, predicted) {
  tp <- sum(truth & predicted)
  fp <- sum(!truth & predicted)
  fn <- sum(truth & !predicted)
  tn <- sum(!truth & !predicted)
  precision <- if (tp + fp > 0) tp / (tp + fp) else NA_real_
  recall <- if (tp + fn > 0) tp / (tp + fn) else NA_real_
  f1 <- if (isTRUE(precision + recall > 0)) 2 * precision * recall / (precision + recall) else NA_real_
  tibble::tibble(tp = tp, fp = fp, fn = fn, tn = tn,
                 precision = precision, recall = recall, f1 = f1)
}
