# Section 12: run inside the NIDS notebook AFTER all other sections with:  %run -i section12_report.py
# ===== 12. Automatic Results & Discussion (uses the results already in memory) =====
from IPython.display import Markdown, display
from sklearn.metrics import confusion_matrix

def md_table(rows, header):
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(v) for v in r) + " |" for r in rows]
    return "\n".join(out)

n_test = len(y_test)
n_att_test = int((y_test == 1).sum())
n_ben_test = n_test - n_att_test
n_ben_all, n_att_all = int((y == 0).sum()), int((y == 1).sum())

# ---- exact confusion-matrix counts per model ----
rows, cm_rows = [], []
for name in res.index:
    tn, fp, fn, tp = confusion_matrix(y_test, preds[name], labels=[0, 1]).ravel()
    r = res.loc[name]
    t_pred = float(r["Predict time (s)"])
    rows.append({"Model": name, "TP": int(tp), "FN": int(fn), "FP": int(fp), "TN": int(tn),
                 "FPR": fp / (fp + tn), "pred_us_per_flow": t_pred / n_test * 1e6})
    cm_rows.append([name, f"{r['Accuracy']:.4f}", f"{r['Precision']:.4f}", f"{r['Recall']:.4f}",
                    f"{r['F1-score']:.4f}", f"{r['ROC-AUC']:.4f}", f"{fn:,}", f"{fp:,}",
                    f"{r['Train time (s)']:.1f}", f"{t_pred:.1f}"])
counts = pd.DataFrame(rows).set_index("Model")
counts.to_csv(OUTPUT_DIR / "detection_counts.csv")

best_f1 = res["F1-score"].idxmax(); best_rec = res["Recall"].idxmax(); best_prec = res["Precision"].idxmax()
fastest = res["Predict time (s)"].idxmin(); slowest = res["Predict time (s)"].idxmax()
worst = res["F1-score"].idxmin()
tree_models = [m for m in ["Gradient Boosting", "Random Forest", "Decision Tree"] if m in res.index]
tree_f1 = res.loc[tree_models, "F1-score"]
speed_ratio = res.loc[slowest, "Predict time (s)"] / max(res.loc[fastest, "Predict time (s)"], 1e-9)
knn_rows = int(res.loc["K-NN", "Train rows"]) if "Train rows" in res.columns and "K-NN" in res.index else len(y_bal)

# ---- feature importance ----
rf_top = pd.Series(models["Random Forest"].feature_importances_, index=feature_cols).nlargest(15)
dt_top = pd.Series(models["Decision Tree"].feature_importances_, index=feature_cols).nlargest(3)

# ---- DEUB comparison (section 10) ----
deub_rows, deub_text = [], ""
if "abl" in globals():
    parts = []
    for m in abl.index.get_level_values(0).unique():
        a, b = abl.loc[(m, "Imbalanced (no DEUB)")], abl.loc[(m, "DEUB-balanced")]
        fn_a, fn_b = round((1 - a["Recall"]) * n_att_test), round((1 - b["Recall"]) * n_att_test)
        fp_a = round(a["Recall"] * n_att_test * (1 - a["Precision"]) / a["Precision"])
        fp_b = round(b["Recall"] * n_att_test * (1 - b["Precision"]) / b["Precision"])
        red = 100 * (fn_a - fn_b) / fn_a if fn_a else 0
        deub_rows.append([m, f"{a['Recall']:.4f} → {b['Recall']:.4f}", f"{a['Precision']:.4f} → {b['Precision']:.4f}",
                          f"{a['F1-score']:.4f} → {b['F1-score']:.4f}", f"{fn_a:,} → {fn_b:,} ({-red:+.0f} %)",
                          f"{fp_a:,} → {fp_b:,}"])
        parts.append((m, a, b, red))
    reds = [p[3] for p in parts]
    rec_up = all(b["Recall"] >= a["Recall"] for _, a, b, _ in parts)
    dprec = [b["Precision"] - a["Precision"] for _, a, b, _ in parts]
    df1 = [b["F1-score"] - a["F1-score"] for _, a, b, _ in parts]
    t = [("Training on the DEUB-balanced set increased recall for every tree-based model" if rec_up
          else "Training on the DEUB-balanced set changed recall") + " ("
         + ", ".join(f"{m} {a['Recall']:.4f} → {b['Recall']:.4f}" for m, a, b, _ in parts) + ")"]
    if rec_up:
        t[0] += f", reducing the number of missed attacks by about {min(reds):.0f}–{max(reds):.0f} %."
    else:
        t[0] += "."
    size = "slightly" if max(abs(d) for d in dprec) < 0.01 else "noticeably"
    direction = "decreased" if max(dprec) < 0 else ("increased" if min(dprec) > 0 else "changed")
    t.append(f"Precision {direction} {size} ({min(dprec):+.4f} to {max(dprec):+.4f}), so "
             + ("more benign flows were flagged as attacks." if direction == "decreased" else "the number of false alarms changed accordingly."))
    if min(df1) >= -0.0005:
        t.append("F1-scores stayed equal or improved.")
    else:
        t.append("F1-scores changed by " + ", ".join(f"{m} {d:+.4f}" for (m, _, _, _), d in zip(parts, df1)) + ".")
    if rec_up and min(df1) >= -0.0005:
        t.append("Because a missed attack is usually more costly than a false alarm, this trade-off favours DEUB.")
    t.append(f"DEUB also reduced the training set from {len(y_train):,} to {len(y_bal):,} flows "
             f"({len(y_train)/len(y_bal):.1f} times fewer), which lowers training cost.")
    deub_text = " ".join(t)

# ---- write the report ----
id_dropped = report.get("identifier_cols_dropped", [])
id_sentence = (f"Identifier fields ({', '.join(id_dropped)}) were removed." if id_dropped else
               "The CSV files used contain no Flow ID, IP address or timestamp fields, so no identifier columns had to be removed; "
               "Destination Port was kept as a feature.")
dup_pct = 100 * report["rows_dropped_duplicates"] / report["rows_initial"]

md = []
md.append("# Results and Discussion (generated automatically)\n")
if DEMO_MODE:
    md.append("> **WARNING: synthetic demo data — not CIC-IDS2017 results.**\n")
md.append("## Dataset after cleaning\n")
md.append(md_table([
    ["Merged CSV files", f"{report['rows_initial']:,} flows, {report['cols_initial']} columns"],
    ["Infinite values found", f"{report['infinite_values_found']:,}"],
    ["Rows dropped (missing or infinite)", f"{report['rows_dropped_missing_or_inf']:,}"],
    ["Duplicate rows dropped", f"{report['rows_dropped_duplicates']:,} ({dup_pct:.1f} %)"],
    ["Constant columns dropped", f"{len(report['constant_cols_dropped'])}"],
    ["Final dataset", f"{report['rows_final']:,} flows, {len(feature_cols)} features ({n_ben_all:,} benign / {n_att_all:,} attack)"],
    ["Training set after DEUB", f"{len(y_bal):,} ({int((y_bal==0).sum()):,} benign / {int((y_bal==1).sum()):,} attack)"],
    ["Test set (original distribution)", f"{n_test:,} ({n_ben_test:,} benign / {n_att_test:,} attack)"],
], ["Step", "Result"]))
md.append(f"\nAfter merging the eight CSV files, {report['rows_final']:,} unique and valid flows remained. "
          f"Duplicate records were the largest problem ({dup_pct:.1f} % of the merged rows); {report['rows_dropped_missing_or_inf']:,} rows with missing "
          f"or infinite values and {len(report['constant_cols_dropped'])} constant column{'s' if len(report['constant_cols_dropped']) != 1 else ''} were also removed. {id_sentence} "
          f"The cleaned data are imbalanced ({n_ben_all/n_att_all:.2f} benign flows per attack flow).\n")

md.append("## Detection results on the test set\n")
md.append(md_table(cm_rows, ["Model", "Accuracy", "Precision", "Recall", "F1", "ROC-AUC",
                             "Missed attacks (FN)", "False alarms (FP)", "Train (s)", "Predict (s)"]))
c = counts
def secs(t):
    return f"{t:,.0f} s" if t >= 10 else f"{t:.1f} s"
order = list(res.index)                      # sorted by F1, best first
sent = [f"All models were evaluated on the same untouched test set of {n_test:,} flows ({n_att_test:,} attacks)."]
if set(order[:len(tree_models)]) == set(tree_models):
    sent.append(f"The {len(tree_models)} tree-based models performed best, with F1-scores between {tree_f1.min():.4f} and {tree_f1.max():.4f}.")
else:
    sent.append("Ranked by F1-score: " + ", ".join(f"{m} ({res.loc[m, 'F1-score']:.4f})" for m in order) + ".")
sent.append(f"{best_f1} obtained the highest F1-score ({res.loc[best_f1, 'F1-score']:.4f}), with {c.loc[best_f1, 'FN']:,} missed attacks "
            f"and {c.loc[best_f1, 'FP']:,} false alarms.")
if best_rec != best_f1:
    sent.append(f"{best_rec} reached the highest recall ({res.loc[best_rec, 'Recall']:.4f}), missing only {c.loc[best_rec, 'FN']:,} attack flows.")
if best_prec != best_f1:
    sent.append(f"{best_prec} reached the highest precision ({res.loc[best_prec, 'Precision']:.4f}), with {c.loc[best_prec, 'FP']:,} false alarms.")
best_auc = res["ROC-AUC"].idxmax()
sent.append(f"The highest ROC-AUC was obtained by {best_auc} ({res.loc[best_auc, 'ROC-AUC']:.4f}).")
if "Decision Tree" in res.index and "Decision Tree" != best_f1:
    dt_gap = res.loc[best_f1, "F1-score"] - res.loc["Decision Tree", "F1-score"]
    qual = "was almost as accurate" if dt_gap < 0.005 else "reached a lower F1-score"
    sent.append(f"The Decision Tree {qual} (F1 {res.loc['Decision Tree', 'F1-score']:.4f}) and classified the whole test set in "
                f"{secs(res.loc['Decision Tree', 'Predict time (s)'])} ({c.loc['Decision Tree', 'pred_us_per_flow']:.2f} µs per flow).")
sent.append(f"{fastest} was the fastest model at prediction ({secs(res.loc[fastest, 'Predict time (s)'])}) and {slowest} the slowest "
            f"({secs(res.loc[slowest, 'Predict time (s)'])}, about {speed_ratio:,.0f} times longer).")
if "K-NN" in res.index and knn_rows < len(y_bal):
    sent.append(f"K-NN was trained on a subsample of {knn_rows:,} flows.")
if worst == "Logistic Regression":
    sent.append(f"Logistic Regression was the weakest model (F1 {res.loc[worst, 'F1-score']:.4f}); its precision of {res.loc[worst, 'Precision']:.4f} "
                f"corresponds to {c.loc[worst, 'FP']:,} false alarms, showing that a linear decision boundary separates the classes less well "
                f"than the tree-based models.")
else:
    sent.append(f"{worst} was the weakest model (F1 {res.loc[worst, 'F1-score']:.4f}, {c.loc[worst, 'FP']:,} false alarms).")
md.append("\n\n" + " ".join(sent) + "\n")

md.append("## Feature importance\n")
size_kw = ("Packet Length", "Packet Size", "Segment Size", "Header Length", "Bytes")
n_size = sum(any(k in f for k in size_kw) for f in rf_top.index[:5])
feat = [f"The Decision Tree relies mainly on {', '.join(dt_top.index)}.",
        f"The Random Forest spreads importance over more features; its five most important are {', '.join(rf_top.index[:5])}."]
if n_size >= 3:
    feat.append("Most of these describe packet or header sizes.")
if "Destination Port" in list(rf_top.index[:5]) + list(dt_top.index):
    feat.append("Destination Port is also among the most important features.")
feat.append("Because these importances can be inspected directly, an administrator can see why a flow is flagged.")
md.append(" ".join(feat) + "\n")

if deub_rows:
    md.append("## Effect of DEUB\n")
    md.append(md_table(deub_rows, ["Model", "Recall (no DEUB → DEUB)", "Precision", "F1", "Missed attacks", "False alarms"]))
    md.append("\n\n" + deub_text + "\n")

md.append("## Limitations\n")
lim = ["The results come from one dataset (CIC-IDS2017) and one random 70:30 split."]
if "Destination Port" in rf_top.index:
    lim.append(f"Destination Port is among the most important features (rank {list(rf_top.index).index('Destination Port') + 1} in the Random Forest). "
               "In CIC-IDS2017 attacks are concentrated on specific ports, so part of the performance may not transfer to other networks.")
if knn_rows < len(y_bal):
    lim.append(f"For computational reasons K-NN was trained on a random subsample of {knn_rows:,} flows from the DEUB-balanced training set.")
md.append(" ".join(lim) + "\n")

text = "\n".join(md)
(OUTPUT_DIR / "results_and_discussion.md").write_text(text, encoding="utf-8")
display(Markdown(text))
print("Saved:", OUTPUT_DIR / "results_and_discussion.md", "and", OUTPUT_DIR / "detection_counts.csv")
