# Results and Discussion (generated automatically)

## Dataset after cleaning

| Step | Result |
|---|---|
| Merged CSV files | 2,830,743 flows, 79 columns |
| Infinite values found | 4,376 |
| Rows dropped (missing or infinite) | 2,867 |
| Duplicate rows dropped | 307,078 (10.8 %) |
| Constant columns dropped | 8 |
| Final dataset | 2,520,798 flows, 70 features (2,095,057 benign / 425,741 attack) |
| Training set after DEUB | 596,038 (298,019 benign / 298,019 attack) |
| Test set (original distribution) | 756,240 (628,518 benign / 127,722 attack) |

After merging the eight CSV files, 2,520,798 unique and valid flows remained. Duplicate records were the largest problem (10.8 % of the merged rows); 2,867 rows with missing or infinite values and 8 constant columns were also removed. The CSV files used contain no Flow ID, IP address or timestamp fields, so no identifier columns had to be removed; Destination Port was kept as a feature. The cleaned data are imbalanced (4.92 benign flows per attack flow).

## Detection results on the test set

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | Missed attacks (FN) | False alarms (FP) | Train (s) | Predict (s) |
|---|---|---|---|---|---|---|---|---|---|
| Gradient Boosting | 0.9989 | 0.9939 | 0.9997 | 0.9968 | 1.0000 | 33 | 788 | 44.1 | 8.7 |
| Random Forest | 0.9988 | 0.9951 | 0.9980 | 0.9965 | 0.9998 | 252 | 634 | 125.3 | 3.4 |
| Decision Tree | 0.9987 | 0.9942 | 0.9979 | 0.9961 | 0.9986 | 267 | 740 | 55.5 | 0.2 |
| K-NN | 0.9864 | 0.9350 | 0.9879 | 0.9607 | 0.9969 | 1,545 | 8,776 | 0.1 | 2426.2 |
| Logistic Regression | 0.9501 | 0.7894 | 0.9609 | 0.8668 | 0.9876 | 4,992 | 32,741 | 231.0 | 0.8 |


All models were evaluated on the same untouched test set of 756,240 flows (127,722 attacks). The 3 tree-based models performed best, with F1-scores between 0.9961 and 0.9968. Gradient Boosting obtained the highest F1-score (0.9968), with 33 missed attacks and 788 false alarms. Random Forest reached the highest precision (0.9951), with 634 false alarms. The highest ROC-AUC was obtained by Gradient Boosting (1.0000). The Decision Tree was almost as accurate (F1 0.9961) and classified the whole test set in 0.2 s (0.28 µs per flow). Decision Tree was the fastest model at prediction (0.2 s) and K-NN the slowest (2,426 s, about 11,648 times longer). K-NN was trained on a subsample of 60,000 flows. Logistic Regression was the weakest model (F1 0.8668); its precision of 0.7894 corresponds to 32,741 false alarms, showing that a linear decision boundary separates the classes less well than the tree-based models.

## Feature importance

The Decision Tree relies mainly on Bwd Packet Length Std, Average Packet Size, Bwd Header Length. The Random Forest spreads importance over more features; its five most important are Bwd Packet Length Mean, Average Packet Size, Packet Length Variance, Destination Port, Bwd Packet Length Std. Most of these describe packet or header sizes. Destination Port is also among the most important features. Because these importances can be inspected directly, an administrator can see why a flow is flagged.

## Effect of DEUB

| Model | Recall (no DEUB → DEUB) | Precision | F1 | Missed attacks | False alarms |
|---|---|---|---|---|---|
| Decision Tree | 0.9950 → 0.9979 | 0.9959 → 0.9942 | 0.9954 → 0.9961 | 637 → 267 (-58 %) | 527 → 740 |
| Random Forest | 0.9952 → 0.9980 | 0.9966 → 0.9951 | 0.9959 → 0.9965 | 612 → 252 (-59 %) | 434 → 634 |
| Gradient Boosting | 0.9976 → 0.9997 | 0.9963 → 0.9939 | 0.9969 → 0.9968 | 310 → 33 (-89 %) | 476 → 788 |


Training on the DEUB-balanced set increased recall for every tree-based model (Decision Tree 0.9950 → 0.9979, Random Forest 0.9952 → 0.9980, Gradient Boosting 0.9976 → 0.9997), reducing the number of missed attacks by about 58–89 %. Precision decreased slightly (-0.0024 to -0.0015), so more benign flows were flagged as attacks. F1-scores stayed equal or improved. Because a missed attack is usually more costly than a false alarm, this trade-off favours DEUB. DEUB also reduced the training set from 1,764,558 to 596,038 flows (3.0 times fewer), which lowers training cost.

## Limitations

The results come from one dataset (CIC-IDS2017) and one random 70:30 split. Destination Port is among the most important features (rank 4 in the Random Forest). In CIC-IDS2017 attacks are concentrated on specific ports, so part of the performance may not transfer to other networks. For computational reasons K-NN was trained on a random subsample of 60,000 flows from the DEUB-balanced training set.
