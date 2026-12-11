
import matplotlib.pyplot as plt
from sklearn.metrics import ConfusionMatrixDisplay
from sklearn.metrics import confusion_matrix

# ==========================================
# RANDOM FOREST CONFUSION MATRIX
# ==========================================

rf_cm = confusion_matrix(
    [0] * 14858 + [1] * 15142,
    [0] * 13193 + [1] * 1665 +
    [0] * 1152 + [1] * 13990
)

rf_display = ConfusionMatrixDisplay(
    confusion_matrix=rf_cm,
    display_labels=["Benign", "Malicious"]
)

fig, ax = plt.subplots(figsize=(7, 6))

rf_display.plot(
    ax=ax,
    cmap="Blues",
    values_format="d",
    colorbar=False
)

ax.set_title("Random Forest Confusion Matrix")
ax.set_xlabel("Predicted Label")
ax.set_ylabel("Actual Label")

plt.tight_layout()

plt.savefig(
    "random_forest_confusion_matrix.png",
    dpi=300,
    bbox_inches="tight"
)

plt.show()
plt.close()


# ==========================================
# LIGHTGBM CONFUSION MATRIX
# ==========================================

lgbm_cm = confusion_matrix(
    [0] * 14858 + [1] * 15142,
    [0] * 13579 + [1] * 1279 +
    [0] * 689 + [1] * 14453
)

lgbm_display = ConfusionMatrixDisplay(
    confusion_matrix=lgbm_cm,
    display_labels=["Benign", "Malicious"]
)

fig, ax = plt.subplots(figsize=(7, 6))

lgbm_display.plot(
    ax=ax,
    cmap="Blues",
    values_format="d",
    colorbar=False
)

ax.set_title("LightGBM Confusion Matrix")
ax.set_xlabel("Predicted Label")
ax.set_ylabel("Actual Label")

plt.tight_layout()

plt.savefig(
    "lightgbm_confusion_matrix.png",
    dpi=300,
    bbox_inches="tight"
)

plt.show()
plt.close()

print("Both confusion matrix images generated successfully!")
