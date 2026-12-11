
import matplotlib.pyplot as plt
import numpy as np

# Dataset information
datasets = ["Training", "Validation", "Independent Testing"]

benign = [12066, 3016, 14858]
malicious = [11934, 2984, 15142]

# Bar chart configuration
x = np.arange(len(datasets))
width = 0.35

fig, ax = plt.subplots(figsize=(9, 5))

bars1 = ax.bar(
    x - width/2, benign, width,
    label="Benign"
)

bars2 = ax.bar(
    x + width/2, malicious, width,
    label="Malicious"
)

# Chart labels
ax.set_title("Dataset Distribution")
ax.set_xlabel("Dataset")
ax.set_ylabel("Number of Samples")

ax.set_xticks(x)
ax.set_xticklabels(datasets)

ax.legend()

# Display sample counts
ax.bar_label(bars1, padding=3, fmt="%.0f")
ax.bar_label(bars2, padding=3, fmt="%.0f")

plt.tight_layout()

# Save image
plt.savefig(
    "figure_4_1_dataset_distribution.png",
    dpi=300,
    bbox_inches="tight"
)

plt.show()
