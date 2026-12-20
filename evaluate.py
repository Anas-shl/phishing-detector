from phishing_detector import analyze


def load(path, limit=500):
    with open(path) as f:
        return [line.strip() for line in f if line.strip()][:limit]


phish = load("data/phishing.txt")
legit = load("data/legit.txt")
phish_scores = [analyze(u)[0] for u in phish]
legit_scores = [analyze(u)[0] for u in legit]

print(f"Phishing: {len(phish)} | Legit: {len(legit)}\n")
print(f"{'Threshold':>9} | {'Recall':>7} | {'False pos':>9} | {'Accuracy':>8}")
for t in (20, 25, 35, 50, 65):
    tp = sum(s >= t for s in phish_scores)
    fp = sum(s >= t for s in legit_scores)
    tn = len(legit) - fp
    acc = (tp + tn) / (len(phish) + len(legit))
    print(f"{t:>9} | {tp/len(phish):>7.1%} | {fp/len(legit):>9.1%} | {acc:>8.1%}")
