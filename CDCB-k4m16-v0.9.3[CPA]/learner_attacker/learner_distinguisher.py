#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Learner distinguishers for the CDCB IND-CPA game (CDCB_preprint 6.2 protocol).

Reads samples.tsv produced by gen_cpa_samples.c (b<TAB>64-hex-chars),
trains three distinguishers per fold of a 5-fold CV:
  1. LLR baseline (position-conditioned histogram + Laplace smoothing, as in 6.2)
  2. logistic regression (numpy, one-hot 32x256 features)
  3. small MLP (numpy backprop, 8192 -> 64 -> 1)
Reports per-fold accuracy/advantage and compares against the Bonferroni
threshold 2.81 sigma (sigma = 1/sqrt(N_test)), plus the overall CV means.

Usage: python3 learner_distinguisher.py samples.tsv
"""
import sys
import numpy as np

# ---------------- data loading ----------------

def load_tsv(path):
    labels, ciphers = [], []
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t")
            labels.append(int(parts[0]))
            ciphers.append([int(parts[1][i:i + 2], 16) for i in range(0, len(parts[1]), 2)])
    return np.array(labels, dtype=np.int64), np.array(ciphers, dtype=np.int64)

def onehot(ciphers, nbytes, vocab=256):
    n = ciphers.shape[0]
    X = np.zeros((n, nbytes * vocab), dtype=np.float32)
    for t in range(nbytes):
        X[np.arange(n), t * vocab + ciphers[:, t]] = 1.0
    return X

# ---------------- LLR baseline (6.2) ----------------

def llr_predict(train_c, train_b, test_c, nbytes, vocab=256, alpha=1.0):
    n0 = np.sum(train_b == 0)
    n1 = np.sum(train_b == 1)
    q = np.full((2, nbytes, vocab), alpha, dtype=np.float64)
    for t in range(nbytes):
        for v in range(vocab):
            q[0, t, v] += np.sum((train_b == 0) & (train_c[:, t] == v))
            q[1, t, v] += np.sum((train_b == 1) & (train_c[:, t] == v))
    q[0] /= (n0 + alpha * vocab)
    q[1] /= (n1 + alpha * vocab)
    scores = np.zeros(test_c.shape[0])
    for i in range(test_c.shape[0]):
        s = 0.0
        for t in range(nbytes):
            v = test_c[i, t]
            s += np.log(q[1, t, v]) - np.log(q[0, t, v])
        scores[i] = s
    return (scores > 0).astype(np.int64)

# ---------------- logistic regression ----------------

def train_lr(X, y, epochs=40, lr=0.05, l2=1e-3, batch=256, seed=0):
    rng = np.random.default_rng(seed)
    n, d = X.shape
    w = np.zeros(d, dtype=np.float64)
    idx = np.arange(n)
    for _ in range(epochs):
        rng.shuffle(idx)
        for s in range(0, n, batch):
            mb = idx[s:s + batch]
            Xb, yb = X[mb], y[mb]
            p = 1.0 / (1.0 + np.exp(-Xb @ w))
            g = Xb.T @ (p - yb) / len(mb) + l2 * w
            w -= lr * g
        lr *= 0.9
    return w

def lr_predict(w, X):
    return ((X @ w) > 0).astype(np.int64)

# ---------------- small MLP ----------------

def train_mlp(X, y, epochs=40, lr=0.05, l2=1e-3, batch=256, h=64, seed=0):
    rng = np.random.default_rng(seed)
    n, d = X.shape
    W1 = rng.standard_normal((d, h)) * np.sqrt(2.0 / d)
    b1 = np.zeros(h)
    w2 = rng.standard_normal(h) * 0.01
    b2 = 0.0
    idx = np.arange(n)
    for _ in range(epochs):
        rng.shuffle(idx)
        for s in range(0, n, batch):
            mb = idx[s:s + batch]
            Xb, yb = X[mb], y[mb]
            z = Xb @ W1 + b1
            a = np.maximum(z, 0)          # ReLU
            p = 1.0 / (1.0 + np.exp(-(a @ w2 + b2)))
            e = p - yb
            gw2 = a.T @ e / len(mb) + l2 * w2
            gb2 = e.mean()
            gz = (e[:, None] * w2) * (z > 0)
            gW1 = Xb.T @ gz / len(mb) + l2 * W1
            gb1 = gz.mean(axis=0)
            w2 -= lr * gw2
            b2 -= lr * gb2
            W1 -= lr * gW1
            b1 -= lr * gb1
        lr *= 0.9
    return W1, b1, w2, b2

def mlp_predict(model, X):
    W1, b1, w2, b2 = model
    z = X @ W1 + b1
    a = np.maximum(z, 0)
    p = 1.0 / (1.0 + np.exp(-(a @ w2 + b2)))
    return (p > 0.5).astype(np.int64)

# ---------------- evaluation ----------------

def main():
    path = "samples.tsv"
    seed = 0
    permute = False
    test_path = None
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--seed" and i + 1 < len(args):
            seed = int(args[i + 1]); i += 2
        elif args[i] == "--permute":
            permute = True; i += 1
        elif args[i] == "--test" and i + 1 < len(args):
            test_path = args[i + 1]; i += 2
        else:
            path = args[i]; i += 1
    labels, ciphers = load_tsv(path)
    nbytes = ciphers.shape[1]
    X = onehot(ciphers, nbytes)
    n = labels.shape[0]

    rng = np.random.default_rng(7)
    order = rng.permutation(n)
    labels, ciphers, X = labels[order], ciphers[order], X[order]
    if permute:
        labels = labels.copy()
        rng.shuffle(labels)

    if test_path is not None:
        te_labels, te_ciphers = load_tsv(test_path)
        te_X = onehot(te_ciphers, nbytes)
        w = train_lr(X, labels, seed=seed)
        p_lr = lr_predict(w, te_X)
        model = train_mlp(X, labels, seed=seed)
        p_mlp = mlp_predict(model, te_X)
        p_llr = llr_predict(ciphers, labels, te_ciphers, nbytes)
        adv = lambda p: abs(2.0 * np.mean(p == te_labels) - 1.0)
        nt = len(te_labels)
        thr = 2.81 / np.sqrt(nt)
        print(f"cross-instance: train={n} test={nt}")
        print(f"LLR_adv={adv(p_llr):.4f} LR_adv={adv(p_lr):.4f} MLP_adv={adv(p_mlp):.4f} thr={thr:.4f}")
        return

    K = 5
    folds = np.array_split(np.arange(n), K)
    print(f"samples={n} nbytes={nbytes} vocab=256 dim={X.shape[1]}{' PERMUTED' if permute else ''}")
    print("fold\tn_test\tLLR_adv\tLR_adv\tMLP_adv\tthr")
    all_llr, all_lr, all_mlp = [], [], []
    for k in range(K):
        test_idx = folds[k]
        train_idx = np.concatenate([folds[j] for j in range(K) if j != k])
        tr_c, tr_b = ciphers[train_idx], labels[train_idx]
        te_c, te_b = ciphers[test_idx], labels[test_idx]

        p_llr = llr_predict(tr_c, tr_b, te_c, nbytes)
        w = train_lr(X[train_idx], labels[train_idx], seed=seed)
        p_lr = lr_predict(w, X[test_idx])
        model = train_mlp(X[train_idx], labels[train_idx], seed=seed)
        p_mlp = mlp_predict(model, X[test_idx])

        acc = lambda p: np.mean(p == te_b)
        adv = lambda p: abs(2.0 * acc(p) - 1.0)
        nt = len(test_idx)
        thr = 2.81 / np.sqrt(nt)
        a_llr, a_lr, a_mlp = adv(p_llr), adv(p_lr), adv(p_mlp)
        all_llr.append(a_llr); all_lr.append(a_lr); all_mlp.append(a_mlp)
        print(f"{k + 1}\t{nt}\t{a_llr:.4f}\t{a_lr:.4f}\t{a_mlp:.4f}\t{thr:.4f}")

    print("mean\t-\t%.4f\t%.4f\t%.4f" % (
        np.mean(all_llr), np.mean(all_lr), np.mean(all_mlp)))
    print("verdict: within noise (<= thr) means indistinguishable under that learner")

if __name__ == "__main__":
    main()
