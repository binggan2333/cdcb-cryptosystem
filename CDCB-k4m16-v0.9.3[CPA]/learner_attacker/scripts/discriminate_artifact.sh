#!/bin/bash
# discriminate real leakage vs model-capacity artifact / instance fingerprint
# test 1: label permutation (same data, shuffled labels -> if MLP still "learns", it is capacity artifact)
# test 2: cross-master generalization (train on master A, test on master B)
set -e
REL="/mnt/c/Users/Administrator/Documents/deepseek-harness/default-workspace/cdcb_work_1014/release_v0.9.3_cpa"
WORK="/mnt/c/Users/Administrator/Documents/deepseek-harness/default-workspace/cdcb_paper_v9/05_实验/learner_attacker"
cd "$WORK"

gcc -O2 -DCDCB_CPA_CB_STEP_NIB=16 -I"$REL" -I"$REL/crypto-algorithms" \
  gen_cpa_samples.c "$REL/cdcb_k4m16_cpa.c" "$REL/cdcb_k4m16.c" \
  "$REL/crypto-algorithms/sha256.c" -o gen_cpa 2>/dev/null

echo "=== test 1: label permutation (STEP=16, normal) ==="
./gen_cpa -p normal -n 6000 -o samples.tsv 2>/dev/null
echo "--- real labels ---"
python3 learner_distinguisher.py samples.tsv | grep '^mean'
for s in 0 1 2; do
  echo "--- permuted labels, seed=$s ---"
  python3 learner_distinguisher.py samples.tsv --permute --seed $s | grep '^mean'
done

echo "=== test 2: cross-master (train -M 0, test -M 1) ==="
./gen_cpa -p normal -M 0 -n 6000 -o train_A.tsv 2>/dev/null
./gen_cpa -p normal -M 1 -n 6000 -o test_B.tsv 2>/dev/null
for s in 0 1 2; do
  echo "--- cross-master seed=$s ---"
  python3 learner_distinguisher.py train_A.tsv --test test_B.tsv --seed $s
done
