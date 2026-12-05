#!/bin/bash
# cross-master test with decoupled nonce ranges (train nonce 0.., test nonce 20000..)
set -e
REL="/mnt/c/Users/Administrator/Documents/deepseek-harness/default-workspace/cdcb_work_1014/release_v0.9.3_cpa"
WORK="/mnt/c/Users/Administrator/Documents/deepseek-harness/default-workspace/cdcb_paper_v9/05_实验/learner_attacker"
cd "$WORK"

gcc -O2 -DCDCB_CPA_CB_STEP_NIB=16 -I"$REL" -I"$REL/crypto-algorithms" \
  gen_cpa_samples.c "$REL/cdcb_k4m16_cpa.c" "$REL/cdcb_k4m16.c" \
  "$REL/crypto-algorithms/sha256.c" -o gen_cpa 2>/dev/null

./gen_cpa -p normal -M 0 -N0 0 -n 6000 -o train_A.tsv 2>/dev/null
./gen_cpa -p normal -M 1 -N0 20000 -n 6000 -o test_B.tsv 2>/dev/null
for s in 0 1 2; do
  echo "--- cross-master decoupled-nonce seed=$s ---"
  python3 learner_distinguisher.py train_A.tsv --test test_B.tsv --seed $s
done
